use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::domain::Name,
    serialize::binary::{BinDecodable, BinEncodable},
};
use hickory_resolver::{
    config::{ConnectionConfig, NameServerConfig, ProtocolConfig, ResolverConfig, ResolverOpts},
    net::runtime::TokioRuntimeProvider,
    proto::rr::{RData, RecordType},
    TokioResolver,
};
use rustls::{crypto::ring::default_provider, pki_types::ServerName, ClientConfig};
use rustls_platform_verifier::BuilderVerifierExt;
use std::{
    net::{IpAddr, SocketAddr},
    str::FromStr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    task::JoinSet,
    time::timeout as tokio_timeout,
};
use tokio_rustls::TlsConnector;

#[derive(Debug)]
pub struct CheckResult {
    pub line: u32,
    pub server: String,
    pub duration_ms: f64,
    pub answers: Vec<String>,
    pub error: Option<String>,
}

pub struct BatchRequest {
    pub servers: String,
    pub domain: String,
    pub type_name: String,
    pub expected: String,
    pub bootstrap: String,
    pub timeout: String,
    pub concurrency: String,
}

#[derive(Debug, Clone)]
struct ParsedServer {
    line: u32,
    raw: String,
    protocol: String,
    host: String,
    port: u16,
    path: Option<String>,
    bootstrap: Vec<IpAddr>,
}

pub fn is_server_line(line: &str) -> bool {
    let line = line.trim();
    !line.is_empty() && !line.starts_with('#')
}

pub async fn check_servers(
    request: BatchRequest,
    mut on_result: impl FnMut(CheckResult) -> bool,
) -> Result<(), String> {
    let timeout = parse_timeout(&request.timeout)?;
    let concurrency = parse_concurrency(&request.concurrency);
    let bootstrap = parse_bootstrap_list(&request.bootstrap)?;
    let expected = parse_expected(&request.expected);
    let record_type = parse_record_type(&request.type_name)?;
    let domain = request.domain.trim();
    Name::from_str(domain).map_err(|err| format!("invalid query domain: {err}"))?;

    let mut rows = request
        .servers
        .lines()
        .enumerate()
        .filter(|(_, row)| is_server_line(row));
    let mut pending = JoinSet::new();
    loop {
        while pending.len() < concurrency {
            let Some((index, row)) = rows.next() else {
                break;
            };
            let line = (index + 1) as u32;
            let row = row.trim();
            match parse_server_line(line, row, &bootstrap) {
                Ok(server) => {
                    let domain = domain.to_string();
                    let expected = expected.clone();
                    pending.spawn(check_single_server(
                        server,
                        domain,
                        expected,
                        record_type,
                        timeout,
                    ));
                }
                Err(error) => {
                    if !on_result(CheckResult {
                        line,
                        server: row.to_string(),
                        duration_ms: 0.,
                        answers: Vec::new(),
                        error: Some(error),
                    }) {
                        return Ok(());
                    }
                }
            }
        }

        let Some(result) = pending.join_next().await else {
            return Ok(());
        };
        if !on_result(result.map_err(|err| format!("DNS task join failed: {err}"))?) {
            return Ok(());
        }
    }
}

async fn check_single_server(
    server: ParsedServer,
    domain: String,
    expected_values: Vec<String>,
    record_type: RecordType,
    timeout: Duration,
) -> CheckResult {
    let started = Instant::now();
    let (answers, error) = match lookup_server(&server, &domain, record_type, timeout).await {
        Ok(answers) => {
            let error = (!matches_expected(&answers, &expected_values)).then(|| {
                format!(
                    "expected [{}], got [{}]",
                    expected_values.join(", "),
                    answers.join(", ")
                )
            });
            (answers, error)
        }
        Err(error) => (Vec::new(), Some(error)),
    };
    CheckResult {
        line: server.line,
        server: server.raw,
        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
        answers,
        error,
    }
}

async fn lookup_server(
    server: &ParsedServer,
    domain: &str,
    record_type: RecordType,
    timeout: Duration,
) -> Result<Vec<String>, String> {
    let socket_addrs = resolve_socket_addrs(server).await?;
    let mut errors = Vec::new();

    for socket_addr in socket_addrs {
        match lookup_socket_addr(server, socket_addr, domain, record_type, timeout).await {
            Ok(answers) => return Ok(answers),
            Err(error) => errors.push(format!("{socket_addr}: {error}")),
        }
    }

    Err(format!(
        "all upstream addresses failed for {}: {}",
        server.host,
        errors.join("; ")
    ))
}

async fn lookup_socket_addr(
    server: &ParsedServer,
    socket_addr: SocketAddr,
    domain: &str,
    record_type: RecordType,
    timeout: Duration,
) -> Result<Vec<String>, String> {
    if server.protocol == "tls" {
        return lookup_dot_socket_addr(server, socket_addr, domain, record_type, timeout).await;
    }

    let resolver = TokioResolver::builder_with_config(
        ResolverConfig::from_parts(
            None,
            vec![],
            vec![name_server_config(
                server,
                socket_addr.port(),
                socket_addr.ip(),
            )?],
        ),
        TokioRuntimeProvider::default(),
    )
    .with_options(resolver_opts(timeout))
    .build()
    .map_err(|err| err.to_string())?;

    let lookup = tokio_timeout(timeout, resolver.lookup(domain, record_type))
        .await
        .map_err(|_| {
            format!(
                "lookup timed out after {}",
                humantime::format_duration(timeout)
            )
        })?
        .map_err(|err| err.to_string())?;

    let mut answers = Vec::new();
    for record in lookup.answers() {
        answers.push(format_rdata(&record.data));
    }
    answers.sort();
    answers.dedup();
    Ok(answers)
}

async fn lookup_dot_socket_addr(
    server: &ParsedServer,
    socket_addr: SocketAddr,
    domain: &str,
    record_type: RecordType,
    timeout: Duration,
) -> Result<Vec<String>, String> {
    // hickory-net currently disables SNI for DoT. Some public resolvers,
    // including dot.pub, require normal TLS server identity, so DoT is kept as
    // a small explicit implementation: TCP connect, TLS with platform trust,
    // two-byte DNS length prefix, then DNS message bytes.
    let server_name = ServerName::try_from(server.host.clone())
        .map_err(|_| format!("invalid TLS server name: {}", server.host))?;
    let connector = TlsConnector::from(Arc::new(
        dot_client_config().map_err(|err| format!("TLS config error: {err}"))?,
    ));

    let stream = tokio_timeout(timeout, TcpStream::connect(socket_addr))
        .await
        .map_err(|_| {
            format!(
                "TCP connect timed out after {}",
                humantime::format_duration(timeout)
            )
        })?
        .map_err(|err| format!("TCP connect failed: {err}"))?;

    let mut tls_stream = tokio_timeout(timeout, connector.connect(server_name, stream))
        .await
        .map_err(|_| {
            format!(
                "TLS handshake timed out after {}",
                humantime::format_duration(timeout)
            )
        })?
        .map_err(|err| format!("TLS handshake failed: {err}"))?;

    let query = build_dns_query(domain, record_type)?;
    let query_len = u16::try_from(query.len()).map_err(|_| "DNS query too large".to_string())?;
    let mut frame = Vec::with_capacity(query.len() + 2);
    frame.extend_from_slice(&query_len.to_be_bytes());
    frame.extend_from_slice(&query);

    tokio_timeout(timeout, tls_stream.write_all(&frame))
        .await
        .map_err(|_| {
            format!(
                "DNS write timed out after {}",
                humantime::format_duration(timeout)
            )
        })?
        .map_err(|err| format!("DNS write failed: {err}"))?;

    let mut len_buf = [0u8; 2];
    tokio_timeout(timeout, tls_stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| {
            format!(
                "DNS response timed out after {}",
                humantime::format_duration(timeout)
            )
        })?
        .map_err(|err| format!("DNS response header failed: {err}"))?;

    let response_len = u16::from_be_bytes(len_buf) as usize;
    let mut response_buf = vec![0u8; response_len];
    tokio_timeout(timeout, tls_stream.read_exact(&mut response_buf))
        .await
        .map_err(|_| {
            format!(
                "DNS response body timed out after {}",
                humantime::format_duration(timeout)
            )
        })?
        .map_err(|err| format!("DNS response body failed: {err}"))?;

    let message = Message::from_bytes(&response_buf)
        .map_err(|err| format!("DNS response decode failed: {err}"))?;
    if message.metadata.response_code != ResponseCode::NoError {
        return Err(format!(
            "DNS response code: {}",
            message.metadata.response_code
        ));
    }

    let mut answers = Vec::new();
    for record in &message.answers {
        answers.push(format_rdata(&record.data));
    }
    answers.sort();
    answers.dedup();
    Ok(answers)
}

fn build_dns_query(domain: &str, record_type: RecordType) -> Result<Vec<u8>, String> {
    let name = Name::from_ascii(domain)
        .map_err(|err| format!("invalid query domain '{domain}': {err}"))?;
    let mut message = Message::new(0, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(name, record_type));
    message
        .to_bytes()
        .map_err(|err| format!("failed to encode DNS query: {err}"))
}

fn dot_client_config() -> Result<ClientConfig, rustls::Error> {
    // TLS is performed by rustls, while certificate path and hostname
    // verification are delegated to rustls-platform-verifier so the OS trust
    // store is used on Windows/macOS/Linux.
    let builder = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .expect("safe default TLS versions");
    let builder = builder.with_platform_verifier()?;
    Ok(builder.with_no_client_auth())
}

async fn resolve_socket_addrs(server: &ParsedServer) -> Result<Vec<SocketAddr>, String> {
    let socket_addrs = if let Ok(ip) = server.host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, server.port)]
    } else if !server.bootstrap.is_empty() {
        server
            .bootstrap
            .iter()
            .map(|ip| SocketAddr::new(*ip, server.port))
            .collect()
    } else {
        tokio::net::lookup_host((server.host.as_str(), server.port))
            .await
            .map_err(|err| format!("failed to resolve {}: {err}", server.host))?
            .collect()
    };

    if socket_addrs.is_empty() {
        return Err(format!("no address resolved for {}", server.host));
    }

    Ok(socket_addrs)
}

fn name_server_config(
    server: &ParsedServer,
    port: u16,
    ip: IpAddr,
) -> Result<NameServerConfig, String> {
    Ok(NameServerConfig::new(
        ip,
        false,
        vec![connection_config(server, port)?],
    ))
}

fn resolver_opts(timeout: Duration) -> ResolverOpts {
    let mut options = ResolverOpts::default();
    options.timeout = timeout;
    options.attempts = 1;
    options.num_concurrent_reqs = 1;
    options
}

fn format_rdata(data: &RData) -> String {
    match data {
        RData::A(value) => value.to_string(),
        RData::AAAA(value) => value.to_string(),
        RData::CNAME(value) => value.to_utf8(),
        RData::MX(value) => value.exchange.to_utf8(),
        RData::NS(value) => value.to_utf8(),
        RData::TXT(value) => value
            .txt_data
            .iter()
            .map(|bytes| String::from_utf8_lossy(bytes).to_string())
            .collect::<Vec<_>>()
            .join(" "),
        _ => data.to_string(),
    }
}

fn parse_server_line(
    line: u32,
    input: &str,
    global_bootstrap: &[IpAddr],
) -> Result<ParsedServer, String> {
    let mut parts = input.split_whitespace();
    let endpoint = parts
        .next()
        .ok_or_else(|| format!("line {line}: empty server definition"))?;
    let inline_bootstrap = parts
        .map(parse_ip_addr)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("line {line}: {err}"))?;
    let bootstrap = if inline_bootstrap.is_empty() {
        global_bootstrap.to_vec()
    } else {
        inline_bootstrap
    };

    let (protocol, host, port, path) = if let Some(rest) = endpoint.strip_prefix("udp://") {
        parse_host_port("udp", rest, 53)?
    } else if let Some(rest) = endpoint.strip_prefix("tcp://") {
        parse_host_port("tcp", rest, 53)?
    } else if let Some(rest) = endpoint.strip_prefix("dot://") {
        parse_host_port("tls", rest, 853)?
    } else if let Some(rest) = endpoint.strip_prefix("tls://") {
        parse_host_port("tls", rest, 853)?
    } else if let Some(rest) = endpoint.strip_prefix("https://") {
        parse_https_endpoint("https", rest)?
    } else if let Some(rest) = endpoint.strip_prefix("doh://") {
        parse_https_endpoint("https", rest)?
    } else {
        parse_host_port("udp", endpoint, 53)?
    };

    Ok(ParsedServer {
        line,
        raw: input.to_string(),
        protocol: protocol.to_string(),
        host,
        port,
        path,
        bootstrap,
    })
}

fn parse_host_port(
    protocol: &'static str,
    value: &str,
    default_port: u16,
) -> Result<(&'static str, String, u16, Option<String>), String> {
    if value.is_empty() {
        return Err("missing host".to_string());
    }
    if let Ok(socket_addr) = value.parse::<SocketAddr>() {
        return Ok((
            protocol,
            socket_addr.ip().to_string(),
            socket_addr.port(),
            None,
        ));
    }
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok((protocol, ip.to_string(), default_port, None));
    }

    // RFC 3986 bracketed IPv6 authority: [addr]:port. Strip only the brackets
    // around the host; do not trim arbitrary brackets from domain names.
    if let Some(rest) = value.strip_prefix('[') {
        let Some((host, remainder)) = rest.split_once(']') else {
            return Err(format!("invalid bracketed IPv6 endpoint: {value}"));
        };
        if remainder.is_empty() {
            return Ok((protocol, host.to_string(), default_port, None));
        }
        let Some(port_text) = remainder.strip_prefix(':') else {
            return Err(format!("invalid bracketed IPv6 endpoint: {value}"));
        };
        let port = port_text
            .parse::<u16>()
            .map_err(|_| format!("invalid port in endpoint: {value}"))?;
        return Ok((protocol, host.to_string(), port, None));
    }

    if let Some((host, port)) = split_host_port(value) {
        return Ok((protocol, host.to_string(), port, None));
    }
    Ok((protocol, value.to_string(), default_port, None))
}

fn parse_https_endpoint(
    protocol: &'static str,
    value: &str,
) -> Result<(&'static str, String, u16, Option<String>), String> {
    let slash_index = value.find('/').unwrap_or(value.len());
    let authority = &value[..slash_index];
    let path = if slash_index < value.len() {
        &value[slash_index..]
    } else {
        "/dns-query"
    };
    let (_, host, port, _) = parse_host_port(protocol, authority, 443)?;
    Ok((protocol, host, port, Some(path.to_string())))
}

fn split_host_port(value: &str) -> Option<(&str, u16)> {
    let (host, port) = value.rsplit_once(':')?;
    let port = port.parse::<u16>().ok()?;
    Some((host, port))
}

fn parse_ip_addr(value: &str) -> Result<IpAddr, String> {
    let normalized = value.trim().trim_matches(['[', ']']);
    IpAddr::from_str(normalized).map_err(|_| format!("invalid bootstrap IP: {value}"))
}

fn parse_bootstrap_list(input: &str) -> Result<Vec<IpAddr>, String> {
    input
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .filter(|item| !item.is_empty())
        .map(parse_ip_addr)
        .collect()
}

fn parse_expected(input: &str) -> Vec<String> {
    input
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn matches_expected(answers: &[String], expected: &[String]) -> bool {
    if expected.is_empty() {
        return true;
    }
    expected.iter().all(|item| {
        answers
            .iter()
            .any(|answer| answer.eq_ignore_ascii_case(item))
    })
}

fn parse_timeout(input: &str) -> Result<Duration, String> {
    humantime::parse_duration(input.trim())
        .map_err(|err| format!("invalid timeout '{input}': {err}"))
}

fn parse_concurrency(input: &str) -> usize {
    input
        .trim()
        .parse::<usize>()
        .ok()
        .filter(|value| *value > 0)
        .unwrap_or(32)
        .min(256)
}

fn parse_record_type(input: &str) -> Result<RecordType, String> {
    RecordType::from_str(input.trim()).map_err(|_| format!("unsupported record type: {input}"))
}

fn connection_config(server: &ParsedServer, port: u16) -> Result<ConnectionConfig, String> {
    let protocol = protocol_config(server)?;
    let mut config = ConnectionConfig::new(protocol);
    config.port = port;
    Ok(config)
}

fn protocol_config(server: &ParsedServer) -> Result<ProtocolConfig, String> {
    match server.protocol.as_str() {
        "udp" => Ok(ProtocolConfig::Udp),
        "tcp" => Ok(ProtocolConfig::Tcp),
        "tls" => Ok(ProtocolConfig::Tls {
            server_name: Arc::from(server.host.as_str()),
        }),
        "https" => Ok(ProtocolConfig::Https {
            server_name: Arc::from(server.host.as_str()),
            path: Arc::from(server.path.as_deref().unwrap_or("/dns-query")),
        }),
        other => Err(format!("unsupported protocol: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIVE_TIMEOUT: Duration = Duration::from_secs(8);

    fn parse(input: &str) -> ParsedServer {
        parse_server_line(1, input, &[]).expect(input)
    }

    #[test]
    fn parses_bracketed_ipv6_udp_endpoint_without_losing_protocol_or_port() {
        let server = parse("udp://[2400:3200:baba::1]:53");

        assert_eq!(server.protocol, "udp");
        assert_eq!(server.host, "2400:3200:baba::1");
        assert_eq!(server.port, 53);
    }

    #[test]
    fn parses_https_endpoint_with_ipv6_bootstrap() {
        let server = parse("https://dns.alidns.com/dns-query [2400:3200::1]");

        assert_eq!(server.protocol, "https");
        assert_eq!(server.host, "dns.alidns.com");
        assert_eq!(server.path.as_deref(), Some("/dns-query"));
        assert_eq!(
            server.bootstrap,
            vec![IpAddr::from_str("2400:3200::1").unwrap()]
        );
    }

    #[test]
    fn preserves_transport_defaults_and_inline_bootstrap() {
        assert_eq!(
            (
                parse("192.0.2.1").protocol.as_str(),
                parse("192.0.2.1").port
            ),
            ("udp", 53)
        );
        let tcp = parse("tcp://[2001:db8::1]:1053");
        assert_eq!((tcp.protocol.as_str(), tcp.port), ("tcp", 1053));
        let tls = parse("dot://resolver.example 192.0.2.1");
        assert_eq!(
            (tls.protocol.as_str(), tls.host.as_str(), tls.port),
            ("tls", "resolver.example", 853)
        );
        assert_eq!(tls.bootstrap, ["192.0.2.1".parse::<IpAddr>().unwrap()]);
        let https = parse("doh://resolver.example/custom");
        assert_eq!(
            (https.protocol.as_str(), https.port, https.path.as_deref()),
            ("https", 443, Some("/custom"))
        );
    }

    #[tokio::test]
    async fn loopback_tcp_uses_dns_length_prefix() {
        use hickory_proto::rr::Record;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let size = stream.read_u16().await.unwrap();
            let mut payload = vec![0; size as usize];
            stream.read_exact(&mut payload).await.unwrap();
            let mut response = Message::from_bytes(&payload).unwrap();
            let owner = response.queries[0].name().clone();
            response.metadata.message_type = MessageType::Response;
            response.metadata.recursion_available = true;
            response.add_answer(Record::from_rdata(
                owner,
                30,
                RData::A(std::net::Ipv4Addr::new(192, 0, 2, 2).into()),
            ));
            let answer = response.to_bytes().unwrap();
            stream.write_u16(answer.len() as u16).await.unwrap();
            stream.write_all(&answer).await.unwrap();
        });
        let answers = lookup_server(
            &parse(&format!("tcp://{addr}")),
            "example.test",
            RecordType::A,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        server.await.unwrap();
        assert_eq!(answers, ["192.0.2.2"]);
    }

    #[tokio::test]
    async fn batch_streams_loopback_reply_and_reports_invalid_rows_independently() {
        use hickory_proto::rr::Record;
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut bytes = [0u8; 4096];
            let (size, peer) = socket.recv_from(&mut bytes).await.unwrap();
            let mut response = Message::from_bytes(&bytes[..size]).unwrap();
            let owner = response.queries[0].name().clone();
            response.metadata.message_type = MessageType::Response;
            response.metadata.recursion_available = true;
            response.add_answer(Record::from_rdata(
                owner,
                30,
                RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1).into()),
            ));
            socket
                .send_to(&response.to_bytes().unwrap(), peer)
                .await
                .unwrap();
        });
        let mut results = Vec::new();
        check_servers(
            BatchRequest {
                servers: format!("# ignored\n\nudp://{addr}\nhttps://"),
                domain: "example.test".into(),
                type_name: "A".into(),
                expected: "192.0.2.1".into(),
                bootstrap: String::new(),
                timeout: "2s".into(),
                concurrency: "2".into(),
            },
            |result| {
                results.push(result);
                true
            },
        )
        .await
        .unwrap();
        server.await.unwrap();

        results.sort_by_key(|result| result.line);
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].line, 3);
        assert_eq!(results[0].answers, ["192.0.2.1"]);
        assert!(results[0].error.is_none());
        assert_eq!(results[1].line, 4);
        assert!(results[1].error.is_some());
    }

    #[tokio::test]
    #[ignore = "requires access to the named public resolver"]
    async fn live_alidns_udp_ipv6_answers_a_record() {
        let answers = lookup_server(
            &parse("udp://[2400:3200:baba::1]:53"),
            "example.com",
            RecordType::A,
            LIVE_TIMEOUT,
        )
        .await
        .expect("AliDNS IPv6 UDP should answer");

        assert!(!answers.is_empty());
    }

    #[tokio::test]
    #[ignore = "requires access to the named public resolver"]
    async fn live_alidns_tcp_ipv4_answers_a_record() {
        let answers = lookup_server(
            &parse("tcp://223.5.5.5:53"),
            "example.com",
            RecordType::A,
            LIVE_TIMEOUT,
        )
        .await
        .expect("AliDNS IPv4 TCP should answer");

        assert!(!answers.is_empty());
    }

    #[tokio::test]
    #[ignore = "requires access to the named public resolver"]
    async fn live_alidns_dot_with_hostname_and_bootstrap_answers_a_record() {
        let answers = lookup_server(
            &parse("dot://dns.alidns.com:853 223.5.5.5"),
            "example.com",
            RecordType::A,
            LIVE_TIMEOUT,
        )
        .await
        .expect("AliDNS DoT should answer with valid system-trusted TLS");

        assert!(!answers.is_empty());
    }

    #[tokio::test]
    #[ignore = "requires access to the named public resolver"]
    async fn live_alidns_doh_with_hostname_and_bootstrap_answers_a_record() {
        let answers = lookup_server(
            &parse("https://dns.alidns.com/dns-query 223.5.5.5"),
            "example.com",
            RecordType::A,
            LIVE_TIMEOUT,
        )
        .await
        .expect("AliDNS DoH should answer with valid system-trusted TLS");

        assert!(!answers.is_empty());
    }

    #[tokio::test]
    #[ignore = "requires access to the named public resolver"]
    async fn live_dnspod_udp_ipv4_answers_a_record() {
        let answers = lookup_server(
            &parse("udp://119.29.29.29:53"),
            "example.com",
            RecordType::A,
            LIVE_TIMEOUT,
        )
        .await
        .expect("DNSPod IPv4 UDP should answer");

        assert!(!answers.is_empty());
    }

    #[tokio::test]
    #[ignore = "requires access to the named public resolver"]
    async fn live_dnspod_dot_with_hostname_and_bootstrap_answers_a_record() {
        let answers = lookup_server(
            &parse("dot://dot.pub:853 1.12.12.12"),
            "example.com",
            RecordType::A,
            LIVE_TIMEOUT,
        )
        .await
        .expect("DNSPod DoT should answer with valid system-trusted TLS");

        assert!(!answers.is_empty());
    }

    #[tokio::test]
    async fn failed_lookup_keeps_all_upstream_errors_for_copying() {
        let error = lookup_server(
            &parse("udp://127.0.0.1:9"),
            "example.com",
            RecordType::A,
            Duration::from_millis(200),
        )
        .await
        .expect_err("closed local UDP port should fail");

        assert!(error.contains("all upstream addresses failed for 127.0.0.1"));
        assert!(error.contains("127.0.0.1:9"));
        assert!(error.len() > "all upstream addresses failed for 127.0.0.1: 127.0.0.1:9: ".len());
    }
}
