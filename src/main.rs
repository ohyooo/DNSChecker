#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use std::collections::BTreeMap;

use dnschecker::dns::{check_servers, is_server_line, BatchRequest, CheckResult};
use gpui::{
    div, prelude::*, px, rgb, size, App, Application, ClipboardItem, Context, Entity, SharedString,
    Window, WindowBounds, WindowOptions,
};
use gpui_component::{
    input::{Input, InputEvent, InputState},
    Root,
};

const DEFAULT_SERVERS: &str = include_str!("../dns_list.txt");
const RECORD_TYPES: [&str; 6] = ["A", "AAAA", "CNAME", "MX", "NS", "TXT"];

struct Checker {
    servers: Entity<InputState>,
    domain: Entity<InputState>,
    expected: Entity<InputState>,
    bootstrap: Entity<InputState>,
    timeout: Entity<InputState>,
    concurrency: Entity<InputState>,
    edit: Entity<InputState>,
    edit_line: Option<usize>,
    record_type: &'static str,
    results: BTreeMap<u32, CheckResult>,
    running: bool,
    show_successes: bool,
    message: String,
    _server_changes: gpui::Subscription,
}

enum Event {
    Result(CheckResult),
    Finished(Result<(), String>),
}

fn field(
    window: &mut Window,
    cx: &mut Context<Checker>,
    value: &'static str,
) -> Entity<InputState> {
    cx.new(|cx| InputState::new(window, cx).default_value(value))
}

impl Checker {
    fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let servers = cx.new(|cx| {
            InputState::new(window, cx)
                .multi_line(true)
                .rows(8)
                .default_value(DEFAULT_SERVERS)
        });
        let server_changes = cx.subscribe(&servers, |this, _, ev: &InputEvent, cx| {
            if matches!(ev, InputEvent::Change) && !this.running {
                this.results.clear();
                this.show_successes = false;
                this.edit_line = None;
                this.message.clear();
                cx.notify();
            }
        });
        Self {
            servers,
            domain: field(window, cx, "google.com"),
            expected: field(window, cx, ""),
            bootstrap: field(window, cx, ""),
            timeout: field(window, cx, "5s"),
            concurrency: field(window, cx, "32"),
            edit: field(window, cx, ""),
            edit_line: None,
            record_type: "A",
            results: BTreeMap::new(),
            running: false,
            show_successes: false,
            message: String::new(),
            _server_changes: server_changes,
        }
    }

    fn start(&mut self, _: &gpui::ClickEvent, _: &mut Window, cx: &mut Context<Self>) {
        if self.running {
            return;
        }
        let request = BatchRequest {
            servers: self.servers.read(cx).value().to_string(),
            domain: self.domain.read(cx).value().to_string(),
            type_name: self.record_type.into(),
            expected: self.expected.read(cx).value().to_string(),
            bootstrap: self.bootstrap.read(cx).value().to_string(),
            timeout: self.timeout.read(cx).value().to_string(),
            concurrency: self.concurrency.read(cx).value().to_string(),
        };
        let (tx, rx) = async_channel::unbounded();
        self.running = true;
        self.edit_line = None;
        self.show_successes = false;
        self.results.clear();
        self.message.clear();

        // Hickory needs Tokio I/O and timers. Never block GPUI's event loop on DNS.
        if let Err(err) = std::thread::Builder::new()
            .name("dnschecker-resolver".into())
            .spawn(move || {
                let result = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|err| format!("DNS worker could not start: {err}"))
                    .and_then(|runtime| {
                        runtime.block_on(check_servers(request, |result| {
                            tx.try_send(Event::Result(result)).is_ok()
                        }))
                    });
                let _ = tx.try_send(Event::Finished(result));
            })
        {
            self.running = false;
            self.message = format!("无法启动 DNS 查询：{err}");
            cx.notify();
            return;
        }

        cx.spawn(async move |this, cx| {
            while let Ok(event) = rx.recv().await {
                let finished = matches!(&event, Event::Finished(_));
                if this
                    .update(cx, |this, cx| {
                        match event {
                            Event::Result(result) => {
                                this.results.insert(result.line, result);
                            }
                            Event::Finished(result) => {
                                this.running = false;
                                this.message = result.err().unwrap_or_default();
                            }
                        }
                        cx.notify();
                    })
                    .is_err()
                    || finished
                {
                    return;
                }
            }
            let _ = this.update(cx, |this, cx| {
                this.running = false;
                this.message = "DNS 查询中断".into();
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn save_row(&mut self, _: &gpui::ClickEvent, window: &mut Window, cx: &mut Context<Self>) {
        let Some(i) = self.edit_line.take() else {
            return;
        };
        let mut rows: Vec<_> = self
            .servers
            .read(cx)
            .value()
            .split('\n')
            .map(str::to_string)
            .collect();
        if let Some(row) = rows.get_mut(i) {
            *row = self.edit.read(cx).value().to_string();
            self.servers
                .update(cx, |state, cx| state.set_value(rows.join("\n"), window, cx));
        }
        cx.notify();
    }

    fn copy_successes(&mut self, _: &gpui::ClickEvent, _: &mut Window, cx: &mut Context<Self>) {
        let lines = self
            .results
            .values()
            .filter(|row| row.error.is_none())
            .map(|row| row.server.as_str())
            .collect::<Vec<_>>();
        if !lines.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(lines.join("\n")));
            self.message = format!("已复制 {} 条成功 DNS", lines.len());
            cx.notify();
        }
    }
}

fn button(
    id: impl Into<gpui::ElementId>,
    caption: impl Into<SharedString>,
) -> gpui::Stateful<gpui::Div> {
    div()
        .id(id)
        .px_3()
        .py_1()
        .rounded_md()
        .bg(rgb(0xe2e8f0))
        .hover(|style| style.bg(rgb(0xcbd5e1)))
        .cursor_pointer()
        .child(caption.into())
}

fn labeled(label: &'static str, state: &Entity<InputState>, running: bool) -> impl IntoElement {
    div()
        .flex()
        .flex_col()
        .flex_1()
        .min_w(px(145.))
        .gap_1()
        .child(label)
        .child(Input::new(state).disabled(running))
}

impl Render for Checker {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let source = self.servers.read(cx).value();
        let total = source.lines().filter(|line| is_server_line(line)).count();
        let ok = self
            .results
            .values()
            .filter(|result| result.error.is_none())
            .count();

        let fields = div()
            .flex()
            .flex_wrap()
            .gap_3()
            .child(labeled("检测域名", &self.domain, self.running))
            .child(labeled("预期结果（可选）", &self.expected, self.running))
            .child(labeled(
                "Bootstrap DNS（可选）",
                &self.bootstrap,
                self.running,
            ))
            .child(labeled("超时", &self.timeout, self.running))
            .child(labeled("并发数", &self.concurrency, self.running));

        let types = div()
            .flex()
            .gap_2()
            .items_center()
            .child("记录类型")
            .children(RECORD_TYPES.into_iter().map(|record| {
                button(record, record)
                    .when(record == self.record_type, |el| {
                        el.bg(rgb(0x1d4ed8)).text_color(rgb(0xffffff))
                    })
                    .when(!self.running, |el| {
                        el.on_click(cx.listener(move |this, _, _, cx| {
                            this.record_type = record;
                            cx.notify();
                        }))
                    })
            }));

        let table = div()
            .id("results")
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .child(
                div()
                    .flex()
                    .gap_3()
                    .px_2()
                    .py_1()
                    .bg(rgb(0xe2e8f0))
                    .child(div().w(px(48.)).child("行号"))
                    .child(div().flex_1().child("DNS 列表（点击编辑）"))
                    .child(div().w(px(90.)).child("耗时 (ms)"))
                    .child(div().flex_1().child("DNS 结果")),
            )
            .children(source.lines().enumerate().map(|(i, server)| {
                let result = self.results.get(&((i + 1) as u32));
                let (latency, answer) = match result {
                    Some(row) => {
                        let answer = row
                            .error
                            .as_ref()
                            .map(|e| {
                                if e.to_ascii_lowercase().contains("timeout") {
                                    "timeout".into()
                                } else {
                                    "error".into()
                                }
                            })
                            .unwrap_or_else(|| {
                                if row.answers.is_empty() {
                                    "<empty>".into()
                                } else {
                                    row.answers.join(", ")
                                }
                            });
                        (format!("{:.2}", row.duration_ms), answer)
                    }
                    None if self.running && is_server_line(server) => ("…".into(), "检测中".into()),
                    None => (String::new(), String::new()),
                };
                let error = result.and_then(|row| row.error.clone());
                let row = div()
                    .flex()
                    .gap_3()
                    .items_center()
                    .px_2()
                    .py_1()
                    .when(i % 2 == 0, |el| el.bg(rgb(0xf1f5f9)))
                    .child(div().w(px(48.)).child((i + 1).to_string()))
                    .child(
                        div()
                            .id(("server", i))
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .when(!self.running, |el| {
                                el.cursor_pointer().on_click(cx.listener(
                                    move |this, _, window, cx| {
                                        let line = this
                                            .servers
                                            .read(cx)
                                            .value()
                                            .lines()
                                            .nth(i)
                                            .unwrap_or_default()
                                            .to_string();
                                        this.edit_line = Some(i);
                                        this.edit.update(cx, |state, cx| {
                                            state.set_value(line, window, cx);
                                            state.focus(window, cx);
                                        });
                                        cx.notify();
                                    },
                                ))
                            })
                            .child(server.to_string()),
                    )
                    .child(div().w(px(90.)).child(latency))
                    .child(
                        div()
                            .id(("answer", i))
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .when_some(error, |el, error| {
                                el.cursor_pointer()
                                    .text_color(rgb(0xb91c1c))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            error.clone(),
                                        ));
                                        this.message = "已复制完整错误".into();
                                        cx.notify();
                                    }))
                            })
                            .child(answer),
                    );
                div().child(row).when(self.edit_line == Some(i), |el| {
                    el.child(
                        div()
                            .flex()
                            .gap_2()
                            .p_2()
                            .items_center()
                            .child(div().flex_1().child(Input::new(&self.edit)))
                            .child(button("save-row", "保存").on_click(cx.listener(Self::save_row)))
                            .child(button("cancel-row", "取消").on_click(cx.listener(
                                |this, _, _, cx| {
                                    this.edit_line = None;
                                    cx.notify();
                                },
                            ))),
                    )
                })
            }));

        let successes = div()
            .id("successes")
            .max_h(px(115.))
            .overflow_y_scroll()
            .p_2()
            .bg(rgb(0xf1f5f9))
            .children(
                self.results
                    .values()
                    .filter(|row| row.error.is_none())
                    .map(|row| div().child(row.server.clone())),
            );

        div()
            .flex()
            .flex_col()
            .size_full()
            .gap_3()
            .p_4()
            .bg(rgb(0xf8fafc))
            .text_color(rgb(0x0f172a))
            .child(div().text_xl().child("DNSChecker"))
            .child(fields)
            .child(types)
            .child(
                div()
                    .text_sm()
                    .child("批量编辑（每行一个 DNS，# 开头为注释）"),
            )
            .child(Input::new(&self.servers).disabled(self.running))
            .child(
                div()
                    .flex()
                    .gap_3()
                    .items_center()
                    .child(
                        button(
                            "run",
                            if self.running {
                                "检测中…"
                            } else {
                                "检测"
                            },
                        )
                        .when(!self.running, |el| el.on_click(cx.listener(Self::start))),
                    )
                    .child(format!("成功 {ok}/{total} · 已检测 {}", self.results.len()))
                    .child(
                        button("copy-success", "复制成功 DNS")
                            .when(ok > 0, |el| el.on_click(cx.listener(Self::copy_successes))),
                    )
                    .child(
                        button(
                            "show-success",
                            if self.show_successes {
                                "隐藏成功列表"
                            } else {
                                "展开成功列表"
                            },
                        )
                        .when(ok > 0, |el| {
                            el.on_click(cx.listener(|this, _, _, cx| {
                                this.show_successes = !this.show_successes;
                                cx.notify();
                            }))
                        }),
                    )
                    .child(self.message.clone()),
            )
            .when(self.show_successes && ok > 0, |el| el.child(successes))
            .child(table)
    }
}

fn main() {
    Application::new().run(|cx: &mut App| {
        gpui_component::init(cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::centered(size(px(1060.), px(800.)), cx)),
            titlebar: Some(gpui::TitlebarOptions {
                title: Some("DNSChecker".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        if let Err(err) = cx.open_window(options, |window, cx| {
            let checker = cx.new(|cx| Checker::new(window, cx));
            cx.new(|cx| Root::new(checker, window, cx))
        }) {
            eprintln!("DNSChecker could not open its window: {err}");
            cx.quit();
            return;
        }
        cx.activate(true);
    })
}
