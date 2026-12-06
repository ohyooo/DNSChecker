# DNSChecker

使用 GPUI 的桌面 DNS 检测工具。支持批量编辑服务器、并发查询并实时查看每条记录的耗时、答案或错误。运行不需要 Node.js 或 WebView。

- 支持 UDP、TCP、DoT、DoH；不会擅自切换协议。
- 支持 A、AAAA、CNAME、MX、NS、TXT，以及预期应答、Bootstrap DNS、超时和并发设置。
- `dns_list.txt` 是应用内置的默认列表。界面支持整表粘贴和点击单行编辑。
- 点击错误可复制完整原因。成功列表可查看及复制，复制内容可直接作为下一轮输入。

## 构建与启动

使用 Rust stable。Linux 需要图形会话、Vulkan 驱动及 GPUI 的 X11/Wayland 与字体开发库。例如 Ubuntu：

```sh
sudo apt-get install libfontconfig1-dev libfreetype-dev libwayland-dev libxcb1-dev libxkbcommon-dev libxkbcommon-x11-dev libx11-xcb-dev libvulkan-dev
cargo run --locked
```

macOS 使用 Xcode；Windows 使用 MSVC C++ 构建工具。GitHub Actions 配置为构建 Linux x64、macOS ARM64 和 Windows x64 的可执行文件，不再运行 Tauri 打包流程。

```sh
cargo test --locked --no-default-features --lib
```

默认测试不依赖外网；另有需能访问指定公开 DNS 服务器的集成测试，可在合适的网络手动运行：

```sh
cargo test --locked --no-default-features --lib -- --ignored
```

协议和 TLS 验证约定见 [架构说明](docs/architecture.md)。
