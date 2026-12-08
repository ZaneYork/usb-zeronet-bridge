# USB-ZeroNet-Bridge 完整需求文档 (PRD & SRS)

**版本**: v2.0（Tailscale + RustDesk/SSH + USB AOA 轻量重构版）

## 1. 架构目标
- **互联网侧（Tailscale）**：Android 手机直接运行官方 Tailscale（WireGuard 加密 + DERP 穿透 + Tailnet ACL），淘汰自研中继与自研加密握手。
- **USB 侧（抗一般扫描分析）**：`pc-bridge` 基于 USB AOA 2.0 原始 Bulk 端点通信，不创建虚拟网卡、不产生虚拟 IP、不改系统路由表、自身零监听端口。
- **远程控制复用与分流**：
  - 手机本机：Tailscale IP 默认端口（RustDesk `21118` / Termux SSH `8022`）。
  - 离线 PC：`android-gateway` 监听独立端口 `31118` → USB → PC `127.0.0.1:21118`（RustDesk 直连）；`32222` → USB → PC `127.0.0.1:22`（OpenSSH）。
- **受控隔离上网**：Electron `pc-isolated-browser` 经匿名 `stdin/stdout` 管道 → `pc-bridge` → USB AOA → Android `OkHttp`，不向 PC 其他应用暴露代理。

## 2. 验收门禁 (T1 ~ T4)
- **T1 跨语言互通**：Rust / Kotlin / JS 三方共用 `testvectors/wire_frames.json`。
- **T2 无硬件端到端转发与零端口**：Linux (`ss`) + Windows (`netstat`) 双平台断言 `pc-bridge` 零监听端口、白名单 TCP 双向回显与 `stdio-bridge` HTTP 200。
- **T3 白名单防护**：非白名单目标转发请求必须被 `pc-bridge` 拒绝（`ForwardAck { accepted: false }`）。
- **T4 Android 构建与发布**：内置 Gradle 8.7 Wrapper 编译 Debug APK，模拟器验证无配件降级提示，自动发布至 GitHub Release (`latest-ci`)。
