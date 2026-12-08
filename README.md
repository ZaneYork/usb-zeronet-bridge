# USB-ZeroNet-Bridge (v2.0.0)

基于 **Tailscale + RustDesk / OpenSSH + USB AOA 2.0** 的轻量级离线 PC 远程控制与受控隔离浏览器桥接工具。

详细需求规格见 [`docs/PRD_SRS.md`](docs/PRD_SRS.md)。

## 端口分流（区分控制安卓本机 vs 离线 PC）

在 Android 手机安装官方 Tailscale App 后，手机获得唯一 Tailnet IP（如 `100.x.y.z`）：

| 目标设备 | 外部连接地址 | 流量路径 | 使用方式 |
| :--- | :--- | :--- | :--- |
| **Android 手机本机（桌面）** | `100.x.y.z:21118` | 直连手机端 RustDesk App | RustDesk 输入 `100.x.y.z` |
| **Android 手机本机（终端）** | `100.x.y.z:8022` | 直连手机端 Termux SSH | `ssh -p 8022 100.x.y.z` |
| **离线 PC（远程桌面）** | `100.x.y.z:31118` | `android-gateway` → USB AOA → PC `127.0.0.1:21118` | RustDesk 输入 `100.x.y.z:31118` |
| **离线 PC（远程终端/隧道）** | `100.x.y.z:32222` | `android-gateway` → USB AOA → PC `127.0.0.1:22` | `ssh -p 32222 user@100.x.y.z` |

## 核心设计特点

1. **零重复造轮子**：公网穿透与端到端加密由 Tailscale（WireGuard + ACL）负责；远程桌面与键鼠由 RustDesk 负责；远程终端与动态隧道由 OpenSSH 负责。
2. **USB 侧无网卡痕迹**：`pc-bridge` 通过 USB AOA 2.0 Bulk 端点点对点通信，不创建虚拟网卡、不产生新 IP、不改路由表、自身零监听端口（Linux `ss` / Windows `netstat` 双平台 CI 门禁断言）。
3. **白名单防护**：`pc-bridge` 仅允许转发至显式 `--allow-target` 白名单（默认 `127.0.0.1:21118` 与 `127.0.0.1:22`），拒绝非白名单目标探测。
4. **受控程序隔离上网**：`pc-isolated-browser`（Electron）通过匿名 `stdin/stdout` 管道拉起 `pc-bridge --stdio-bridge`，经 USB 由 Android `OkHttp` 代发网页请求，不暴露给 PC 其他应用。

## 快速部署

1. **Android 手机**：安装官方 Tailscale 与 `latest-ci` Release 中的 `android-gateway-debug.apk`。
2. **离线 PC**：
   - 安装 RustDesk（设置允许直连访问）与 OpenSSH Server（仅监听 `127.0.0.1`）。
   - 插上 USB 数据线并运行 `pc-bridge`（默认放行 `127.0.0.1:21118` 和 `127.0.0.1:22`）。
   - 需要隔离浏览网页时启动 `pc-isolated-browser`。
