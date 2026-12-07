# USB-ZeroNet-Bridge

零网络痕迹的 Android USB 点对点远程控制、隧道支撑与受控隔离浏览器系统。

## 核心特性

1. **零虚拟 IP / 零网络痕迹传输**：
   - 基于 **USB AOA 2.0（Android Open Accessory）** 与 PC 端 `libusb`（Rust `rusb`）直接操作 USB Bulk IN/OUT 端点。
   - **不创建** RNDIS / CDC-NCM / TUN / TAP 虚拟网卡，**不配置**任何 IP 或路由表，**不监听** `127.0.0.1` 或 `0.0.0.0` 端口。
   - 免 Root、无需在 Android 端开启 ADB 调试。
2. **多路复用与远程控制**：
   - 单条 USB Bulk 管道上运行自定义二进制帧多路复用器（`FrameHeader` + `ChannelId`）。
   - 支持 **远程桌面控制**（屏幕采集 + Zstd 增量帧 + 键鼠注入）、**远程交互终端**（`portable-pty`）、**受控点对点流隧道**。
   - 外部控制端通过公网加密中继（`relay-server`，WSS + X25519/ChaCha20-Poly1305 端到端加密）接入 Android 网关。
3. **受控程序隔离上网（不暴露给 PC 其他应用）**：
   - **跨平台方案（`pc-isolated-browser/`）**：Electron 主进程通过匿名 `stdin/stdout` 管道拉起 `pc-host --stdio-bridge`，在进程内通过 `protocol.handle('http'/'https')` 拦截所有网页请求并走 USB 隧道由 Android 代理执行。PC 宿主机无任何监听端口。
   - **Linux 强隔离方案（`pc-host/src/isolated_browser.rs`）**：利用 `unshare(CLONE_NEWNET)` + `socketpair()` 继承文件描述符，在独立网络命名空间中运行完整版 Chromium/Firefox，宿主机与命名空间完全隔离。

## 目录结构

```text
usb-zeronet-bridge/
├── Cargo.toml                  # Rust 工作空间配置
├── docs/
│   └── PRD_SRS.md              # 完整产品与软件需求规格说明书
├── crates/
│   ├── proto/                  # 二进制帧协议、多路复用、HTTP-over-USB 编解码与 E2EE 信封
│   ├── pc-host/                # PC 端核心守护进程（USB AOA、Mux、PTY、桌面采集、隔离浏览器启动器）
│   └── relay-server/           # 公网 WSS 盲转发中继服务端
├── android-gateway/            # Android Kotlin 网关应用（USB AOA + OkHttp 中继 + 网页代理执行器）
├── pc-isolated-browser/        # 跨平台 Electron 受控隔离浏览器（进程内协议拦截，零本机端口）
├── controller-web/             # 外部控制端 Web 界面（远程桌面画布 + 键鼠控制 + 远程终端）
└── scripts/
    └── verify_protocol.mjs     # 协议编解码与中继路由自动化验证脚本
```

## 快速开始

### 1. 验证协议与中继逻辑（无需硬件即可在本地测试）

```bash
node scripts/verify_protocol.mjs
```

### 2. 编译 Rust 工作空间

```bash
# Linux (UOS / 统信 / 麒麟 / Debian / Ubuntu) 需先安装 libusb 开发库:
# sudo apt install libusb-1.0-0-dev pkg-config
cargo build --release
```

### 3. 启动公网中继（有公网 IP 的服务器）

```bash
./target/release/relay-server --listen 0.0.0.0:8443
```

### 4. 部署 Android 网关

1. 使用 Android Studio 打开 `android-gateway/` 并编译安装到手机。
2. 在 App 内配置中继地址（例如 `wss://relay.example.com:8443`）与设备 ID。
3. 使用 USB 数据线连接手机与离线 PC，授权 USB 配件访问权限。

### 5. 启动离线 PC 端核心与受控浏览器

```bash
# 模式 A：启动完整守护进程（支持远程桌面、PTY 终端与隔离浏览器）
./target/release/pc-host --device-id my-offline-pc

# 模式 B：启动跨平台受控隔离浏览器（Electron，自动通过匿名管道拉起 pc-host）
cd pc-isolated-browser && npm install && npm start
```
