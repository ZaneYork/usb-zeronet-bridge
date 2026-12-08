# USB-ZeroNet-Bridge (v0.2.1)

零网络痕迹的 Android USB 点对点远程控制、隧道支撑与受控隔离浏览器系统。

详细需求规格与安全约束见 [`docs/PRD_SRS.md`](docs/PRD_SRS.md)。

## v0.2.1 核心安全与功能闭环

1. **零虚拟 IP / 零宿主机监听端口（Linux + Windows 双平台 T2 门禁）**：
   - 真实硬件模式基于 **USB AOA 2.0 + `rusb`** 直接读写 Bulk IN/OUT 端点。
   - CI 在 Linux（`ss -tulnp`）与 Windows（`netstat -ano`）双平台上均断言 `pc-host` 零监听端口。
2. **中继鉴权 + 双向密钥/Nonce 分离 E2EE + 防重放 + Ed25519 防 MITM（T3 门禁）**：
   - `relay-server` 强制校验 `--auth-token`（`clap` 已启用 `env` feature）。
   - 控制端与 `pc-host` 均使用 **Ed25519 身份密钥** 对 X25519 临时公钥握手签名，`pc-host` 通过 `--pinned-controller-pubkey` 强制固定对端公钥（未配置时默认拒绝连接），彻底阻断中继 MITM。
   - 会话密钥按方向派生两把独立密钥（`zeronet-e2ee-v2-c2h` / `zeronet-e2ee-v2-h2c`）并附加 4 字节方向前缀（`C2H\0` / `H2C\0`），消除双向 Nonce 复用；接收端内置 64 包滑动防重放窗口（`ReplayWindow`）。
3. **跨语言线协议互通（T1 门禁）**：
   - Rust (`cargo test`)、Kotlin (`./gradlew testDebugUnitTest`) 与 JS (`scripts/verify_protocol.mjs`) 共同验证 `testvectors/wire_frames.json`。
4. **远程桌面与输入注入（T4 门禁）**：
   - **Windows**：已实现真实 **Win32 GDI (`BitBlt` + `GetDIBits`)** 抓屏与 **Win32 `SendInput`** 键鼠注入，`ScreenFrame.source` 显式标记为 `"win32-gdi"`。
   - **无头 CI / Linux**：仅在显式传入 `--allow-synthetic-screen` 时回退至测试图案并诚实标记 `source: "synthetic-test-pattern"`，不冒充真实抓屏。
   - 已移除旧版未适配 E2EE 的 `controller-web/index.html`，统一由支持完整 v0.2.1 协议的 Node.js 参考控制端（`scripts/e2e_gate.mjs`）驱动验收。
5. **受控隔离浏览器（R4）与 Android 网关（T5）**：
   - Electron 受控浏览器通过匿名 `stdin/stdout` 管道拉起 `pc-host`（支持 Windows `.exe`、防 `ENOENT` 崩溃、30s 超时、超 16 MiB 返回 413）。
   - `android-gateway/` 内置官方 Gradle 8.7 Wrapper，CI 自动发布无鉴权可下载的 `latest-ci` Release（APK + Linux/Windows 二进制）。
