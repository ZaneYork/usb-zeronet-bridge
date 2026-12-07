# USB-ZeroNet-Bridge

零网络痕迹的 Android USB 点对点远程控制、隧道支撑与受控隔离浏览器系统（v0.2.0）。

详细需求规格与安全约束见 [`docs/PRD_SRS.md`](docs/PRD_SRS.md)。

## 已实现并纳入 CI 门禁的核心能力

1. **零虚拟 IP / 零宿主机监听端口（T2 门禁）**：
   - 真实硬件模式基于 **USB AOA 2.0 + `rusb`** 直接读写 Bulk IN/OUT 端点，不创建虚拟网卡，不绑定任何 `127.0.0.1` / `0.0.0.0` 端口。
   - 提供 `--mock-usb` 无硬件回环模式，CI 中通过 `ss -tulnp` 断言 `pc-host` 零监听端口。
2. **中继鉴权 + 真实 X25519 / ChaCha20-Poly1305 E2EE（T3 门禁）**：
   - `relay-server` 强制校验 `--auth-token`，拒绝未鉴权连接（Close 4001）。
   - 离线 PC 与控制端在建连后通过 X25519 + SHA-256 KDF 派生会话密钥，对 PTY 与远程桌面帧进行 ChaCha20-Poly1305 端到端加密，CI 抓包断言中继侧不可见明文。
3. **跨语言线协议互通与异常帧重同步（T1 门禁）**：
   - Rust (`cargo test`)、Kotlin (`gradle testDebugUnitTest`) 与 JS (`scripts/verify_protocol.mjs`) 共同消费 `testvectors/wire_frames.json`。
   - Rust 与 Kotlin 解码器均支持魔数重同步、`16 MiB` 长度上限校验与坏帧恢复（Kotlin 为 `O(n)` 滑动缓冲）。
4. **远程桌面 1fps Zstd 闭环（T4 门禁）与 PTY 生命周期管理**：
   - `pc-host` 1fps 产出 Zstd 压缩的 `ScreenFrame`（当前默认使用确定性测试画面以支持无头 CI 闭环，后续按目标桌面环境接入 XShm/PipeWire/DXGI 采集）；`PtyResize` 与 `CloseChannel` 回收子进程已完整实现。
5. **受控隔离浏览器（R4）**：
   - Electron 主进程通过匿名 `stdin/stdout` 管道拉起 `pc-host`（兼容 Windows `.exe`、具备 `ENOENT` 防崩溃与 30s 请求超时），超 16 MiB 请求由 `pc-host` 返回 HTTP 413。
   - Linux 下 `isolated_browser.rs` 通过 `unshare(CLONE_NEWNET)` + `socketpair` 宿主机异步桥接接入 USB 通道。

## CI 产物与无鉴权下载

每次推送至 `main`/`master` 且全部 T1–T5 门禁通过后，CI 会自动将 `android-gateway-debug.apk` 以及 Linux/Windows 版 `pc-host`、`relay-server` 发布到仓库的 **Releases (`latest-ci`)**，无需登录 GitHub 即可直接下载装机。
