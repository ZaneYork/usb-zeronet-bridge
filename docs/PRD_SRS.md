# USB-ZeroNet-Bridge 完整需求文档 (PRD & SRS)

**版本**: v1.1（对应 P0 安全与闭环修复版）

## 1. 核心目标与安全硬约束 (SEC-01 ~ SEC-05)

| 约束编号 | 约束名称 | 具体要求 | CI / 回归验证方式 |
| :--- | :--- | :--- | :--- |
| SEC-01 | 零虚拟网卡与零 IP | PC 侧严禁创建 RNDIS / NCM / TUN / TAP 虚拟网卡或分配虚拟 IP | 连接前后 `ip addr` / `ipconfig` 无变化 |
| SEC-02 | 零宿主机监听端口 | `pc-host` 进程不得监听任何 TCP/UDP 端口（含 `127.0.0.1`） | T2 CI 门禁检查 `pc-host` 进程无 `LISTEN` 套接字 |
| SEC-03 | 进程级上网隔离 | 仅受控浏览器通过匿名管道 / 独立 `CLONE_NEWNET` 命名空间经 USB 联网 | 其他 PC 进程无法探测或借道代理 |
| SEC-04 | 中继鉴权 + 端到端加密 | 中继强制校验 `auth_token`；控制端与离线 PC 经 X25519 协商会话密钥并用 ChaCha20-Poly1305 加密载荷 | T3 CI 门禁断言未鉴权连接被拒、中继抓包无明文 |
| SEC-05 | 免 Root 运行 | Android 端基于 USB AOA 2.0，无需 Root 与强制开启 ADB | 真机 AOA 授权 + 模拟器降级提示 (T5) |

## 2. 二进制线协议规格 (Wire Protocol)

固定 12 字节帧头 + 变长载荷（上限 16 MiB）：
- `magic` (2B): `0x5A 0x4E` (`"ZN"`)
- `channel_id` (4B BE `u32`): `0` 为控制信令通道，`>0` 为业务流通道
- `stream_type` (1B): `0x01` Control | `0x02` RemoteDesktop | `0x03` PtyTerminal | `0x04` HttpProxy | `0x05` TunnelStream
- `flags` (1B): `0x01` SYN | `0x02` ACK | `0x04` FIN | `0x08` E2EE_ENCRYPTED
- `length` (4B BE `u32`): 载荷字节数（`<= 16 MiB`）

异常与同步恢复：解码器遇到非 `0x5A 0x4E` 前缀字节、未知 `stream_type` 或越界 `length` 时，必须消费坏字节并向后重同步，禁止死锁或 OOM。

## 3. 验收门禁 (T1 ~ T5)

- **T1 跨语言互通**：Rust (`cargo test`)、Kotlin (`gradle testDebugUnitTest`)、Node/JS (`scripts/verify_protocol.mjs`) 共同消费 `testvectors/wire_frames.json`。
- **T2 无硬件端到端**：`relay-server` + `pc-host --mock-usb` + 控制端三段跑通，验证 PTY 回显、HTTP 200 与 `pc-host` 零监听端口。
- **T3 鉴权 + E2EE**：无合法 token 的控制端被中继拒绝；中继抓包确认 PTY/桌面明文不会出现在中继链路上。
- **T4 远程桌面最小闭环**：`pc-host` 以 1fps 采集并 Zstd 压缩 `ScreenFrame`，控制端解密解压并断言像素非空。
- **T5 Android 降级路径**：无 USB 配件时 UI 清晰提示并安全降级，不崩溃；APK 自动发布至 GitHub Release 便于无鉴权下载。
