package com.zeronet.bridge

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * Listens ONLY on the Android device's Tailscale CGNAT IP (100.64.0.0/10) on dedicated
 * high ports so controlling the Android phone itself (21118 / 8022) never conflicts with
 * controlling the offline PC:
 *   - Tailscale:31118 -> USB AOA -> Offline PC 127.0.0.1:21118 (RustDesk Direct)
 *   - Tailscale:32222 -> USB AOA -> Offline PC 127.0.0.1:22    (OpenSSH)
 */
class TailscalePortForwarder(
    private val scope: CoroutineScope,
    private val sendUsbFrame: (WireFrame) -> Unit
) {
    private val nextChannelId = AtomicInteger(100)
    private val activeSockets = ConcurrentHashMap<Int, Socket>()
    private val serverSockets = mutableListOf<ServerSocket>()

    fun start(rustdeskPort: Int = 31118, sshPort: Int = 32222): String {
        val bindAddr = findTailscaleAddress() ?: InetAddress.getByName("127.0.0.1")
        startListener(bindAddr, rustdeskPort, "127.0.0.1:21118")
        startListener(bindAddr, sshPort, "127.0.0.1:22")
        return bindAddr.hostAddress ?: "127.0.0.1"
    }

    private fun startListener(bindAddr: InetAddress, listenPort: Int, pcTarget: String) {
        scope.launch(Dispatchers.IO) {
            runCatching {
                val server = ServerSocket(listenPort, 16, bindAddr)
                synchronized(serverSockets) { serverSockets.add(server) }
                while (!server.isClosed) {
                    val sock = server.accept()
                    val chId = nextChannelId.getAndIncrement()
                    activeSockets[chId] = sock

                    val openMsg = JSONObject()
                        .put("type", "OpenForward")
                        .put("channel_id", chId)
                        .put("target", pcTarget)
                        .toString()
                        .toByteArray(Charsets.UTF_8)
                    sendUsbFrame(WireFrame(0, WireFrame.STREAM_CONTROL, WireFrame.FLAG_SYN, openMsg))

                    scope.launch(Dispatchers.IO) {
                        val buf = ByteArray(16384)
                        try {
                            val input = sock.getInputStream()
                            while (true) {
                                val n = input.read(buf)
                                if (n <= 0) break
                                sendUsbFrame(
                                    WireFrame(chId, WireFrame.STREAM_TCP_FORWARD, 0, buf.copyOf(n))
                                )
                            }
                        } catch (_: Exception) {
                        } finally {
                            closeChannel(chId, notifyPc = true)
                        }
                    }
                }
            }
        }
    }

    fun onUsbForwardData(channelId: Int, payload: ByteArray) {
        val sock = activeSockets[channelId] ?: return
        runCatching {
            val out = sock.getOutputStream()
            out.write(payload)
            out.flush()
        }.onFailure {
            closeChannel(channelId, notifyPc = true)
        }
    }

    fun onControlMessage(payload: ByteArray) {
        runCatching {
            val obj = JSONObject(String(payload, Charsets.UTF_8))
            when (obj.optString("type")) {
                "ForwardAck" -> {
                    if (!obj.optBoolean("accepted", false)) {
                        closeChannel(obj.getInt("channel_id"), notifyPc = false)
                    }
                }
                "CloseChannel" -> {
                    closeChannel(obj.getInt("channel_id"), notifyPc = false)
                }
            }
        }
    }

    private fun closeChannel(channelId: Int, notifyPc: Boolean) {
        activeSockets.remove(channelId)?.let { runCatching { it.close() } }
        if (notifyPc) {
            val closeMsg = JSONObject()
                .put("type", "CloseChannel")
                .put("channel_id", channelId)
                .toString()
                .toByteArray(Charsets.UTF_8)
            sendUsbFrame(WireFrame(0, WireFrame.STREAM_CONTROL, WireFrame.FLAG_FIN, closeMsg))
        }
    }

    fun stop() {
        synchronized(serverSockets) {
            serverSockets.forEach { runCatching { it.close() } }
            serverSockets.clear()
        }
        activeSockets.values.forEach { runCatching { it.close() } }
        activeSockets.clear()
    }

    companion object {
        /** Detects Tailscale CGNAT IPv4 address in 100.64.0.0/10 */
        fun findTailscaleAddress(): InetAddress? {
            return runCatching {
                val ifaces = NetworkInterface.getNetworkInterfaces()?.toList() ?: return null
                for (iface in ifaces) {
                    if (!iface.isUp || iface.isLoopback) continue
                    for (addr in iface.inetAddresses.toList()) {
                        if (addr is Inet4Address) {
                            val b = addr.address
                            val first = b[0].toInt() and 0xFF
                            val second = b[1].toInt() and 0xFF
                            if (first == 100 && second in 64..127) {
                                return addr
                            }
                        }
                    }
                }
                null
            }.getOrNull()
        }
    }
}
