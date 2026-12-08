package com.zeronet.bridge

import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.io.IOException
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * Listens ONLY on the Android device's Tailscale CGNAT IP (100.64.0.0/10) on dedicated
 * high ports (31118 -> PC RustDesk 21118, 32222 -> PC SSH 22).
 * v2.3.2: Per-channel non-blocking write queue so slow remote clients never stall USB readLoop.
 */
class TailscalePortForwarder(
    private val scope: CoroutineScope,
    sendUsbFrame: (WireFrame) -> Boolean,
    private val onListenerError: (String) -> Unit = {}
) {
    private data class ForwardConn(
        val socket: Socket,
        val writeQueue: Channel<ByteArray>
    )

    @Volatile
    private var usbSender: (WireFrame) -> Boolean = sendUsbFrame

    private val nextChannelId = AtomicInteger(100)
    private val activeConns = ConcurrentHashMap<Int, ForwardConn>()
    private val serverSockets = mutableListOf<ServerSocket>()
    val errorCount = AtomicInteger(0)
    @Volatile
    var boundHost: String = "127.0.0.1"
        private set

    fun updateUsbSender(newSender: (WireFrame) -> Boolean) {
        usbSender = newSender
    }

    fun closeActiveClientSocketsOnly() {
        val keys = activeConns.keys.toList()
        for (k in keys) {
            activeConns.remove(k)?.let {
                it.writeQueue.close()
                runCatching { it.socket.close() }
            }
        }
    }

    fun start(
        rustdeskPort: Int = 31118,
        sshPort: Int = 32222,
        bindAddrOverride: InetAddress? = null
    ): String {
        val bindAddr = bindAddrOverride ?: findTailscaleAddress() ?: InetAddress.getByName("127.0.0.1")
        boundHost = bindAddr.hostAddress ?: "127.0.0.1"
        startListener(bindAddr, rustdeskPort, "127.0.0.1:21118")
        if (sshPort > 0) {
            startListener(bindAddr, sshPort, "127.0.0.1:22")
        }
        return boundHost
    }

    fun startSingleListener(bindAddr: InetAddress, listenPort: Int, pcTarget: String): Int {
        val server = ServerSocket(listenPort, 16, bindAddr)
        synchronized(serverSockets) { serverSockets.add(server) }
        val actualPort = server.localPort
        launchAcceptLoop(server, pcTarget)
        return actualPort
    }

    private fun startListener(bindAddr: InetAddress, listenPort: Int, pcTarget: String) {
        scope.launch(Dispatchers.IO) {
            val server = try {
                ServerSocket(listenPort, 16, bindAddr).also {
                    synchronized(serverSockets) { serverSockets.add(it) }
                }
            } catch (e: Exception) {
                errorCount.incrementAndGet()
                val msg = "监听 ${bindAddr.hostAddress}:$listenPort 失败: ${e.message}"
                logError(msg, e)
                onListenerError(msg)
                return@launch
            }
            launchAcceptLoop(server, pcTarget)
        }
    }

    private fun launchAcceptLoop(server: ServerSocket, pcTarget: String) {
        scope.launch(Dispatchers.IO) {
            while (!server.isClosed) {
                val sock = try {
                    server.accept()
                } catch (e: SocketException) {
                    if (server.isClosed) break
                    errorCount.incrementAndGet()
                    logError("accept() SocketException on port ${server.localPort}", e)
                    continue
                } catch (e: Exception) {
                    if (server.isClosed) break
                    errorCount.incrementAndGet()
                    logError("accept() unexpected error on port ${server.localPort}", e)
                    continue
                }

                handleAcceptedSocket(sock, pcTarget)
            }
        }
    }

    private fun handleAcceptedSocket(sock: Socket, pcTarget: String) {
        runCatching { sock.tcpNoDelay = true }
        val chId = nextChannelId.getAndIncrement()
        val writeQueue = Channel<ByteArray>(capacity = 128)
        activeConns[chId] = ForwardConn(sock, writeQueue)

        val openMsg = JSONObject()
            .put("type", "OpenForward")
            .put("channel_id", chId)
            .put("target", pcTarget)
            .toString()
            .toByteArray(Charsets.UTF_8)

        val openOk = try {
            usbSender(WireFrame(0, WireFrame.STREAM_CONTROL, WireFrame.FLAG_SYN, openMsg))
        } catch (e: Exception) {
            logError("USB write threw on OpenForward ch=$chId", e)
            false
        }

        if (!openOk) {
            errorCount.incrementAndGet()
            logError("USB write failed on OpenForward ch=$chId; closing client socket while keeping listener alive")
            closeChannel(chId, notifyPc = false)
            return
        }

        // Dedicated non-blocking writer coroutine for PC -> client return bytes
        scope.launch(Dispatchers.IO) {
            try {
                val out = sock.getOutputStream()
                for (chunk in writeQueue) {
                    out.write(chunk)
                    out.flush()
                }
            } catch (e: Exception) {
                if (!sock.isClosed) {
                    errorCount.incrementAndGet()
                    logError("Failed writing PC return data to client socket ch=$chId", e)
                }
            } finally {
                closeChannel(chId, notifyPc = true)
            }
        }

        // Reader coroutine for client -> PC bytes
        scope.launch(Dispatchers.IO) {
            val buf = ByteArray(16384)
            try {
                val input = sock.getInputStream()
                while (!sock.isClosed) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    val ok = try {
                        usbSender(WireFrame(chId, WireFrame.STREAM_TCP_FORWARD, 0, buf.copyOf(n)))
                    } catch (e: Exception) {
                        logError("USB write threw on data ch=$chId", e)
                        false
                    }
                    if (!ok) {
                        errorCount.incrementAndGet()
                        logError("USB write failed on data ch=$chId; closing client socket")
                        break
                    }
                }
            } catch (e: IOException) {
                if (!sock.isClosed) {
                    errorCount.incrementAndGet()
                    logError("Client socket read IOException on ch=$chId", e)
                }
            } catch (e: Exception) {
                errorCount.incrementAndGet()
                logError("Client socket loop error on ch=$chId", e)
            } finally {
                closeChannel(chId, notifyPc = true)
            }
        }
    }

    /** Strictly non-blocking: never stalls BridgeService USB readLoop! */
    fun onUsbForwardData(channelId: Int, payload: ByteArray) {
        val conn = activeConns[channelId] ?: return
        val res = conn.writeQueue.trySend(payload)
        if (res.isFailure) {
            errorCount.incrementAndGet()
            closeChannel(channelId, notifyPc = true)
        }
    }

    fun onControlMessage(payload: ByteArray) {
        try {
            val obj = JSONObject(String(payload, Charsets.UTF_8))
            when (obj.optString("type")) {
                "ForwardAck" -> {
                    if (!obj.optBoolean("accepted", false)) {
                        val err = obj.optString("error", "rejected")
                        logError("PC rejected forward ch=${obj.optInt("channel_id")}: $err")
                        closeChannel(obj.getInt("channel_id"), notifyPc = false)
                    }
                }
                "CloseChannel" -> {
                    closeChannel(obj.getInt("channel_id"), notifyPc = false)
                }
            }
        } catch (e: Exception) {
            errorCount.incrementAndGet()
            logError("Failed parsing control message from PC", e)
        }
    }

    private fun closeChannel(channelId: Int, notifyPc: Boolean) {
        val conn = activeConns.remove(channelId) ?: return
        conn.writeQueue.close()
        runCatching { conn.socket.close() }
        if (notifyPc) {
            val closeMsg = JSONObject()
                .put("type", "CloseChannel")
                .put("channel_id", channelId)
                .toString()
                .toByteArray(Charsets.UTF_8)
            runCatching {
                usbSender(WireFrame(0, WireFrame.STREAM_CONTROL, WireFrame.FLAG_FIN, closeMsg))
            }
        }
    }

    fun stop() {
        synchronized(serverSockets) {
            serverSockets.forEach { runCatching { it.close() } }
            serverSockets.clear()
        }
        closeActiveClientSocketsOnly()
    }

    private fun logError(msg: String, t: Throwable? = null) {
        runCatching { Log.e(TAG, msg, t) }
    }

    companion object {
        private const val TAG = "TailscalePortForwarder"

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
