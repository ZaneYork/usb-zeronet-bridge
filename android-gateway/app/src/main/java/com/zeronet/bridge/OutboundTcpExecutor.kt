package com.zeronet.bridge

import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Semaphore

/**
 * Non-blocking raw outbound TCP/TLS executor for the controlled PC browser (v2.3.2).
 * Each channel has its own bounded Channel<ByteArray> + writer coroutine so a slow website
 * or tracker NEVER blocks Android's USB readLoop or starves RustDesk/SSH.
 */
class OutboundTcpExecutor(
    private val scope: CoroutineScope,
    sendUsbFrame: (WireFrame) -> Boolean
) {
    private data class OutboundConn(
        val socket: Socket,
        val writeQueue: Channel<ByteArray>
    )

    @Volatile
    private var usbSender: (WireFrame) -> Boolean = sendUsbFrame
    private val activeConns = ConcurrentHashMap<Int, OutboundConn>()
    private val concurrencyLimit = Semaphore(64)

    fun updateUsbSender(newSender: (WireFrame) -> Boolean) {
        usbSender = newSender
    }

    fun onControlMessage(payload: ByteArray): Boolean {
        return try {
            val obj = JSONObject(String(payload, Charsets.UTF_8))
            when (obj.optString("type")) {
                "OpenOutbound" -> {
                    val chId = obj.getInt("channel_id")
                    val host = obj.getString("host")
                    val port = obj.getInt("port")
                    openOutbound(chId, host, port)
                    true
                }
                "CloseChannel" -> {
                    val chId = obj.getInt("channel_id")
                    if (activeConns.containsKey(chId)) {
                        closeChannel(chId, notifyPc = false)
                        true
                    } else {
                        false
                    }
                }
                else -> false
            }
        } catch (e: Exception) {
            runCatching { Log.e(TAG, "OutboundTcpExecutor control parse error", e) }
            false
        }
    }

    private fun openOutbound(channelId: Int, host: String, port: Int) {
        if (!concurrencyLimit.tryAcquire()) {
            sendAck(channelId, accepted = false, error = "max concurrent browser tunnels (64) reached")
            return
        }

        scope.launch(Dispatchers.IO) {
            var registered = false
            try {
                val sock = Socket()
                sock.tcpNoDelay = true
                sock.soTimeout = 30_000
                sock.connect(InetSocketAddress(host, port), 10_000)

                val writeQueue = Channel<ByteArray>(capacity = 64)
                val conn = OutboundConn(sock, writeQueue)
                activeConns[channelId] = conn
                registered = true

                // Dedicated non-blocking writer coroutine for this socket
                scope.launch(Dispatchers.IO) {
                    try {
                        val out = sock.getOutputStream()
                        for (chunk in writeQueue) {
                            out.write(chunk)
                            out.flush()
                        }
                    } catch (_: Exception) {
                    } finally {
                        closeChannel(channelId, notifyPc = true)
                    }
                }

                sendAck(channelId, accepted = true, error = null)

                val buf = ByteArray(16384)
                val input = sock.getInputStream()
                while (!sock.isClosed) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    val ok = usbSender(WireFrame(channelId, WireFrame.STREAM_OUTBOUND_TCP, 0, buf.copyOf(n)))
                    if (!ok) break
                }
            } catch (e: Exception) {
                if (!registered) {
                    sendAck(channelId, accepted = false, error = e.message ?: e.javaClass.simpleName)
                }
            } finally {
                if (registered) {
                    closeChannel(channelId, notifyPc = true)
                } else {
                    concurrencyLimit.release()
                }
            }
        }
    }

    /** Strictly non-blocking: never stalls BridgeService USB readLoop! */
    fun onOutboundData(channelId: Int, payload: ByteArray) {
        val conn = activeConns[channelId] ?: return
        val result = conn.writeQueue.trySend(payload)
        if (result.isFailure) {
            closeChannel(channelId, notifyPc = true)
        }
    }

    private fun sendAck(channelId: Int, accepted: Boolean, error: String?) {
        val obj = JSONObject()
            .put("type", "OutboundAck")
            .put("channel_id", channelId)
            .put("accepted", accepted)
            .put("error", error ?: JSONObject.NULL)
        runCatching {
            usbSender(WireFrame(0, WireFrame.STREAM_CONTROL, WireFrame.FLAG_ACK, obj.toString().toByteArray(Charsets.UTF_8)))
        }
    }

    private fun closeChannel(channelId: Int, notifyPc: Boolean) {
        val removed = activeConns.remove(channelId) ?: return
        removed.writeQueue.close()
        runCatching { removed.socket.close() }
        concurrencyLimit.release()
        if (notifyPc) {
            val obj = JSONObject()
                .put("type", "CloseChannel")
                .put("channel_id", channelId)
            runCatching {
                usbSender(WireFrame(0, WireFrame.STREAM_CONTROL, WireFrame.FLAG_FIN, obj.toString().toByteArray(Charsets.UTF_8)))
            }
        }
    }

    fun closeAll() {
        val keys = activeConns.keys.toList()
        for (k in keys) {
            closeChannel(k, notifyPc = false)
        }
    }

    companion object {
        private const val TAG = "OutboundTcpExecutor"
    }
}
