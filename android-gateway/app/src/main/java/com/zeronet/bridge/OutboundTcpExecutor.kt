package com.zeronet.bridge

import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap

/**
 * Executes raw outbound internet TCP connections on Android for the controlled PC browser
 * (HTTP CONNECT / native Chromium TLS). Android never terminates TLS or modifies HTTP headers,
 * preserving authentic Chrome JA3/JA4 TLS fingerprints, HTTP/2, WebSockets, and Cookies.
 */
class OutboundTcpExecutor(
    private val scope: CoroutineScope,
    sendUsbFrame: (WireFrame) -> Boolean
) {
    @Volatile
    private var usbSender: (WireFrame) -> Boolean = sendUsbFrame
    private val activeSockets = ConcurrentHashMap<Int, Socket>()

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
                    if (activeSockets.containsKey(chId)) {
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
        scope.launch(Dispatchers.IO) {
            try {
                val sock = Socket()
                sock.tcpNoDelay = true
                sock.connect(InetSocketAddress(host, port), 15_000)
                activeSockets[channelId] = sock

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
                if (!activeSockets.containsKey(channelId)) {
                    sendAck(channelId, accepted = false, error = e.message ?: e.javaClass.simpleName)
                }
            } finally {
                closeChannel(channelId, notifyPc = true)
            }
        }
    }

    fun onOutboundData(channelId: Int, payload: ByteArray) {
        val sock = activeSockets[channelId] ?: return
        try {
            val out = sock.getOutputStream()
            out.write(payload)
            out.flush()
        } catch (_: Exception) {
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
        activeSockets.remove(channelId)?.let { runCatching { it.close() } }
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
        val keys = activeSockets.keys.toList()
        for (k in keys) {
            activeSockets.remove(k)?.let { runCatching { it.close() } }
        }
    }

    companion object {
        private const val TAG = "OutboundTcpExecutor"
    }
}
