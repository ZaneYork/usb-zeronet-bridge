package com.zeronet.bridge

import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import okio.ByteString.Companion.toByteString
import org.json.JSONObject
import java.util.concurrent.TimeUnit

class RelayClient(
    private val relayUrl: String,
    private val deviceId: String,
    private val authToken: String,
    private val onInboundFrame: (ByteArray) -> Unit
) {
    private val client = OkHttpClient.Builder()
        .pingInterval(20, TimeUnit.SECONDS)
        .build()
    private var ws: WebSocket? = null

    fun connect() {
        val req = Request.Builder().url(relayUrl).build()
        ws = client.newWebSocket(req, object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                val reg = JSONObject()
                    .put("role", "gateway")
                    .put("device_id", deviceId)
                    .put("token", authToken)
                    .toString()
                webSocket.send(reg)
            }

            override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
                onInboundFrame(bytes.toByteArray())
            }
        })
    }

    fun sendFrame(rawFrame: ByteArray) {
        ws?.send(rawFrame.toByteString())
    }

    fun close() {
        ws?.close(1000, "gateway stopped")
    }
}
