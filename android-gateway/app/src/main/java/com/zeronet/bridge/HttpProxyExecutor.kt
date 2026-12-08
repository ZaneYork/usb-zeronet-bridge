package com.zeronet.bridge

import android.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.util.concurrent.TimeUnit

class HttpProxyExecutor {
    private val client = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .followRedirects(true)
        .build()

    suspend fun execute(reqJsonBytes: ByteArray): ByteArray = withContext(Dispatchers.IO) {
        val reqObj = JSONObject(String(reqJsonBytes, Charsets.UTF_8))
        val requestId = reqObj.getString("request_id")
        val method = reqObj.getString("method")
        val url = reqObj.getString("url")

        val respObj = JSONObject().put("request_id", requestId)
        try {
            val builder = Request.Builder().url(url)
            val headersArr = reqObj.optJSONArray("headers") ?: JSONArray()
            var contentType: String? = null
            for (i in 0 until headersArr.length()) {
                val pair = headersArr.getJSONArray(i)
                val k = pair.getString(0)
                val v = pair.getString(1)
                // Strip hop-by-hop and Accept-Encoding so OkHttp handles gzip transparently
                // and always returns decoded bytes to Electron (fixes Brotli/Gzip mojibake)
                if (k.equals("host", ignoreCase = true) ||
                    k.equals("content-length", ignoreCase = true) ||
                    k.equals("accept-encoding", ignoreCase = true) ||
                    k.equals("connection", ignoreCase = true)
                ) {
                    continue
                }
                if (k.equals("content-type", ignoreCase = true)) contentType = v
                builder.addHeader(k, v)
            }

            val bodyB64 = reqObj.optString("body_b64", "")
            val body = if (method in listOf("POST", "PUT", "PATCH")) {
                val rawBody = if (bodyB64.isNotEmpty()) Base64.decode(bodyB64, Base64.DEFAULT) else ByteArray(0)
                rawBody.toRequestBody(contentType?.toMediaTypeOrNull())
            } else {
                null
            }
            builder.method(method, body)

            client.newCall(builder.build()).execute().use { res ->
                val resHeaders = JSONArray()
                for ((name, value) in res.headers) {
                    resHeaders.put(JSONArray().put(name).put(value))
                }

                // Enforce 10 MiB raw body cap so Base64-encoded JSON never exceeds 16 MiB USB frame limit
                val rawStream = res.body?.byteStream()
                val out = ByteArrayOutputStream()
                var tooLarge = false
                if (rawStream != null) {
                    val buf = ByteArray(16384)
                    while (true) {
                        val n = rawStream.read(buf)
                        if (n <= 0) break
                        if (out.size() + n > MAX_RAW_BODY_BYTES) {
                            tooLarge = true
                            break
                        }
                        out.write(buf, 0, n)
                    }
                }

                if (tooLarge) {
                    respObj.put("status", 413)
                    respObj.put("headers", JSONArray())
                    respObj.put("body_b64", "")
                    respObj.put("error", "response body exceeds 10 MiB USB proxy limit")
                } else {
                    respObj.put("status", res.code)
                    respObj.put("headers", resHeaders)
                    respObj.put("body_b64", Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP))
                    respObj.put("error", JSONObject.NULL)
                }
            }
        } catch (e: Exception) {
            respObj.put("status", 502)
            respObj.put("headers", JSONArray())
            respObj.put("body_b64", "")
            respObj.put("error", e.message ?: "proxy error")
        }
        respObj.toString().toByteArray(Charsets.UTF_8)
    }

    companion object {
        private const val MAX_RAW_BODY_BYTES = 10 * 1024 * 1024
    }
}
