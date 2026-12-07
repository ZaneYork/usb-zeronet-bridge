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
                if (k.equals("host", ignoreCase = true) || k.equals("content-length", ignoreCase = true)) {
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
                val bytes = res.body?.bytes() ?: ByteArray(0)
                respObj.put("status", res.code)
                respObj.put("headers", resHeaders)
                respObj.put("body_b64", Base64.encodeToString(bytes, Base64.NO_WRAP))
                respObj.put("error", JSONObject.NULL)
            }
        } catch (e: Exception) {
            respObj.put("status", 502)
            respObj.put("headers", JSONArray())
            respObj.put("body_b64", "")
            respObj.put("error", e.message ?: "proxy error")
        }
        respObj.toString().toByteArray(Charsets.UTF_8)
    }
}
