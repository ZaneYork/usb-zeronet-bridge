package com.zeronet.bridge

import android.hardware.usb.UsbAccessory
import android.hardware.usb.UsbManager
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

data class WireFrame(
    val channelId: Int,
    val streamType: Byte,
    val flags: Byte,
    val payload: ByteArray
) {
    fun encode(): ByteArray {
        val buf = ByteBuffer.allocate(12 + payload.size).order(ByteOrder.BIG_ENDIAN)
        buf.put(0x5A.toByte())
        buf.put(0x4E.toByte())
        buf.putInt(channelId)
        buf.put(streamType)
        buf.put(flags)
        buf.putInt(payload.size)
        buf.put(payload)
        return buf.array()
    }

    companion object {
        const val STREAM_CONTROL: Byte = 0x01
        const val STREAM_REMOTE_DESKTOP: Byte = 0x02
        const val STREAM_PTY: Byte = 0x03
        const val STREAM_HTTP_PROXY: Byte = 0x04
        const val STREAM_TUNNEL: Byte = 0x05
    }
}

class UsbAoaTransport(
    private val usbManager: UsbManager,
    private val accessory: UsbAccessory
) {
    private var pfd: ParcelFileDescriptor? = null
    private var input: FileInputStream? = null
    private var output: FileOutputStream? = null

    fun open(): Boolean {
        pfd = usbManager.openAccessory(accessory) ?: return false
        val fd = pfd!!.fileDescriptor
        input = FileInputStream(fd)
        output = FileOutputStream(fd)
        return true
    }

    suspend fun readLoop(onFrame: suspend (WireFrame) -> Unit) = withContext(Dispatchers.IO) {
        val stream = input ?: return@withContext
        val acc = ByteArrayOutputStream()
        val buf = ByteArray(16384)
        while (true) {
            val n = stream.read(buf)
            if (n <= 0) break
            acc.write(buf, 0, n)
            var raw = acc.toByteArray()
            var offset = 0
            while (raw.size - offset >= 12) {
                if (raw[offset] != 0x5A.toByte() || raw[offset + 1] != 0x4E.toByte()) {
                    offset++
                    continue
                }
                val header = ByteBuffer.wrap(raw, offset, 12).order(ByteOrder.BIG_ENDIAN)
                header.short // magic
                val channelId = header.int
                val streamType = header.get()
                val flags = header.get()
                val len = header.int
                if (raw.size - offset < 12 + len) break
                val payload = raw.copyOfRange(offset + 12, offset + 12 + len)
                onFrame(WireFrame(channelId, streamType, flags, payload))
                offset += 12 + len
            }
            if (offset > 0) {
                val rem = raw.copyOfRange(offset, raw.size)
                acc.reset()
                acc.write(rem)
            }
        }
    }

    @Synchronized
    fun writeFrame(frame: WireFrame) {
        output?.let {
            it.write(frame.encode())
            it.flush()
        }
    }

    fun close() {
        runCatching { input?.close() }
        runCatching { output?.close() }
        runCatching { pfd?.close() }
    }
}
