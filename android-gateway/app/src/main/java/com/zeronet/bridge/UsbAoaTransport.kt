package com.zeronet.bridge

import android.hardware.usb.UsbAccessory
import android.hardware.usb.UsbManager
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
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
        require(payload.size <= MAX_PAYLOAD_LEN) { "payload exceeds 16 MiB limit: ${payload.size}" }
        val buf = ByteBuffer.allocate(HEADER_LEN + payload.size).order(ByteOrder.BIG_ENDIAN)
        buf.put(MAGIC_0)
        buf.put(MAGIC_1)
        buf.putInt(channelId)
        buf.put(streamType)
        buf.put(flags)
        buf.putInt(payload.size)
        buf.put(payload)
        return buf.array()
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is WireFrame) return false
        return channelId == other.channelId &&
            streamType == other.streamType &&
            flags == other.flags &&
            payload.contentEquals(other.payload)
    }

    override fun hashCode(): Int {
        var result = channelId
        result = 31 * result + streamType
        result = 31 * result + flags
        result = 31 * result + payload.contentHashCode()
        return result
    }

    companion object {
        const val MAGIC_0: Byte = 0x5A
        const val MAGIC_1: Byte = 0x4E
        const val HEADER_LEN: Int = 12
        const val MAX_PAYLOAD_LEN: Int = 16 * 1024 * 1024

        const val STREAM_CONTROL: Byte = 0x01
        const val STREAM_REMOTE_DESKTOP: Byte = 0x02
        const val STREAM_PTY: Byte = 0x03
        const val STREAM_HTTP_PROXY: Byte = 0x04
        const val STREAM_TUNNEL: Byte = 0x05

        fun isValidStreamType(st: Byte): Boolean = st in STREAM_CONTROL..STREAM_TUNNEL
    }
}

/**
 * O(n) sliding-buffer frame decoder with magic resynchronization and strict length bounds.
 * Rejects negative lengths, >16 MiB lengths, and unknown stream types without OOM or deadlock.
 */
class WireFrameDecoder(initialCapacity: Int = 65536) {
    private var buf = ByteArray(initialCapacity)
    private var readPos = 0
    private var writePos = 0

    fun feed(chunk: ByteArray, length: Int = chunk.size): List<WireFrame> {
        ensureCapacity(length)
        System.arraycopy(chunk, 0, buf, writePos, length)
        writePos += length

        val frames = mutableListOf<WireFrame>()
        while (true) {
            // Resync to magic bytes 0x5A 0x4E
            var magicIdx = -1
            var i = readPos
            while (i + 1 < writePos) {
                if (buf[i] == WireFrame.MAGIC_0 && buf[i + 1] == WireFrame.MAGIC_1) {
                    magicIdx = i
                    break
                }
                i++
            }
            if (magicIdx == -1) {
                // Keep trailing 0x5A if present
                readPos = if (writePos > readPos && buf[writePos - 1] == WireFrame.MAGIC_0) {
                    writePos - 1
                } else {
                    writePos
                }
                break
            }
            readPos = magicIdx

            val available = writePos - readPos
            if (available < WireFrame.HEADER_LEN) break

            val streamType = buf[readPos + 6]
            val payloadLen = ByteBuffer.wrap(buf, readPos + 8, 4).order(ByteOrder.BIG_ENDIAN).int
            if (!WireFrame.isValidStreamType(streamType) || payloadLen < 0 || payloadLen > WireFrame.MAX_PAYLOAD_LEN) {
                // Consume bad magic and resync on next iteration
                readPos += 2
                continue
            }

            val totalLen = WireFrame.HEADER_LEN + payloadLen
            if (available < totalLen) break

            val channelId = ByteBuffer.wrap(buf, readPos + 2, 4).order(ByteOrder.BIG_ENDIAN).int
            val flags = buf[readPos + 7]
            val payload = buf.copyOfRange(readPos + WireFrame.HEADER_LEN, readPos + totalLen)
            frames.add(WireFrame(channelId, streamType, flags, payload))
            readPos += totalLen
        }

        compactIfNeeded()
        return frames
    }

    private fun ensureCapacity(extra: Int) {
        val unread = writePos - readPos
        if (writePos + extra <= buf.size) return
        if (unread + extra <= buf.size) {
            System.arraycopy(buf, readPos, buf, 0, unread)
            readPos = 0
            writePos = unread
            return
        }
        var newCap = buf.size * 2
        while (newCap < unread + extra) {
            newCap *= 2
        }
        val next = ByteArray(newCap)
        System.arraycopy(buf, readPos, next, 0, unread)
        buf = next
        readPos = 0
        writePos = unread
    }

    private fun compactIfNeeded() {
        if (readPos == writePos) {
            readPos = 0
            writePos = 0
        } else if (readPos >= buf.size / 2) {
            val unread = writePos - readPos
            System.arraycopy(buf, readPos, buf, 0, unread)
            readPos = 0
            writePos = unread
        }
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
        val decoder = WireFrameDecoder()
        val chunk = ByteArray(16384)
        while (true) {
            val n = stream.read(chunk)
            if (n <= 0) break
            val frames = decoder.feed(chunk, n)
            for (frame in frames) {
                onFrame(frame)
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
