package com.zeronet.bridge

import android.hardware.usb.UsbAccessory
import android.hardware.usb.UsbManager
import android.os.ParcelFileDescriptor
import android.util.Log
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.ClosedChannelException
import java.util.concurrent.atomic.AtomicBoolean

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
        const val STREAM_TCP_FORWARD: Byte = 0x02
        const val STREAM_HTTP_PROXY: Byte = 0x04

        const val FLAG_SYN: Byte = 0x01
        const val FLAG_ACK: Byte = 0x02
        const val FLAG_FIN: Byte = 0x04

        fun isValidStreamType(st: Byte): Boolean =
            st == STREAM_CONTROL || st == STREAM_TCP_FORWARD || st == STREAM_HTTP_PROXY
    }
}

/**
 * O(n) sliding-buffer frame decoder with magic resynchronization and strict length bounds.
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
    private val closed = AtomicBoolean(false)

    fun open(): Boolean {
        return try {
            val descriptor = usbManager.openAccessory(accessory)
            if (descriptor == null) {
                Log.e(TAG, "openAccessory returned null for $accessory")
                return false
            }
            pfd = descriptor
            val fd = descriptor.fileDescriptor
            input = FileInputStream(fd)
            output = FileOutputStream(fd)
            closed.set(false)
            true
        } catch (e: Exception) {
            Log.e(TAG, "openAccessory failed", e)
            close()
            false
        }
    }

    /**
     * Never throws IOException/EIO out of the coroutine on cable unplug.
     * F-1 fix: if `close()` was intentionally called (e.g. session replacement), does NOT fire `onDisconnected`.
     */
    suspend fun readLoop(
        onFrame: suspend (WireFrame) -> Unit,
        onDisconnected: (String) -> Unit
    ) = withContext(Dispatchers.IO) {
        val stream = input
        if (stream == null) {
            if (!closed.get()) onDisconnected("USB input stream not open")
            return@withContext
        }
        val decoder = WireFrameDecoder()
        val chunk = ByteArray(16384)
        var reason = "USB EOF"
        var intentional = false
        try {
            while (!closed.get()) {
                val n = stream.read(chunk)
                if (n <= 0) {
                    reason = "USB 通道已关闭 (EOF)"
                    break
                }
                val frames = decoder.feed(chunk, n)
                for (frame in frames) {
                    onFrame(frame)
                }
            }
            if (closed.get()) intentional = true
        } catch (e: CancellationException) {
            intentional = true
            throw e
        } catch (e: ClosedChannelException) {
            if (closed.get()) {
                intentional = true
            } else {
                reason = "USB 通道已关闭"
                Log.w(TAG, "USB readLoop channel closed", e)
            }
        } catch (e: IOException) {
            if (closed.get()) {
                intentional = true
            } else {
                reason = "USB 已断开 (${e.message ?: "EIO"})"
                Log.w(TAG, "USB readLoop IOException (likely cable unplug)", e)
            }
        } catch (e: Exception) {
            if (closed.get()) {
                intentional = true
            } else {
                reason = "USB 读取异常 (${e.message ?: e.javaClass.simpleName})"
                Log.e(TAG, "USB readLoop unexpected error", e)
            }
        } finally {
            close()
            if (!intentional) {
                onDisconnected(reason)
            }
        }
    }

    @Synchronized
    fun writeFrame(frame: WireFrame): Boolean {
        if (closed.get()) return false
        val out = output ?: return false
        return try {
            out.write(frame.encode())
            out.flush()
            true
        } catch (e: IOException) {
            Log.e(TAG, "USB writeFrame IOException on ch=${frame.channelId}", e)
            false
        } catch (e: Exception) {
            Log.e(TAG, "USB writeFrame failed on ch=${frame.channelId}", e)
            false
        }
    }

    fun close() {
        if (!closed.compareAndSet(false, true)) return
        runCatching { input?.close() }.onFailure { Log.w(TAG, "close input failed", it) }
        runCatching { output?.close() }.onFailure { Log.w(TAG, "close output failed", it) }
        runCatching { pfd?.close() }.onFailure { Log.w(TAG, "close pfd failed", it) }
        input = null
        output = null
        pfd = null
    }

    companion object {
        private const val TAG = "UsbAoaTransport"
    }
}
