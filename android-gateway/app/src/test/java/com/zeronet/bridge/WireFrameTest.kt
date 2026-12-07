package com.zeronet.bridge

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class WireFrameTest {
    private fun hexToBytes(hex: String): ByteArray {
        val len = hex.length
        val out = ByteArray(len / 2)
        var i = 0
        while (i < len) {
            out[i / 2] = ((Character.digit(hex[i], 16) shl 4) + Character.digit(hex[i + 1], 16)).toByte()
            i += 2
        }
        return out
    }

    @Test
    fun verifySharedTestVectorsJson() {
        val tvFile = listOf(
            File("../../testvectors/wire_frames.json"),
            File("../testvectors/wire_frames.json"),
            File("testvectors/wire_frames.json")
        ).firstOrNull { it.exists() }
            ?: error("Could not locate testvectors/wire_frames.json from ${File(".").absolutePath}")

        val root = JSONObject(tvFile.readText(Charsets.UTF_8))

        // 1. Valid frames: exact encode + chunked decode match
        val valid = root.getJSONArray("valid_frames")
        for (i in 0 until valid.length()) {
            val v = valid.getJSONObject(i)
            val expectedWire = hexToBytes(v.getString("wire_hex"))
            val frame = WireFrame(
                channelId = v.getInt("channel_id"),
                streamType = v.getInt("stream_type").toByte(),
                flags = v.getInt("flags").toByte(),
                payload = v.getString("payload_utf8").toByteArray(Charsets.UTF_8)
            )
            assertArrayEquals("encode mismatch on ${v.getString("name")}", expectedWire, frame.encode())

            // Feed 5 bytes at a time to exercise O(n) sliding buffer reassembly
            val decoder = WireFrameDecoder(initialCapacity = 32)
            val decoded = mutableListOf<WireFrame>()
            var pos = 0
            while (pos < expectedWire.size) {
                val end = minOf(pos + 5, expectedWire.size)
                decoded.addAll(decoder.feed(expectedWire.copyOfRange(pos, end)))
                pos = end
            }
            assertEquals(1, decoded.size)
            assertEquals(frame, decoded[0])
        }

        // 2. Resync after leading garbage bytes
        val resync = root.getJSONObject("resync_after_garbage")
        val rDecoder = WireFrameDecoder()
        val rFrames = rDecoder.feed(hexToBytes(resync.getString("wire_hex")))
        assertEquals(1, rFrames.size)
        assertEquals(resync.getInt("expected_channel_id"), rFrames[0].channelId)
        assertEquals(resync.getInt("expected_stream_type").toByte(), rFrames[0].streamType)
        assertEquals(resync.getString("expected_payload_utf8"), String(rFrames[0].payload, Charsets.UTF_8))

        // 3. Invalid frames (unknown stream_type, >16MiB, negative i32 length) must NOT crash or wedge
        val invalid = root.getJSONArray("invalid_frames")
        val goodWire = hexToBytes(valid.getJSONObject(0).getString("wire_hex"))
        for (i in 0 until invalid.length()) {
            val inv = invalid.getJSONObject(i)
            val dec = WireFrameDecoder()
            val combined = hexToBytes(inv.getString("wire_hex")) + goodWire
            val out = dec.feed(combined)
            assertEquals("must recover valid frame after ${inv.getString("name")}", 1, out.size)
            assertTrue(out[0].channelId == 0)
        }
    }
}
