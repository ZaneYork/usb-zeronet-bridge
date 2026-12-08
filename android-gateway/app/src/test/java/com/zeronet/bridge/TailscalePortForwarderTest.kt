package com.zeronet.bridge

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class TailscalePortForwarderTest {
    @Test
    fun acceptLoopSurvivesUsbWriteFailureAndForwardsSubsequentConnection() {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val writeCalls = AtomicInteger(0)
        val secondConnReceived = CountDownLatch(1)
        var capturedSecondChannel = -1

        lateinit var forwarder: TailscalePortForwarder
        forwarder = TailscalePortForwarder(
            scope = scope,
            sendUsbFrame = { frame ->
                val n = writeCalls.incrementAndGet()
                // Inject failure on first connection's OpenForward (P1-2 / G3)
                if (n == 1) {
                    false
                } else {
                    if (frame.streamType == WireFrame.STREAM_TCP_FORWARD) {
                        capturedSecondChannel = frame.channelId
                        // Simulate PC echoing bytes back over USB return path
                        forwarder.onUsbForwardData(frame.channelId, "ECHO:".toByteArray() + frame.payload)
                        secondConnReceived.countDown()
                    }
                    true
                }
            }
        )

        val port = forwarder.startSingleListener(
            InetAddress.getByName("127.0.0.1"),
            0,
            "127.0.0.1:21118"
        )

        try {
            // 1. First connection triggers injected USB write failure
            Socket("127.0.0.1", port).use { s1 ->
                s1.soTimeout = 1000
                runCatching { s1.getInputStream().read() }
            }
            Thread.sleep(150)
            assertTrue("errorCount should record write failure", forwarder.errorCount.get() >= 1)

            // 2. Second connection MUST still be accepted and receive PC return data
            Socket("127.0.0.1", port).use { s2 ->
                s2.soTimeout = 2000
                s2.getOutputStream().write("PING".toByteArray())
                s2.getOutputStream().flush()
                assertTrue("second connection must reach USB forwarder", secondConnReceived.await(2, TimeUnit.SECONDS))
                val buf = ByteArray(64)
                val read = s2.getInputStream().read(buf)
                assertEquals("ECHO:PING", String(buf, 0, read))
                assertTrue(capturedSecondChannel > 0)
            }
        } finally {
            forwarder.stop()
            scope.cancel()
        }
    }
}
