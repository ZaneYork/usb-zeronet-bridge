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
    fun acceptLoopSurvivesUsbWriteFailureAndTransportHotSwap() {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val writeCalls = AtomicInteger(0)
        val secondConnReceived = CountDownLatch(1)
        val thirdConnReceived = CountDownLatch(1)
        var capturedSecondChannel = -1

        lateinit var forwarder: TailscalePortForwarder
        forwarder = TailscalePortForwarder(
            scope = scope,
            sendUsbFrame = { frame ->
                val n = writeCalls.incrementAndGet()
                if (n == 1) {
                    false
                } else {
                    if (frame.streamType == WireFrame.STREAM_TCP_FORWARD) {
                        capturedSecondChannel = frame.channelId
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

            // 3. Simulate USB EIO reconnect: clear client sockets & hot-swap USB sender while keeping port open
            forwarder.closeActiveClientSocketsOnly()
            forwarder.updateUsbSender { frame ->
                if (frame.streamType == WireFrame.STREAM_TCP_FORWARD) {
                    forwarder.onUsbForwardData(frame.channelId, "RECONNECTED:".toByteArray() + frame.payload)
                    thirdConnReceived.countDown()
                }
                true
            }

            Socket("127.0.0.1", port).use { s3 ->
                s3.soTimeout = 2000
                s3.getOutputStream().write("OK".toByteArray())
                s3.getOutputStream().flush()
                assertTrue("third connection must succeed after transport hot-swap", thirdConnReceived.await(2, TimeUnit.SECONDS))
                val buf = ByteArray(64)
                val read = s3.getInputStream().read(buf)
                assertEquals("RECONNECTED:OK", String(buf, 0, read))
            }
        } finally {
            forwarder.stop()
            scope.cancel()
        }
    }
}
