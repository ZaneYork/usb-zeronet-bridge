package com.zeronet.bridge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PortMappingTest {

    @Test
    fun parsesDefaultDockerStyleConfig() {
        val res = PortMapping.parseList(PortMapping.DEFAULT_RAW)
        assertTrue(res.invalidEntries.isEmpty())
        assertEquals(2, res.mappings.size)
        assertEquals(PortMapping(31118, 21118, "127.0.0.1", "RustDesk"), res.mappings[0])
        assertEquals(PortMapping(32222, 22, "127.0.0.1", "SSH"), res.mappings[1])
    }

    @Test
    fun parsesExplicitLoopbackCommaSeparatedAndComments() {
        val raw = """
            # comment line
            33389:127.0.0.1:3389 # RDP
            38080:localhost:8080 # WebUI
            35432:5432, 36379:6379
        """.trimIndent()
        val res = PortMapping.parseList(raw)
        assertTrue(res.invalidEntries.isEmpty())
        assertEquals(4, res.mappings.size)
        assertEquals("127.0.0.1:3389", res.mappings[0].targetAddr)
        assertEquals("RDP", res.mappings[0].label)
        assertEquals("127.0.0.1:8080", res.mappings[1].targetAddr)
        assertEquals(35432, res.mappings[2].listenPort)
        assertEquals(36379, res.mappings[3].listenPort)
    }

    @Test
    fun rejectsPrivilegedNonLoopbackOutOfRangeAndDuplicatePorts() {
        val raw = """
            80:80
            31118:192.168.1.10:80
            31118:21118
            31118:22
            70000:22
            bad_entry
        """.trimIndent()
        val res = PortMapping.parseList(raw)
        assertEquals(1, res.mappings.size)
        assertEquals(31118, res.mappings[0].listenPort)
        assertEquals(21118, res.mappings[0].targetPort)
        assertEquals(5, res.invalidEntries.size)
    }
}
