package com.zeronet.bridge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class LanAccessPolicyTest {

    @Test
    fun parseWhitelistHandlesSingleIpsCidrsAndRejectsInvalid() {
        val res = LanAccessPolicy.parseWhitelist("192.168.1.50, 192.168.2.99/24\n10.0.0.1; 0.0.0.0/0 bad_ip 192.168.1.50")
        assertEquals(listOf("192.168.1.50", "192.168.2.0/24", "10.0.0.1"), res.rules.map { it.canonical })
        assertEquals(listOf("0.0.0.0/0", "bad_ip"), res.invalidEntries)
    }

    @Test
    fun failClosedWhenLanEnabledWithEmptyWhitelist() {
        val policy = LanAccessPolicy(lanEnabled = true, rules = emptyList())
        assertTrue(policy.isAllowed(InetAddress.getByName("127.0.0.1")))
        assertTrue(policy.isAllowed(InetAddress.getByName("100.64.10.2")))
        assertFalse(policy.isAllowed(InetAddress.getByName("192.168.1.50")))
    }

    @Test
    fun lanDisabledRejectsWhitelistedLanIp() {
        val parsed = LanAccessPolicy.parseWhitelist("192.168.1.50, 192.168.1.0/24")
        val policy = LanAccessPolicy(lanEnabled = false, rules = parsed.rules)
        assertFalse(policy.isAllowed(InetAddress.getByName("192.168.1.50")))
        assertTrue(policy.isAllowed(InetAddress.getByName("100.100.1.5")))
        assertTrue(policy.isAllowed(InetAddress.getByName("127.0.0.1")))
    }

    @Test
    fun lanEnabledMatchesOnlyWhitelistedIpsAndSubnets() {
        val parsed = LanAccessPolicy.parseWhitelist("192.168.1.50\n192.168.10.0/24")
        val policy = LanAccessPolicy(lanEnabled = true, rules = parsed.rules)
        assertTrue(policy.isAllowed(InetAddress.getByName("192.168.1.50")))
        assertFalse(policy.isAllowed(InetAddress.getByName("192.168.1.51")))
        assertTrue(policy.isAllowed(InetAddress.getByName("192.168.10.222")))
        assertFalse(policy.isAllowed(InetAddress.getByName("192.168.11.1")))
        assertTrue(policy.isAllowed(InetAddress.getByName("100.88.1.1")))
    }
}
