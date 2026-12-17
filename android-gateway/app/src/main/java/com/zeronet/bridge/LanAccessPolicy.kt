package com.zeronet.bridge

import android.content.Context
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface

/**
 * Access control policy for Android port forwarder (RustDesk :31118 / SSH :32222).
 *
 * Security model:
 * - Loopback (127.0.0.1) is always allowed (local self-test & Termux SSH tunnel).
 * - Tailscale CGNAT (100.64.0.0/10) is always allowed.
 * - LAN IPv4 access is ONLY allowed when [lanEnabled] is true AND [rules] is non-empty
 *   (fail-closed) AND the peer IPv4 matches at least one configured IP/CIDR rule.
 */
data class LanAccessPolicy(
    val lanEnabled: Boolean,
    val rules: List<IpRule>
) {
    data class IpRule(
        val networkInt: Int,
        val maskInt: Int,
        val canonical: String
    ) {
        fun matches(ipInt: Int): Boolean = (ipInt and maskInt) == networkInt
    }

    data class ParseResult(
        val rules: List<IpRule>,
        val invalidEntries: List<String>
    )

    fun isAllowed(remoteAddr: InetAddress?): Boolean {
        if (remoteAddr == null) return false
        if (remoteAddr.isLoopbackAddress) return true
        if (isTailscaleAddress(remoteAddr)) return true
        if (!lanEnabled) return false
        if (rules.isEmpty()) return false // Fail-closed: never expose LAN when whitelist is empty
        val ipv4 = remoteAddr as? Inet4Address ?: return false
        val ipInt = ipv4ToInt(ipv4)
        return rules.any { it.matches(ipInt) }
    }

    companion object {
        fun tailscaleOnly(): LanAccessPolicy = LanAccessPolicy(lanEnabled = false, rules = emptyList())

        fun isTailscaleAddress(addr: InetAddress): Boolean {
            if (addr !is Inet4Address) return false
            val b = addr.address
            val first = b[0].toInt() and 0xFF
            val second = b[1].toInt() and 0xFF
            return first == 100 && second in 64..127
        }

        fun isPrivateLanAddress(addr: InetAddress): Boolean {
            if (addr !is Inet4Address) return false
            val b = addr.address
            val first = b[0].toInt() and 0xFF
            val second = b[1].toInt() and 0xFF
            return first == 10 ||
                (first == 172 && second in 16..31) ||
                (first == 192 && second == 168)
        }

        fun findLanAddresses(): List<InetAddress> {
            return runCatching {
                val result = mutableListOf<InetAddress>()
                val ifaces = NetworkInterface.getNetworkInterfaces()?.toList() ?: return emptyList()
                for (iface in ifaces) {
                    if (!iface.isUp || iface.isLoopback) continue
                    for (addr in iface.inetAddresses.toList()) {
                        if (addr is Inet4Address && isPrivateLanAddress(addr) && !isTailscaleAddress(addr)) {
                            result.add(addr)
                        }
                    }
                }
                result
            }.getOrDefault(emptyList())
        }

        fun parseWhitelist(raw: String): ParseResult {
            val rules = mutableListOf<IpRule>()
            val invalid = mutableListOf<String>()
            val seen = mutableSetOf<String>()

            val tokens = raw.split(',', ';', '\n', '\r', ' ', '\t')
                .map { it.trim() }
                .filter { it.isNotEmpty() }

            for (token in tokens) {
                val parsed = parseRule(token)
                if (parsed == null) {
                    invalid.add(token)
                } else if (seen.add(parsed.canonical)) {
                    rules.add(parsed)
                }
            }
            return ParseResult(rules = rules, invalidEntries = invalid)
        }

        fun parseRule(token: String): IpRule? {
            val slashIdx = token.indexOf('/')
            val ipPart: String
            val prefix: Int
            if (slashIdx >= 0) {
                ipPart = token.substring(0, slashIdx)
                val prefixStr = token.substring(slashIdx + 1)
                prefix = prefixStr.toIntOrNull() ?: return null
                // Disallow /0../7 to prevent accidentally opening the entire internet/all subnets
                if (prefix !in 8..32) return null
            } else {
                ipPart = token
                prefix = 32
            }

            val ipInt = parseIpv4ToInt(ipPart) ?: return null
            val maskInt = if (prefix == 32) -1 else (-1 shl (32 - prefix))
            val networkInt = ipInt and maskInt
            val canonicalIp = intToIpv4(networkInt)
            val canonical = if (prefix == 32) canonicalIp else "$canonicalIp/$prefix"
            return IpRule(networkInt = networkInt, maskInt = maskInt, canonical = canonical)
        }

        private fun parseIpv4ToInt(ip: String): Int? {
            val parts = ip.split('.')
            if (parts.size != 4) return null
            var acc = 0
            for (p in parts) {
                if (p.isEmpty() || p.length > 3) return null
                val v = p.toIntOrNull() ?: return null
                if (v !in 0..255) return null
                acc = (acc shl 8) or v
            }
            return acc
        }

        private fun ipv4ToInt(addr: Inet4Address): Int {
            val b = addr.address
            return ((b[0].toInt() and 0xFF) shl 24) or
                ((b[1].toInt() and 0xFF) shl 16) or
                ((b[2].toInt() and 0xFF) shl 8) or
                (b[3].toInt() and 0xFF)
        }

        private fun intToIpv4(value: Int): String {
            val a = (value ushr 24) and 0xFF
            val b = (value ushr 16) and 0xFF
            val c = (value ushr 8) and 0xFF
            val d = value and 0xFF
            return "$a.$b.$c.$d"
        }
    }
}

/**
 * Persistent SharedPreferences store for LAN access toggle (permanent until disabled) and IP whitelist.
 */
object LanConfigStore {
    private const val PREF_NAME = "zeronet_lan_config"
    private const val KEY_LAN_ENABLED = "lan_enabled"
    private const val KEY_WHITELIST_RAW = "lan_whitelist_raw"

    fun isLanEnabled(context: Context): Boolean {
        val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        return prefs.getBoolean(KEY_LAN_ENABLED, false)
    }

    fun getWhitelistRaw(context: Context): String {
        val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        return prefs.getString(KEY_WHITELIST_RAW, "") ?: ""
    }

    fun save(context: Context, lanEnabled: Boolean, whitelistRaw: String) {
        val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        prefs.edit()
            .putBoolean(KEY_LAN_ENABLED, lanEnabled)
            .putString(KEY_WHITELIST_RAW, whitelistRaw.trim())
            .apply()
    }

    fun loadPolicy(context: Context): LanAccessPolicy {
        val enabled = isLanEnabled(context)
        val parsed = LanAccessPolicy.parseWhitelist(getWhitelistRaw(context))
        return LanAccessPolicy(lanEnabled = enabled, rules = parsed.rules)
    }
}
