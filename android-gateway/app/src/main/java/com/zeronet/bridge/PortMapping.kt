package com.zeronet.bridge

import android.content.Context

/**
 * Docker-style port mapping entry (`<phone_port>:<pc_port>` or `<phone_port>:127.0.0.1:<pc_port>`)
 * with an optional display label after `#`.
 *
 * Security invariants:
 * - Phone listen port must be an unprivileged port (1024..65535).
 * - PC target host is restricted to loopback (`127.0.0.1` / `localhost`) so the offline PC
 *   cannot be used as a lateral pivot into another subnet.
 * - PC target port must be in 1..65535.
 */
data class PortMapping(
    val listenPort: Int,
    val targetPort: Int,
    val targetHost: String = "127.0.0.1",
    val label: String = ""
) {
    val targetAddr: String
        get() = "$targetHost:$targetPort"

    fun toConfigLine(): String {
        val base = "$listenPort:$targetPort"
        return if (label.isNotEmpty()) "$base # $label" else base
    }

    fun toDisplaySummary(): String {
        val suffix = if (label.isNotEmpty()) " ($label)" else ""
        return ":$listenPort → PC:$targetPort$suffix"
    }

    data class ParseResult(
        val mappings: List<PortMapping>,
        val invalidEntries: List<String>
    )

    companion object {
        const val DEFAULT_RAW = "31118:21118 # RustDesk\n32222:22 # SSH"

        fun defaults(): List<PortMapping> = listOf(
            PortMapping(listenPort = 31118, targetPort = 21118, label = "RustDesk"),
            PortMapping(listenPort = 32222, targetPort = 22, label = "SSH")
        )

        fun parseList(raw: String): ParseResult {
            val mappings = mutableListOf<PortMapping>()
            val invalid = mutableListOf<String>()
            val seenListenPorts = mutableSetOf<Int>()

            val lines = raw.split('\n', '\r')
            for (rawLine in lines) {
                val trimmedLine = rawLine.trim()
                if (trimmedLine.isEmpty() || trimmedLine.startsWith("#")) continue

                val hashIdx = trimmedLine.indexOf('#')
                val specPart: String
                val lineLabel: String
                if (hashIdx >= 0) {
                    specPart = trimmedLine.substring(0, hashIdx).trim()
                    lineLabel = trimmedLine.substring(hashIdx + 1).trim()
                } else {
                    specPart = trimmedLine
                    lineLabel = ""
                }

                if (specPart.isEmpty()) continue

                val tokens = specPart.split(',', ';')
                    .map { it.trim() }
                    .filter { it.isNotEmpty() }

                for ((idx, token) in tokens.withIndex()) {
                    val effectiveLabel = if (tokens.size == 1 && idx == 0) lineLabel else ""
                    val parsed = parseSingle(token, effectiveLabel)
                    if (parsed == null) {
                        invalid.add(token)
                    } else if (!seenListenPorts.add(parsed.listenPort)) {
                        invalid.add("$token (重复监听端口 ${parsed.listenPort})")
                    } else {
                        mappings.add(parsed)
                    }
                }
            }

            return ParseResult(mappings = mappings, invalidEntries = invalid)
        }

        fun parseSingle(token: String, label: String = ""): PortMapping? {
            val parts = token.split(':').map { it.trim() }
            val listenStr: String
            val hostStr: String
            val targetStr: String

            when (parts.size) {
                2 -> {
                    listenStr = parts[0]
                    hostStr = "127.0.0.1"
                    targetStr = parts[1]
                }
                3 -> {
                    listenStr = parts[0]
                    hostStr = parts[1]
                    targetStr = parts[2]
                }
                else -> return null
            }

            if (hostStr != "127.0.0.1" && !hostStr.equals("localhost", ignoreCase = true)) {
                return null
            }

            val listenPort = listenStr.toIntOrNull() ?: return null
            val targetPort = targetStr.toIntOrNull() ?: return null

            if (listenPort !in 1024..65535) return null
            if (targetPort !in 1..65535) return null

            return PortMapping(
                listenPort = listenPort,
                targetPort = targetPort,
                targetHost = "127.0.0.1",
                label = label
            )
        }
    }
}

/**
 * Persistent SharedPreferences store for Docker-style port mapping rules.
 */
object PortMappingStore {
    private const val PREF_NAME = "zeronet_port_mappings"
    private const val KEY_MAPPINGS_RAW = "mappings_raw"

    fun getRaw(context: Context): String {
        val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        if (!prefs.contains(KEY_MAPPINGS_RAW)) {
            return PortMapping.DEFAULT_RAW
        }
        return prefs.getString(KEY_MAPPINGS_RAW, PortMapping.DEFAULT_RAW) ?: PortMapping.DEFAULT_RAW
    }

    fun save(context: Context, raw: String) {
        val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        prefs.edit()
            .putString(KEY_MAPPINGS_RAW, raw.trim())
            .apply()
    }

    fun resetDefault(context: Context): String {
        save(context, PortMapping.DEFAULT_RAW)
        return PortMapping.DEFAULT_RAW
    }

    fun loadMappings(context: Context): List<PortMapping> {
        val parsed = PortMapping.parseList(getRaw(context))
        return parsed.mappings
    }
}
