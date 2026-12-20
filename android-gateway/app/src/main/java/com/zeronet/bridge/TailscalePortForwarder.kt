package com.zeronet.bridge

import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.io.IOException
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.util.ArrayDeque
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * Listens on Tailscale CGNAT IP (100.64.0.0/10) by default, or on 0.0.0.0 when
 * LAN access is explicitly enabled in [accessPolicy], forwarding configurable Docker-style
 * port mappings (default: 31118 -> PC 21118 RustDesk, 32222 -> PC 22 SSH).
 *
 * Security:
 * - Every accepted socket is verified against [accessPolicy] (fail-closed IP/CIDR whitelist)
 *   BEFORE allocating a USB channel or sending OpenForward to the offline PC.
 * - Non-loopback clients are subject to per-IP connection rate limiting and concurrency caps.
 */
class TailscalePortForwarder(
    private val scope: CoroutineScope,
    sendUsbFrame: (WireFrame) -> Boolean,
    private val onListenerError: (String) -> Unit = {},
    @Volatile var accessPolicy: LanAccessPolicy = LanAccessPolicy.tailscaleOnly(),
    private val onClientRejected: (String) -> Unit = {}
) {
    private data class ForwardConn(
        val socket: Socket,
        val writeQueue: Channel<ByteArray>,
        val remoteIp: String?,
        val countedPerIp: Boolean,
        val pcTarget: String
    )

    @Volatile
    private var usbSender: (WireFrame) -> Boolean = sendUsbFrame

    private val nextChannelId = AtomicInteger(100)
    private val activeConns = ConcurrentHashMap<Int, ForwardConn>()
    private val activePerIp = ConcurrentHashMap<String, AtomicInteger>()
    private val connectTimestampsPerIp = ConcurrentHashMap<String, ArrayDeque<Long>>()
    private val serverSockets = mutableListOf<ServerSocket>()

    val errorCount = AtomicInteger(0)
    val rejectedCount = AtomicInteger(0)

    @Volatile
    var boundHost: String = "127.0.0.1"
        private set

    @Volatile
    var activeMappings: List<PortMapping> = PortMapping.defaults()
        private set

    fun updateUsbSender(newSender: (WireFrame) -> Boolean) {
        usbSender = newSender
    }

    fun updateAccessPolicy(newPolicy: LanAccessPolicy) {
        accessPolicy = newPolicy
    }

    fun closeActiveClientSocketsOnly() {
        val keys = activeConns.keys.toList()
        for (k in keys) {
            activeConns.remove(k)?.let { conn ->
                releasePerIpSlot(conn)
                conn.writeQueue.close()
                runCatching { conn.socket.close() }
            }
        }
    }

    fun start(
        mappings: List<PortMapping> = PortMapping.defaults(),
        bindAddrOverride: InetAddress? = null
    ): String {
        activeMappings = mappings.toList()
        val bindAddr = bindAddrOverride ?: resolveBindAddress(accessPolicy)
        boundHost = bindAddr.hostAddress ?: "127.0.0.1"
        for (mapping in activeMappings) {
            startListener(bindAddr, mapping.listenPort, mapping.targetAddr)
        }
        return boundHost
    }

    /**
     * Updates access policy and/or port mappings, rebinding ServerSockets only when
     * the bind address or mapping list changed, without interrupting USB AOA transport.
     */
    fun rebindListeners(
        newPolicy: LanAccessPolicy,
        newMappings: List<PortMapping> = activeMappings
    ): String {
        val oldBind = boundHost
        val oldSignature = activeMappings.map { it.listenPort to it.targetAddr }
        val newSignature = newMappings.map { it.listenPort to it.targetAddr }

        accessPolicy = newPolicy
        activeMappings = newMappings.toList()

        val nextAddr = resolveBindAddress(newPolicy)
        val nextHost = nextAddr.hostAddress ?: "127.0.0.1"
        val allowedTargets = activeMappings.map { it.targetAddr }.toSet()

        // Disconnect any currently active clients that are no longer allowed by policy or mapping list
        val keys = activeConns.keys.toList()
        for (k in keys) {
            val conn = activeConns[k] ?: continue
            if (!newPolicy.isAllowed(conn.socket.inetAddress) || conn.pcTarget !in allowedTargets) {
                closeChannel(k, notifyPc = true)
            }
        }

        val bindChanged = nextHost != oldBind
        val mappingsChanged = oldSignature != newSignature
        val listenersEmpty = synchronized(serverSockets) { serverSockets.isEmpty() }

        if (!bindChanged && !mappingsChanged && (!listenersEmpty || activeMappings.isEmpty())) {
            return boundHost
        }

        synchronized(serverSockets) {
            serverSockets.forEach { runCatching { it.close() } }
            serverSockets.clear()
        }
        boundHost = nextHost
        for (mapping in activeMappings) {
            startListener(nextAddr, mapping.listenPort, mapping.targetAddr)
        }
        return boundHost
    }

    private fun resolveBindAddress(policy: LanAccessPolicy): InetAddress {
        return if (policy.lanEnabled) {
            InetAddress.getByName("0.0.0.0")
        } else {
            findTailscaleAddress() ?: InetAddress.getByName("127.0.0.1")
        }
    }

    fun startSingleListener(bindAddr: InetAddress, listenPort: Int, pcTarget: String): Int {
        val server = ServerSocket(listenPort, 16, bindAddr)
        synchronized(serverSockets) { serverSockets.add(server) }
        val actualPort = server.localPort
        launchAcceptLoop(server, pcTarget)
        return actualPort
    }

    private fun startListener(bindAddr: InetAddress, listenPort: Int, pcTarget: String) {
        scope.launch(Dispatchers.IO) {
            val server = try {
                ServerSocket(listenPort, 16, bindAddr).also {
                    synchronized(serverSockets) { serverSockets.add(it) }
                }
            } catch (e: Exception) {
                errorCount.incrementAndGet()
                val msg = "监听 ${bindAddr.hostAddress}:$listenPort 失败: ${e.message}"
                logError(msg, e)
                onListenerError(msg)
                return@launch
            }
            launchAcceptLoop(server, pcTarget)
        }
    }

    private fun launchAcceptLoop(server: ServerSocket, pcTarget: String) {
        scope.launch(Dispatchers.IO) {
            while (!server.isClosed) {
                val sock = try {
                    server.accept()
                } catch (e: SocketException) {
                    if (server.isClosed) break
                    errorCount.incrementAndGet()
                    logError("accept() SocketException on port ${server.localPort}", e)
                    continue
                } catch (e: Exception) {
                    if (server.isClosed) break
                    errorCount.incrementAndGet()
                    logError("accept() unexpected error on port ${server.localPort}", e)
                    continue
                }

                handleAcceptedSocket(sock, pcTarget)
            }
        }
    }

    private fun checkRateLimit(remoteIp: String): Boolean {
        val now = System.currentTimeMillis()
        val dq = connectTimestampsPerIp.computeIfAbsent(remoteIp) { ArrayDeque() }
        synchronized(dq) {
            while (dq.isNotEmpty() && now - dq.first() > RATE_WINDOW_MS) {
                dq.removeFirst()
            }
            if (dq.size >= MAX_CONNECTS_PER_WINDOW) {
                return false
            }
            dq.addLast(now)
            return true
        }
    }

    private fun acquirePerIpSlot(remoteIp: String): Boolean {
        val counter = activePerIp.computeIfAbsent(remoteIp) { AtomicInteger(0) }
        while (true) {
            val cur = counter.get()
            if (cur >= MAX_CONCURRENT_PER_IP) return false
            if (counter.compareAndSet(cur, cur + 1)) return true
        }
    }

    private fun releasePerIpSlot(conn: ForwardConn) {
        if (!conn.countedPerIp || conn.remoteIp == null) return
        val counter = activePerIp[conn.remoteIp] ?: return
        val left = counter.decrementAndGet()
        if (left <= 0) {
            activePerIp.remove(conn.remoteIp, counter)
        }
    }

    private fun handleAcceptedSocket(sock: Socket, pcTarget: String) {
        val remoteAddr = sock.inetAddress
        val remoteIp = remoteAddr?.hostAddress ?: "unknown"
        val policy = accessPolicy

        // 1. Strict IP/CIDR whitelist enforcement BEFORE touching USB
        if (!policy.isAllowed(remoteAddr)) {
            rejectedCount.incrementAndGet()
            runCatching { sock.close() }
            val msg = "已拦截未授权来源 $remoteIp (目标 $pcTarget)"
            logWarn(msg)
            onClientRejected(msg)
            return
        }

        // 2. Per-IP rate limit & concurrency cap for non-loopback peers
        val enforceLimits = remoteAddr != null && !remoteAddr.isLoopbackAddress
        if (enforceLimits) {
            if (!checkRateLimit(remoteIp)) {
                rejectedCount.incrementAndGet()
                runCatching { sock.close() }
                val msg = "已限流高频连接来源 $remoteIp"
                logWarn(msg)
                onClientRejected(msg)
                return
            }
            if (!acquirePerIpSlot(remoteIp)) {
                rejectedCount.incrementAndGet()
                runCatching { sock.close() }
                val msg = "已拦截超出并发上限来源 $remoteIp (上限 $MAX_CONCURRENT_PER_IP)"
                logWarn(msg)
                onClientRejected(msg)
                return
            }
        }

        runCatching { sock.tcpNoDelay = true }
        val chId = nextChannelId.getAndIncrement()
        val writeQueue = Channel<ByteArray>(capacity = 128)
        activeConns[chId] = ForwardConn(
            socket = sock,
            writeQueue = writeQueue,
            remoteIp = remoteIp,
            countedPerIp = enforceLimits,
            pcTarget = pcTarget
        )

        val openMsg = JSONObject()
            .put("type", "OpenForward")
            .put("channel_id", chId)
            .put("target", pcTarget)
            .toString()
            .toByteArray(Charsets.UTF_8)

        val openOk = try {
            usbSender(WireFrame(0, WireFrame.STREAM_CONTROL, WireFrame.FLAG_SYN, openMsg))
        } catch (e: Exception) {
            logError("USB write threw on OpenForward ch=$chId", e)
            false
        }

        if (!openOk) {
            errorCount.incrementAndGet()
            logError("USB write failed on OpenForward ch=$chId; closing client socket while keeping listener alive")
            closeChannel(chId, notifyPc = false)
            return
        }

        // Dedicated non-blocking writer coroutine for PC -> client return bytes
        scope.launch(Dispatchers.IO) {
            try {
                val out = sock.getOutputStream()
                for (chunk in writeQueue) {
                    out.write(chunk)
                    out.flush()
                }
            } catch (e: Exception) {
                if (!sock.isClosed) {
                    errorCount.incrementAndGet()
                    logError("Failed writing PC return data to client socket ch=$chId", e)
                }
            } finally {
                closeChannel(chId, notifyPc = true)
            }
        }

        // Reader coroutine for client -> PC bytes
        scope.launch(Dispatchers.IO) {
            val buf = ByteArray(16384)
            try {
                val input = sock.getInputStream()
                while (!sock.isClosed) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    val ok = try {
                        usbSender(WireFrame(chId, WireFrame.STREAM_TCP_FORWARD, 0, buf.copyOf(n)))
                    } catch (e: Exception) {
                        logError("USB write threw on data ch=$chId", e)
                        false
                    }
                    if (!ok) {
                        errorCount.incrementAndGet()
                        logError("USB write failed on data ch=$chId; closing client socket")
                        break
                    }
                }
            } catch (e: IOException) {
                if (!sock.isClosed) {
                    errorCount.incrementAndGet()
                    logError("Client socket read IOException on ch=$chId", e)
                }
            } catch (e: Exception) {
                errorCount.incrementAndGet()
                logError("Client socket loop error on ch=$chId", e)
            } finally {
                closeChannel(chId, notifyPc = true)
            }
        }
    }

    /** Strictly non-blocking: never stalls BridgeService USB readLoop! */
    fun onUsbForwardData(channelId: Int, payload: ByteArray) {
        val conn = activeConns[channelId] ?: return
        val res = conn.writeQueue.trySend(payload)
        if (res.isFailure) {
            errorCount.incrementAndGet()
            closeChannel(channelId, notifyPc = true)
        }
    }

    fun onControlMessage(payload: ByteArray) {
        try {
            val obj = JSONObject(String(payload, Charsets.UTF_8))
            when (obj.optString("type")) {
                "ForwardAck" -> {
                    if (!obj.optBoolean("accepted", false)) {
                        val err = obj.optString("error", "rejected")
                        logError("PC rejected forward ch=${obj.optInt("channel_id")}: $err")
                        closeChannel(obj.getInt("channel_id"), notifyPc = false)
                    }
                }
                "CloseChannel" -> {
                    closeChannel(obj.getInt("channel_id"), notifyPc = false)
                }
            }
        } catch (e: Exception) {
            errorCount.incrementAndGet()
            logError("Failed parsing control message from PC", e)
        }
    }

    private fun closeChannel(channelId: Int, notifyPc: Boolean) {
        val conn = activeConns.remove(channelId) ?: return
        releasePerIpSlot(conn)
        conn.writeQueue.close()
        runCatching { conn.socket.close() }
        if (notifyPc) {
            val closeMsg = JSONObject()
                .put("type", "CloseChannel")
                .put("channel_id", channelId)
                .toString()
                .toByteArray(Charsets.UTF_8)
            runCatching {
                usbSender(WireFrame(0, WireFrame.STREAM_CONTROL, WireFrame.FLAG_FIN, closeMsg))
            }
        }
    }

    fun stop() {
        synchronized(serverSockets) {
            serverSockets.forEach { runCatching { it.close() } }
            serverSockets.clear()
        }
        closeActiveClientSocketsOnly()
    }

    private fun logError(msg: String, t: Throwable? = null) {
        runCatching { Log.e(TAG, msg, t) }
    }

    private fun logWarn(msg: String) {
        runCatching { Log.w(TAG, msg) }
    }

    companion object {
        private const val TAG = "TailscalePortForwarder"
        private const val RATE_WINDOW_MS = 10_000L
        private const val MAX_CONNECTS_PER_WINDOW = 30
        private const val MAX_CONCURRENT_PER_IP = 16

        fun findTailscaleAddress(): InetAddress? {
            return runCatching {
                val ifaces = NetworkInterface.getNetworkInterfaces()?.toList() ?: return null
                for (iface in ifaces) {
                    if (!iface.isUp || iface.isLoopback) continue
                    for (addr in iface.inetAddresses.toList()) {
                        if (addr is Inet4Address && LanAccessPolicy.isTailscaleAddress(addr)) {
                            return addr
                        }
                    }
                }
                null
            }.getOrNull()
        }
    }
}
