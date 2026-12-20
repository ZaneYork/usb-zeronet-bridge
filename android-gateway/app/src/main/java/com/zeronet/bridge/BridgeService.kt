package com.zeronet.bridge

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbAccessory
import android.hardware.usb.UsbManager
import android.os.Build
import android.os.IBinder
import android.os.SystemClock
import android.util.Log
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class BridgeService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val sessionSeq = AtomicLong(0L)
    @Volatile
    private var activeSessionId: Long = 0L
    @Volatile
    private var activeAccessory: UsbAccessory? = null

    private var usbTransport: UsbAoaTransport? = null
    private var forwarder: TailscalePortForwarder? = null
    private var outboundTcp: OutboundTcpExecutor? = null
    private var readJob: Job? = null
    private var writeJob: Job? = null
    private var heartbeatJob: Job? = null
    private var reconnectJob: Job? = null
    private var hiPriUsbTx: Channel<WireFrame>? = null
    private var loPriUsbTx: Channel<WireFrame>? = null
    private val httpExecutor = HttpProxyExecutor()

    private val detachReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action == UsbManager.ACTION_USB_ACCESSORY_DETACHED) {
                Log.i(TAG, "USB_ACCESSORY_DETACHED broadcast received; shutting down bridge cleanly")
                handleHardDisconnect(activeSessionId, "USB 配件已拔出，等待重新插线")
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        ContextCompat.registerReceiver(
            this,
            detachReceiver,
            IntentFilter(UsbManager.ACTION_USB_ACCESSORY_DETACHED),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_RELOAD_POLICY) {
            val fwd = forwarder
            if (isRunning && fwd != null) {
                val policy = LanConfigStore.loadPolicy(this)
                val mappings = PortMappingStore.loadMappings(this)
                val bound = fwd.rebindListeners(policy, mappings)
                val msg = formatRunningStatus(bound, policy, mappings, isReconnect = false)
                updateNotification(msg)
                publishStatus(running = true, host = bound, status = msg)
            }
            return START_NOT_STICKY
        }

        startForegroundNotification("正在连接 USB AOA 配件...")

        val accessory: UsbAccessory? = if (Build.VERSION.SDK_INT >= 33) {
            intent?.getParcelableExtra(UsbManager.EXTRA_ACCESSORY, UsbAccessory::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent?.getParcelableExtra(UsbManager.EXTRA_ACCESSORY)
        }
        val forceRestart = intent?.getBooleanExtra(EXTRA_FORCE_RESTART, false) ?: false

        if (accessory == null) {
            val msg = "启动网桥失败：未收到 USB 配件对象，请重新插拔数据线。"
            Log.e(TAG, msg)
            publishStatus(running = false, host = boundHost, status = msg)
            stopSelf()
            return START_NOT_STICKY
        }

        if (isRunning && activeAccessory == accessory && usbTransport != null && !forceRestart) {
            Log.i(TAG, "Session #$activeSessionId already active for this accessory; ignoring duplicate start")
            publishStatus(running = true, host = boundHost, status = lastStatus)
            return START_NOT_STICKY
        }

        val mySessionId = sessionSeq.incrementAndGet()
        activeSessionId = mySessionId
        teardownAll()

        val usbManager = getSystemService(USB_SERVICE) as UsbManager
        val transport = UsbAoaTransport(usbManager, accessory)

        if (!transport.open()) {
            val msg = "打开 USB 配件失败（openAccessory 返回空），请重新拔插数据线或重新点击授权。"
            Log.e(TAG, msg)
            updateNotification(msg)
            publishStatus(running = false, host = boundHost, status = msg)
            stopSelf()
            return START_NOT_STICKY
        }

        val policy = LanConfigStore.loadPolicy(this)
        val mappings = PortMappingStore.loadMappings(this)
        val fwd = TailscalePortForwarder(
            scope = scope,
            sendUsbFrame = { false },
            onListenerError = { err ->
                if (activeSessionId == mySessionId) {
                    updateNotification("端口监听异常: $err")
                    publishStatus(running = isRunning, host = boundHost, status = err)
                }
            },
            accessPolicy = policy,
            onClientRejected = { info ->
                lastRejected = info
                sendBroadcast(Intent(ACTION_REJECTED).apply {
                    setPackage(packageName)
                    putExtra(EXTRA_REJECTED, info)
                })
            }
        )
        val bound = fwd.start(mappings = mappings)
        forwarder = fwd
        outboundTcp = OutboundTcpExecutor(scope) { false }

        attachTransportToSession(mySessionId, accessory, transport, fwd, bound, isReconnect = false)
        return START_NOT_STICKY
    }

    private fun formatRunningStatus(
        bound: String,
        policy: LanAccessPolicy,
        mappings: List<PortMapping>,
        isReconnect: Boolean
    ): String {
        val prefix = if (isReconnect) "USB AOA 已自动重连，网桥运行中" else "USB AOA 已连接，网桥运行中"
        val portsSummary = if (mappings.isEmpty()) {
            "无转发端口"
        } else {
            mappings.joinToString(", ") { ":${it.listenPort}→${it.targetPort}" }
        }
        val modeSuffix = if (policy.lanEnabled) {
            " (Tailscale + 局域网白名单 ${policy.rules.size} 条 | $portsSummary)"
        } else {
            " ($bound | $portsSummary)"
        }
        return "$prefix$modeSuffix"
    }

    private fun attachTransportToSession(
        mySessionId: Long,
        accessory: UsbAccessory,
        transport: UsbAoaTransport,
        fwd: TailscalePortForwarder,
        bound: String,
        isReconnect: Boolean
    ) {
        usbTransport = transport
        activeAccessory = accessory

        // v2.3.2: Priority USB writer queues (Control + RustDesk/SSH ALWAYS jump ahead of browser traffic)
        hiPriUsbTx?.close()
        loPriUsbTx?.close()
        val hiQ = Channel<WireFrame>(capacity = 512)
        val loQ = Channel<WireFrame>(capacity = 512)
        hiPriUsbTx = hiQ
        loPriUsbTx = loQ

        val enqueueFrame: (WireFrame) -> Boolean = { frame ->
            val targetQ = when (frame.streamType) {
                WireFrame.STREAM_CONTROL, WireFrame.STREAM_TCP_FORWARD -> hiQ
                else -> loQ
            }
            targetQ.trySend(frame).isSuccess
        }

        fwd.updateUsbSender(enqueueFrame)
        outboundTcp?.updateUsbSender(enqueueFrame)

        writeJob?.cancel()
        writeJob = scope.launch {
            while (isActive && activeSessionId == mySessionId) {
                val next = hiQ.tryReceive().getOrNull() ?: loQ.tryReceive().getOrNull()
                if (next != null) {
                    transport.writeFrame(next)
                } else {
                    delay(2)
                }
            }
        }

        val lastPcActivityElapsed = AtomicLong(SystemClock.elapsedRealtime())
        val pcAlive = AtomicBoolean(true)
        val heartbeatInFlight = AtomicBoolean(false)
        val probeDelayMs = AtomicLong(HEARTBEAT_BASE_MS)

        val okMsg = formatRunningStatus(bound, fwd.accessPolicy, fwd.activeMappings, isReconnect)
        updateNotification(okMsg)
        publishStatus(running = true, host = bound, status = okMsg)

        heartbeatJob?.cancel()
        heartbeatJob = scope.launch {
            while (isActive && activeSessionId == mySessionId) {
                delay(probeDelayMs.get())
                if (activeSessionId != mySessionId) break

                val idleMs = SystemClock.elapsedRealtime() - lastPcActivityElapsed.get()
                if (idleMs > HOST_TIMEOUT_MS && pcAlive.compareAndSet(true, false)) {
                    val warnMsg = "USB 配件在线，但 PC 端 pc-bridge 无响应（心跳超时 >9s），退避探测中..."
                    Log.w(TAG, warnMsg)
                    updateNotification(warnMsg)
                    publishStatus(running = true, host = fwd.boundHost, status = warnMsg)
                }

                if (!pcAlive.get()) {
                    val nextDelay = (probeDelayMs.get() * 2).coerceAtMost(HEARTBEAT_MAX_BACKOFF_MS)
                    probeDelayMs.set(nextDelay)
                }

                if (heartbeatInFlight.compareAndSet(false, true)) {
                    try {
                        val hbPayload = JSONObject()
                            .put("type", "Heartbeat")
                            .put("ts_ms", System.currentTimeMillis())
                            .toString()
                            .toByteArray(Charsets.UTF_8)
                        val queued = enqueueFrame(WireFrame(0, WireFrame.STREAM_CONTROL, 0, hbPayload))
                        if (!queued) {
                            val nextDelay = (probeDelayMs.get() * 2).coerceAtMost(HEARTBEAT_MAX_BACKOFF_MS)
                            probeDelayMs.set(nextDelay)
                        }
                    } finally {
                        heartbeatInFlight.set(false)
                    }
                }
            }
        }

        readJob?.cancel()
        readJob = scope.launch {
            transport.readLoop(
                onFrame = { frame ->
                    lastPcActivityElapsed.set(SystemClock.elapsedRealtime())
                    probeDelayMs.set(HEARTBEAT_BASE_MS)
                    if (pcAlive.compareAndSet(false, true) && activeSessionId == mySessionId) {
                        val recovered = formatRunningStatus(fwd.boundHost, fwd.accessPolicy, fwd.activeMappings, isReconnect = false)
                        Log.i(TAG, recovered)
                        updateNotification(recovered)
                        publishStatus(running = true, host = fwd.boundHost, status = recovered)
                    }

                    when (frame.streamType) {
                        WireFrame.STREAM_CONTROL -> {
                            val handled = outboundTcp?.onControlMessage(frame.payload) ?: false
                            if (!handled) {
                                fwd.onControlMessage(frame.payload)
                            }
                        }
                        WireFrame.STREAM_TCP_FORWARD -> fwd.onUsbForwardData(frame.channelId, frame.payload)
                        WireFrame.STREAM_OUTBOUND_TCP -> outboundTcp?.onOutboundData(frame.channelId, frame.payload)
                        WireFrame.STREAM_HTTP_PROXY -> {
                            scope.launch {
                                val respBytes = httpExecutor.execute(frame.payload)
                                enqueueFrame(WireFrame(frame.channelId, WireFrame.STREAM_HTTP_PROXY, 0, respBytes))
                            }
                        }
                    }
                },
                onDisconnected = { reason ->
                    if (activeSessionId == mySessionId) {
                        enterReconnectLoop(mySessionId, reason)
                    } else {
                        Log.d(TAG, "Ignoring stale onDisconnected for session #$mySessionId (active=#$activeSessionId)")
                    }
                }
            )
        }
    }

    private fun enterReconnectLoop(mySessionId: Long, reason: String) {
        if (activeSessionId != mySessionId) return
        Log.w(TAG, "USB transient disconnect on session #$mySessionId ($reason); keeping listeners alive & reconnecting")

        heartbeatJob?.cancel()
        heartbeatJob = null
        writeJob?.cancel()
        writeJob = null
        hiPriUsbTx?.close()
        loPriUsbTx?.close()
        usbTransport?.close()
        usbTransport = null
        outboundTcp?.closeAll()
        forwarder?.updateUsbSender { false }
        forwarder?.closeActiveClientSocketsOnly()

        val msg = "USB 链路瞬断（$reason），保持监听并自动重连中..."
        updateNotification(msg)
        publishStatus(running = true, host = boundHost, status = msg)

        reconnectJob?.cancel()
        reconnectJob = scope.launch {
            val usbManager = getSystemService(USB_SERVICE) as UsbManager
            val deadline = SystemClock.elapsedRealtime() + RECONNECT_WINDOW_MS
            var backoffMs = 1_000L

            while (isActive && activeSessionId == mySessionId && SystemClock.elapsedRealtime() < deadline) {
                delay(backoffMs)
                if (activeSessionId != mySessionId) return@launch

                val acc = runCatching { usbManager.accessoryList?.firstOrNull() }.getOrNull()
                if (acc != null && usbManager.hasPermission(acc)) {
                    val newTransport = UsbAoaTransport(usbManager, acc)
                    if (newTransport.open()) {
                        val fwd = forwarder
                        if (fwd != null && activeSessionId == mySessionId) {
                            Log.i(TAG, "Auto-reconnected USB AOA accessory on session #$mySessionId")
                            attachTransportToSession(mySessionId, acc, newTransport, fwd, fwd.boundHost, isReconnect = true)
                            return@launch
                        } else {
                            newTransport.close()
                        }
                    }
                }
                backoffMs = (backoffMs * 2).coerceAtMost(8_000L)
            }

            if (activeSessionId == mySessionId) {
                handleHardDisconnect(mySessionId, "自动重连超时，等待重新插线")
            }
        }
    }

    private fun teardownAll() {
        reconnectJob?.cancel()
        reconnectJob = null
        heartbeatJob?.cancel()
        heartbeatJob = null
        writeJob?.cancel()
        writeJob = null
        hiPriUsbTx?.close()
        hiPriUsbTx = null
        loPriUsbTx?.close()
        loPriUsbTx = null
        usbTransport?.close()
        usbTransport = null
        readJob?.cancel()
        readJob = null
        outboundTcp?.closeAll()
        outboundTcp = null
        forwarder?.stop()
        forwarder = null
        activeAccessory = null
    }

    private fun handleHardDisconnect(sessionId: Long, reason: String) {
        if (sessionId != activeSessionId) return
        Log.i(TAG, "Bridge session #$sessionId hard disconnected: $reason")
        teardownAll()
        val msg = "未检测到 USB AOA 配件（$reason）"
        publishStatus(running = false, host = boundHost, status = msg)
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
        stopSelf()
    }

    private fun publishStatus(running: Boolean, host: String, status: String) {
        isRunning = running
        isStarting = false
        boundHost = host
        lastStatus = status
        sendBroadcast(Intent(ACTION_STATUS).apply {
            setPackage(packageName)
            putExtra(EXTRA_RUNNING, running)
            putExtra(EXTRA_HOST, host)
            putExtra(EXTRA_STATUS, status)
        })
    }

    private fun buildNotification(text: String): Notification {
        val channelId = "zeronet_bridge"
        val mgr = getSystemService(NotificationManager::class.java)
        mgr.createNotificationChannel(
            NotificationChannel(channelId, "ZeroNet USB Bridge", NotificationManager.IMPORTANCE_LOW)
        )
        return Notification.Builder(this, channelId)
            .setContentTitle("ZeroNet USB Bridge v2.4.0")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .build()
    }

    private fun startForegroundNotification(text: String) {
        startForeground(1, buildNotification(text))
    }

    private fun updateNotification(text: String) {
        val mgr = getSystemService(NotificationManager::class.java)
        mgr.notify(1, buildNotification(text))
    }

    override fun onDestroy() {
        runCatching { unregisterReceiver(detachReceiver) }
        activeSessionId = sessionSeq.incrementAndGet()
        teardownAll()
        isRunning = false
        isStarting = false
        scope.cancel()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        private const val TAG = "BridgeService"
        private const val HEARTBEAT_BASE_MS = 3_000L
        private const val HEARTBEAT_MAX_BACKOFF_MS = 30_000L
        private const val HOST_TIMEOUT_MS = 9_000L
        private const val RECONNECT_WINDOW_MS = 60_000L

        const val ACTION_STATUS = "com.zeronet.bridge.BRIDGE_STATUS"
        const val ACTION_REJECTED = "com.zeronet.bridge.CLIENT_REJECTED"
        const val ACTION_RELOAD_POLICY = "com.zeronet.bridge.RELOAD_POLICY"
        const val EXTRA_RUNNING = "running"
        const val EXTRA_HOST = "host"
        const val EXTRA_STATUS = "status"
        const val EXTRA_REJECTED = "rejected"
        const val EXTRA_FORCE_RESTART = "force_restart"

        @Volatile
        var isRunning: Boolean = false
        @Volatile
        var isStarting: Boolean = false
        @Volatile
        var boundHost: String = "127.0.0.1"
        @Volatile
        var lastStatus: String = "等待 USB 连接..."
        @Volatile
        var lastRejected: String = ""
    }
}
