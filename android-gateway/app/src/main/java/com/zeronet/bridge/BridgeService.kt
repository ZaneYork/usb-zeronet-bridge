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
import android.util.Log
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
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
    private var readJob: Job? = null
    private var heartbeatJob: Job? = null
    private val httpExecutor = HttpProxyExecutor()

    private val detachReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action == UsbManager.ACTION_USB_ACCESSORY_DETACHED) {
                Log.i(TAG, "USB_ACCESSORY_DETACHED broadcast received; tearing down bridge")
                handleDisconnected(activeSessionId, "USB 配件已拔出，等待重新插线")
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

        // F-1 fix: if we already have an active healthy session for this accessory and not forced, keep it!
        if (isRunning && activeAccessory == accessory && usbTransport != null && !forceRestart) {
            Log.i(TAG, "Session #$activeSessionId already active for this accessory; ignoring duplicate start")
            publishStatus(running = true, host = boundHost, status = lastStatus)
            return START_NOT_STICKY
        }

        // Advance session generation BEFORE tearing down old session so stale callbacks cannot kill the new one
        val mySessionId = sessionSeq.incrementAndGet()
        activeSessionId = mySessionId
        teardownActiveSession()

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

        usbTransport = transport
        activeAccessory = accessory

        val fwd = TailscalePortForwarder(
            scope = scope,
            sendUsbFrame = { frame -> transport.writeFrame(frame) },
            onListenerError = { err ->
                if (activeSessionId == mySessionId) {
                    updateNotification("端口监听异常: $err")
                    publishStatus(running = isRunning, host = boundHost, status = err)
                }
            }
        )
        val bound = fwd.start(rustdeskPort = 31118, sshPort = 32222)
        forwarder = fwd

        val lastPcActivityMs = AtomicLong(System.currentTimeMillis())
        val pcAlive = AtomicBoolean(true)

        val okMsg = "USB AOA 已连接，网桥运行中 ($bound:31118 / :32222)"
        updateNotification(okMsg)
        publishStatus(running = true, host = bound, status = okMsg)

        // F-2 fix: periodic 3s heartbeat + 9s host-dead detection
        heartbeatJob = scope.launch {
            while (isActive && activeSessionId == mySessionId) {
                delay(HEARTBEAT_INTERVAL_MS)
                if (activeSessionId != mySessionId) break

                val hbPayload = JSONObject()
                    .put("type", "Heartbeat")
                    .put("ts_ms", System.currentTimeMillis())
                    .toString()
                    .toByteArray(Charsets.UTF_8)
                transport.writeFrame(WireFrame(0, WireFrame.STREAM_CONTROL, 0, hbPayload))

                val idleMs = System.currentTimeMillis() - lastPcActivityMs.get()
                if (idleMs > HOST_TIMEOUT_MS && pcAlive.compareAndSet(true, false)) {
                    val warnMsg = "USB 配件在线，但 PC 端 pc-bridge 无响应（心跳超时 >9s），等待恢复..."
                    Log.w(TAG, warnMsg)
                    updateNotification(warnMsg)
                    publishStatus(running = true, host = bound, status = warnMsg)
                }
            }
        }

        readJob = scope.launch {
            transport.readLoop(
                onFrame = { frame ->
                    lastPcActivityMs.set(System.currentTimeMillis())
                    if (pcAlive.compareAndSet(false, true) && activeSessionId == mySessionId) {
                        val recovered = "USB AOA 已连接，PC 在线 ($bound:31118 / :32222)"
                        Log.i(TAG, recovered)
                        updateNotification(recovered)
                        publishStatus(running = true, host = bound, status = recovered)
                    }

                    when (frame.streamType) {
                        WireFrame.STREAM_CONTROL -> fwd.onControlMessage(frame.payload)
                        WireFrame.STREAM_TCP_FORWARD -> fwd.onUsbForwardData(frame.channelId, frame.payload)
                        WireFrame.STREAM_HTTP_PROXY -> {
                            scope.launch {
                                val respBytes = httpExecutor.execute(frame.payload)
                                transport.writeFrame(
                                    WireFrame(frame.channelId, WireFrame.STREAM_HTTP_PROXY, 0, respBytes)
                                )
                            }
                        }
                    }
                },
                onDisconnected = { reason ->
                    if (activeSessionId == mySessionId) {
                        handleDisconnected(mySessionId, reason)
                    } else {
                        Log.d(TAG, "Ignoring stale onDisconnected for session #$mySessionId (active=#$activeSessionId)")
                    }
                }
            )
        }

        return START_NOT_STICKY
    }

    private fun teardownActiveSession() {
        heartbeatJob?.cancel()
        heartbeatJob = null
        // Close transport FIRST so readLoop sees closed=true before job cancellation
        usbTransport?.close()
        usbTransport = null
        readJob?.cancel()
        readJob = null
        forwarder?.stop()
        forwarder = null
        activeAccessory = null
    }

    private fun handleDisconnected(sessionId: Long, reason: String) {
        if (sessionId != activeSessionId) return
        Log.i(TAG, "Bridge session #$sessionId disconnected: $reason")
        teardownActiveSession()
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
            NotificationChannel(channelId, "ZeroNet Tailscale USB Bridge", NotificationManager.IMPORTANCE_LOW)
        )
        return Notification.Builder(this, channelId)
            .setContentTitle("ZeroNet USB Bridge v2.0.2")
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
        teardownActiveSession()
        isRunning = false
        isStarting = false
        scope.cancel()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        private const val TAG = "BridgeService"
        private const val HEARTBEAT_INTERVAL_MS = 3_000L
        private const val HOST_TIMEOUT_MS = 9_000L

        const val ACTION_STATUS = "com.zeronet.bridge.BRIDGE_STATUS"
        const val EXTRA_RUNNING = "running"
        const val EXTRA_HOST = "host"
        const val EXTRA_STATUS = "status"
        const val EXTRA_FORCE_RESTART = "force_restart"

        @Volatile
        var isRunning: Boolean = false
        @Volatile
        var isStarting: Boolean = false
        @Volatile
        var boundHost: String = "127.0.0.1"
        @Volatile
        var lastStatus: String = "等待 USB 连接..."
    }
}
