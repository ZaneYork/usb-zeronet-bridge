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
import kotlinx.coroutines.launch

class BridgeService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var usbTransport: UsbAoaTransport? = null
    private var forwarder: TailscalePortForwarder? = null
    private var readJob: Job? = null
    private val httpExecutor = HttpProxyExecutor()

    private val detachReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action == UsbManager.ACTION_USB_ACCESSORY_DETACHED) {
                Log.i(TAG, "USB_ACCESSORY_DETACHED broadcast received; tearing down bridge")
                handleDisconnected("USB 配件已拔出，等待重新插线")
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

        if (accessory == null) {
            val msg = "启动网桥失败：未收到 USB 配件对象，请重新插拔数据线。"
            Log.e(TAG, msg)
            publishStatus(running = false, host = boundHost, status = msg)
            stopSelf()
            return START_NOT_STICKY
        }

        // Cleanly tear down any previous connection before rebuilding (P0-1 idempotency)
        teardownActiveSession()

        val usbManager = getSystemService(USB_SERVICE) as UsbManager
        val transport = UsbAoaTransport(usbManager, accessory)

        if (!transport.open()) {
            // P1-2 fix: explicit error reporting instead of silent foreground hang
            val msg = "打开 USB 配件失败（openAccessory 返回空），请重新拔插数据线或重新点击授权。"
            Log.e(TAG, msg)
            updateNotification(msg)
            publishStatus(running = false, host = boundHost, status = msg)
            stopSelf()
            return START_NOT_STICKY
        }

        usbTransport = transport
        val fwd = TailscalePortForwarder(
            scope = scope,
            sendUsbFrame = { frame -> transport.writeFrame(frame) },
            onListenerError = { err ->
                updateNotification("端口监听异常: $err")
                publishStatus(running = isRunning, host = boundHost, status = err)
            }
        )
        val bound = fwd.start(rustdeskPort = 31118, sshPort = 32222)
        forwarder = fwd

        val okMsg = "USB AOA 已连接，网桥运行中 ($bound:31118 / :32222)"
        updateNotification(okMsg)
        publishStatus(running = true, host = bound, status = okMsg)

        readJob = scope.launch {
            transport.readLoop(
                onFrame = { frame ->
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
                    handleDisconnected(reason)
                }
            )
        }

        return START_NOT_STICKY
    }

    private fun teardownActiveSession() {
        readJob?.cancel()
        readJob = null
        forwarder?.stop()
        forwarder = null
        usbTransport?.close()
        usbTransport = null
    }

    private fun handleDisconnected(reason: String) {
        Log.i(TAG, "Bridge disconnected: $reason")
        teardownActiveSession()
        val msg = "未检测到 USB AOA 配件（$reason）"
        publishStatus(running = false, host = boundHost, status = msg)
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
        stopSelf()
    }

    private fun publishStatus(running: Boolean, host: String, status: String) {
        isRunning = running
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
            .setContentTitle("ZeroNet USB Bridge v2.0.1")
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
        teardownActiveSession()
        isRunning = false
        scope.cancel()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        private const val TAG = "BridgeService"
        const val ACTION_STATUS = "com.zeronet.bridge.BRIDGE_STATUS"
        const val EXTRA_RUNNING = "running"
        const val EXTRA_HOST = "host"
        const val EXTRA_STATUS = "status"

        @Volatile
        var isRunning: Boolean = false
        @Volatile
        var boundHost: String = "127.0.0.1"
        @Volatile
        var lastStatus: String = "等待 USB 连接..."
    }
}
