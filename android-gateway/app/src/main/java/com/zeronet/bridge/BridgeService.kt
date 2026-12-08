package com.zeronet.bridge

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Intent
import android.hardware.usb.UsbAccessory
import android.hardware.usb.UsbManager
import android.os.Build
import android.os.IBinder
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

class BridgeService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var usbTransport: UsbAoaTransport? = null
    private var forwarder: TailscalePortForwarder? = null
    private val httpExecutor = HttpProxyExecutor()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startForegroundNotification()
        val accessory: UsbAccessory? = if (Build.VERSION.SDK_INT >= 33) {
            intent?.getParcelableExtra(UsbManager.EXTRA_ACCESSORY, UsbAccessory::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent?.getParcelableExtra(UsbManager.EXTRA_ACCESSORY)
        }

        if (accessory != null) {
            val usbManager = getSystemService(USB_SERVICE) as UsbManager
            val transport = UsbAoaTransport(usbManager, accessory)
            if (transport.open()) {
                usbTransport = transport
                val fwd = TailscalePortForwarder(scope) { frame -> transport.writeFrame(frame) }
                fwd.start(rustdeskPort = 31118, sshPort = 32222)
                forwarder = fwd

                scope.launch {
                    transport.readLoop { frame ->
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
                    }
                }
            }
        }
        return START_STICKY
    }

    private fun startForegroundNotification() {
        val channelId = "zeronet_bridge"
        val mgr = getSystemService(NotificationManager::class.java)
        mgr.createNotificationChannel(
            NotificationChannel(channelId, "ZeroNet Tailscale USB Bridge", NotificationManager.IMPORTANCE_LOW)
        )
        val notif = Notification.Builder(this, channelId)
            .setContentTitle("ZeroNet USB Bridge v2.0")
            .setContentText("Tailscale 分流网桥运行中 (PC: 31118/32222)")
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .build()
        startForeground(1, notif)
    }

    override fun onDestroy() {
        forwarder?.stop()
        scope.cancel()
        usbTransport?.close()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null
}
