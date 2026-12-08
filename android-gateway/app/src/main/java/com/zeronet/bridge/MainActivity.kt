package com.zeronet.bridge

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbAccessory
import android.hardware.usb.UsbManager
import android.os.Build
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat

class MainActivity : AppCompatActivity() {
    private val actionUsbPerm = "com.zeronet.bridge.USB_PERMISSION"
    private lateinit var statusText: TextView
    private lateinit var portMapText: TextView

    private val usbReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action == actionUsbPerm) {
                val acc = if (Build.VERSION.SDK_INT >= 33) {
                    intent.getParcelableExtra(UsbManager.EXTRA_ACCESSORY, UsbAccessory::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra(UsbManager.EXTRA_ACCESSORY)
                }
                if (intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false) && acc != null) {
                    startBridge(acc)
                } else {
                    statusText.text = "USB 配件授权被拒绝，请重新点击检测并在弹窗中允许。"
                }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 48, 48, 48)
        }
        statusText = TextView(this).apply { text = "正在检测 Tailscale 与 USB AOA 配件..." }
        portMapText = TextView(this).apply { setPadding(0, 24, 0, 24) }
        val btn = Button(this).apply {
            text = "刷新 Tailscale 状态并检测 USB 配件"
            setOnClickListener {
                refreshTailscaleInfo()
                checkAndAttachAccessory()
            }
        }
        layout.addView(statusText)
        layout.addView(portMapText)
        layout.addView(btn)
        setContentView(layout)

        ContextCompat.registerReceiver(
            this,
            usbReceiver,
            IntentFilter(actionUsbPerm),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
        refreshTailscaleInfo()
        checkAndAttachAccessory()
    }

    private fun refreshTailscaleInfo() {
        val tsIp = TailscalePortForwarder.findTailscaleAddress()?.hostAddress
        portMapText.text = if (tsIp != null) {
            """
            已检测到 Tailscale IP: $tsIp
            • 控制本机安卓: $tsIp:21118 (RustDesk) / :8022 (SSH)
            • 控制离线 PC: $tsIp:31118 (RustDesk) / :32222 (SSH)
            """.trimIndent()
        } else {
            "未检测到 Tailscale 虚拟网卡 (100.64.0.0/10)，请先打开官方 Tailscale App；当前将安全回退至 127.0.0.1。"
        }
    }

    private fun checkAndAttachAccessory() {
        val usbManager = getSystemService(USB_SERVICE) as? UsbManager
        if (usbManager == null) {
            statusText.text = "当前设备不支持 USB 管理服务（降级模式）。"
            return
        }
        val accessory = runCatching { usbManager.accessoryList?.firstOrNull() }.getOrNull()
        if (accessory == null) {
            statusText.text = "未检测到 USB AOA 配件（模拟器或未插线属正常现象；请使用真机连接离线 PC 并运行 pc-bridge）。"
            return
        }
        if (usbManager.hasPermission(accessory)) {
            startBridge(accessory)
        } else {
            val flags = if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0
            val pi = PendingIntent.getBroadcast(this, 0, Intent(actionUsbPerm), flags)
            usbManager.requestPermission(accessory, pi)
        }
    }

    private fun startBridge(accessory: UsbAccessory) {
        statusText.text = "已授权 USB AOA，正在启动 Tailscale 分流网桥..."
        val svc = Intent(this, BridgeService::class.java).apply {
            putExtra(UsbManager.EXTRA_ACCESSORY, accessory)
        }
        startForegroundService(svc)
    }

    override fun onDestroy() {
        runCatching { unregisterReceiver(usbReceiver) }
        super.onDestroy()
    }
}
