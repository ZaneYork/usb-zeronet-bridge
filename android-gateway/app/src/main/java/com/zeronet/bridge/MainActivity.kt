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
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat

class MainActivity : AppCompatActivity() {
    private val actionUsbPerm = "com.zeronet.bridge.USB_PERMISSION"
    private lateinit var statusText: TextView
    private lateinit var relayInput: EditText
    private lateinit var deviceInput: EditText
    private lateinit var tokenInput: EditText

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
                    statusText.text = "USB 配件授权被拒绝，请重新点击连接并在弹窗中允许。"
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
        statusText = TextView(this).apply { text = "正在检测 USB AOA 配件..." }
        relayInput = EditText(this).apply {
            hint = "中继地址 (wss://...)"
            setText("wss://relay.example.com:8443")
        }
        deviceInput = EditText(this).apply {
            hint = "设备 ID"
            setText("offline-pc-01")
        }
        tokenInput = EditText(this).apply {
            hint = "中继鉴权令牌 (Auth Token)"
            setText("")
        }
        val btn = Button(this).apply {
            text = "检测 USB 配件并启动网关"
            setOnClickListener { checkAndAttachAccessory() }
        }
        layout.addView(statusText)
        layout.addView(relayInput)
        layout.addView(deviceInput)
        layout.addView(tokenInput)
        layout.addView(btn)
        setContentView(layout)

        ContextCompat.registerReceiver(
            this,
            usbReceiver,
            IntentFilter(actionUsbPerm),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
        checkAndAttachAccessory()
    }

    private fun checkAndAttachAccessory() {
        val usbManager = getSystemService(USB_SERVICE) as? UsbManager
        if (usbManager == null) {
            statusText.text = "当前设备不支持 USB 管理服务（降级模式：仅可配置参数）。"
            return
        }
        val accessory = runCatching { usbManager.accessoryList?.firstOrNull() }.getOrNull()
        if (accessory == null) {
            statusText.text = "未检测到 USB AOA 配件（若当前为模拟器或未连接数据线属正常现象；请使用真机插线并在 PC 端运行 pc-host）。"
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
        val token = tokenInput.text.toString().trim()
        if (token.length < 8) {
            statusText.text = "请先填写至少 8 位的中继鉴权令牌（Auth Token）。"
            return
        }
        statusText.text = "已授权 USB AOA，正在启动网桥服务..."
        val svc = Intent(this, BridgeService::class.java).apply {
            putExtra(UsbManager.EXTRA_ACCESSORY, accessory)
            putExtra("relay_url", relayInput.text.toString().trim())
            putExtra("device_id", deviceInput.text.toString().trim())
            putExtra("auth_token", token)
        }
        startForegroundService(svc)
    }

    override fun onDestroy() {
        runCatching { unregisterReceiver(usbReceiver) }
        super.onDestroy()
    }
}
