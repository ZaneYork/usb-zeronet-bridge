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
        statusText = TextView(this).apply { text = "等待 USB 连接..." }
        relayInput = EditText(this).apply { setText("wss://relay.example.com:8443") }
        deviceInput = EditText(this).apply { setText("offline-pc-01") }
        val btn = Button(this).apply {
            text = "连接 USB 配件并启动网关"
            setOnClickListener { checkAndAttachAccessory() }
        }
        layout.addView(statusText)
        layout.addView(relayInput)
        layout.addView(deviceInput)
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
        val usbManager = getSystemService(USB_SERVICE) as UsbManager
        val accessory = usbManager.accessoryList?.firstOrNull()
        if (accessory == null) {
            statusText.text = "未检测到 USB AOA 配件，请先插线并在 PC 端启动 pc-host"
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
        statusText.text = "已授权 USB AOA，正在启动网桥服务..."
        val svc = Intent(this, BridgeService::class.java).apply {
            putExtra(UsbManager.EXTRA_ACCESSORY, accessory)
            putExtra("relay_url", relayInput.text.toString())
            putExtra("device_id", deviceInput.text.toString())
        }
        startForegroundService(svc)
    }

    override fun onDestroy() {
        unregisterReceiver(usbReceiver)
        super.onDestroy()
    }
}
