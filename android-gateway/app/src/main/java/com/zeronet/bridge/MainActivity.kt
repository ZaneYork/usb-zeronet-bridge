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
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.InetSocketAddress
import java.net.Socket

class MainActivity : AppCompatActivity() {
    private val actionUsbPerm = "com.zeronet.bridge.USB_PERMISSION"
    private val uiScope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private lateinit var statusText: TextView
    private lateinit var portMapText: TextView
    private lateinit var selfTestText: TextView

    private val eventReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                actionUsbPerm -> {
                    val acc = extractAccessory(intent)
                    if (intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false) && acc != null) {
                        startBridge(acc, forceRestart = false)
                    } else {
                        statusText.text = "USB 配件授权被拒绝，请重新点击检测并在弹窗中允许。"
                    }
                }
                BridgeService.ACTION_STATUS -> {
                    val status = intent.getStringExtra(BridgeService.EXTRA_STATUS) ?: return
                    statusText.text = status
                }
                UsbManager.ACTION_USB_ACCESSORY_DETACHED -> {
                    statusText.text = "未检测到 USB AOA 配件（USB 已断开，等待重新插线）"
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
        val attachBtn = Button(this).apply {
            text = "刷新 Tailscale 状态并检测 USB 配件"
            setOnClickListener {
                refreshTailscaleInfo()
                checkAndAttachAccessory(sourceIntent = null, forceRestart = true)
            }
        }
        val selfTestBtn = Button(this).apply {
            text = "回程自检 (31118 → PC 21118 → 回包)"
            setOnClickListener { runReturnPathSelfTest() }
        }
        selfTestText = TextView(this).apply {
            setPadding(0, 20, 0, 0)
            text = "自检提示：在 PC 端 127.0.0.1:21118 运行 echo/RustDesk 后点击上方按钮验证双程连通。"
        }

        layout.addView(statusText)
        layout.addView(portMapText)
        layout.addView(attachBtn)
        layout.addView(selfTestBtn)
        layout.addView(selfTestText)
        setContentView(layout)

        val filter = IntentFilter().apply {
            addAction(actionUsbPerm)
            addAction(BridgeService.ACTION_STATUS)
            addAction(UsbManager.ACTION_USB_ACCESSORY_DETACHED)
        }
        ContextCompat.registerReceiver(this, eventReceiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)

        // F-1 fix: do NOT call checkAndAttachAccessory() here — onResume() runs immediately after onCreate()
        refreshTailscaleInfo()
    }

    /** F-1 fix: update intent and let the immediately-following onResume() perform a single attach */
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
    }

    /** Single unified attach entrypoint for cold start, hot attach (onNewIntent), and foreground resume */
    override fun onResume() {
        super.onResume()
        refreshTailscaleInfo()
        if (BridgeService.isRunning) {
            statusText.text = BridgeService.lastStatus
        } else if (!BridgeService.isStarting) {
            checkAndAttachAccessory(intent, forceRestart = false)
        }
    }

    private fun extractAccessory(intent: Intent?): UsbAccessory? {
        if (intent == null) return null
        return if (Build.VERSION.SDK_INT >= 33) {
            intent.getParcelableExtra(UsbManager.EXTRA_ACCESSORY, UsbAccessory::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableExtra(UsbManager.EXTRA_ACCESSORY)
        }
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
            "未检测到 Tailscale 虚拟网卡 (100.64.0.0/10)，请先打开官方 Tailscale App；当前监听地址回退至 127.0.0.1。"
        }
    }

    private fun checkAndAttachAccessory(sourceIntent: Intent?, forceRestart: Boolean) {
        val usbManager = getSystemService(USB_SERVICE) as? UsbManager
        if (usbManager == null) {
            statusText.text = "当前设备不支持 USB 管理服务（降级模式）。"
            return
        }
        val accessory = extractAccessory(sourceIntent)
            ?: runCatching { usbManager.accessoryList?.firstOrNull() }.getOrNull()
        if (accessory == null) {
            if (!BridgeService.isRunning) {
                statusText.text = "未检测到 USB AOA 配件（模拟器或未插线属正常现象；请使用真机连接离线 PC 并运行 pc-bridge）。"
            }
            return
        }
        if ((BridgeService.isRunning || BridgeService.isStarting) && !forceRestart) {
            statusText.text = BridgeService.lastStatus
            return
        }
        if (usbManager.hasPermission(accessory)) {
            startBridge(accessory, forceRestart)
        } else {
            val flags = if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0
            val pi = PendingIntent.getBroadcast(this, 0, Intent(actionUsbPerm), flags)
            usbManager.requestPermission(accessory, pi)
        }
    }

    private fun startBridge(accessory: UsbAccessory, forceRestart: Boolean) {
        BridgeService.isStarting = true
        statusText.text = "已授权 USB AOA，正在启动 Tailscale 分流网桥..."
        val svc = Intent(this, BridgeService::class.java).apply {
            putExtra(UsbManager.EXTRA_ACCESSORY, accessory)
            putExtra(BridgeService.EXTRA_FORCE_RESTART, forceRestart)
        }
        startForegroundService(svc)
    }

    /** G5 built-in return-path self-test: connects to local 31118 -> USB -> PC 21118 -> reads return bytes */
    private fun runReturnPathSelfTest() {
        val host = BridgeService.boundHost
        selfTestText.text = "正在执行回程自检 ($host:31118)..."
        uiScope.launch {
            val result = withContext(Dispatchers.IO) {
                val startMs = System.currentTimeMillis()
                try {
                    Socket().use { sock ->
                        sock.connect(InetSocketAddress(host, 31118), 3000)
                        sock.soTimeout = 3000
                        val probe = "ZERONET_SELF_TEST_PING\n".toByteArray(Charsets.UTF_8)
                        sock.getOutputStream().write(probe)
                        sock.getOutputStream().flush()

                        val buf = ByteArray(1024)
                        val n = sock.getInputStream().read(buf)
                        val elapsed = System.currentTimeMillis() - startMs
                        if (n > 0) {
                            val preview = String(buf, 0, n, Charsets.UTF_8).trim().take(80)
                            "回程自检通过！收到 PC 回包 ($n 字节, ${elapsed}ms): $preview"
                        } else {
                            "回程自检失败：连接已建立但对端立即关闭（PC 侧 127.0.0.1:21118 可能未启动服务）"
                        }
                    }
                } catch (e: Exception) {
                    "回程自检失败：${e.javaClass.simpleName}: ${e.message}"
                }
            }
            selfTestText.text = result
        }
    }

    override fun onDestroy() {
        uiScope.cancel()
        runCatching { unregisterReceiver(eventReceiver) }
        super.onDestroy()
    }
}
