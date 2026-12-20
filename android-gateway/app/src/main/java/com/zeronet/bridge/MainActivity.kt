package com.zeronet.bridge

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.graphics.Typeface
import android.hardware.usb.UsbAccessory
import android.hardware.usb.UsbManager
import android.os.Build
import android.os.Bundle
import android.text.InputType
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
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
    private lateinit var mappingsInput: EditText
    private lateinit var mappingStatusText: TextView
    private lateinit var lanSwitch: Switch
    private lateinit var whitelistInput: EditText
    private lateinit var lanStatusText: TextView
    private lateinit var selfTestBtn: Button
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
                    refreshNetworkInfo()
                }
                BridgeService.ACTION_REJECTED -> {
                    val rejected = intent.getStringExtra(BridgeService.EXTRA_REJECTED) ?: return
                    lanStatusText.text = "安全拦截：$rejected"
                }
                UsbManager.ACTION_USB_ACCESSORY_DETACHED -> {
                    statusText.text = "未检测到 USB AOA 配件（USB 已断开，等待重新插线）"
                }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val scroll = ScrollView(this)
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 48, 48, 48)
        }
        scroll.addView(layout)

        statusText = TextView(this).apply { text = "正在检测网络与 USB AOA 配件..." }
        portMapText = TextView(this).apply { setPadding(0, 24, 0, 24) }

        // Docker-style port mapping editor
        val mappingHeader = TextView(this).apply {
            text = "端口映射清单（类似 Docker -p：手机端口:PC端口）"
            setTypeface(null, Typeface.BOLD)
            setPadding(0, 12, 0, 8)
        }
        mappingsInput = EditText(this).apply {
            hint = "每行一条：手机端口:PC端口 [# 备注]\n默认：\n31118:21118 # RustDesk\n32222:22 # SSH\n示例：33389:3389 # RDP"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            typeface = Typeface.MONOSPACE
            minLines = 3
            setText(PortMappingStore.getRaw(this@MainActivity))
        }
        val mappingBtnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
        }
        val saveMappingsBtn = Button(this).apply {
            text = "保存端口映射并生效"
            setOnClickListener { savePortMappings() }
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.5f)
        }
        val resetMappingsBtn = Button(this).apply {
            text = "恢复默认"
            setOnClickListener { resetDefaultPortMappings() }
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        mappingBtnRow.addView(saveMappingsBtn)
        mappingBtnRow.addView(resetMappingsBtn)

        mappingStatusText = TextView(this).apply {
            setPadding(0, 8, 0, 20)
        }

        // LAN security access controls
        val lanHeader = TextView(this).apply {
            text = "局域网安全接入（免 Tailscale）"
            setTypeface(null, Typeface.BOLD)
            setPadding(0, 12, 0, 8)
        }
        lanSwitch = Switch(this).apply {
            text = "允许局域网连接（长期生效，仅放行白名单）"
            isChecked = LanConfigStore.isLanEnabled(this@MainActivity)
            setPadding(0, 8, 0, 12)
        }
        whitelistInput = EditText(this).apply {
            hint = "允许的局域网 IP 或 CIDR（换行/逗号分隔）\n例如：\n192.168.1.50\n192.168.1.0/24"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            typeface = Typeface.MONOSPACE
            minLines = 3
            setText(LanConfigStore.getWhitelistRaw(this@MainActivity))
        }
        val saveLanBtn = Button(this).apply {
            text = "保存局域网白名单并立即生效"
            setOnClickListener { saveLanSettings() }
        }
        lanStatusText = TextView(this).apply {
            setPadding(0, 12, 0, 24)
        }

        val attachBtn = Button(this).apply {
            text = "刷新网络状态并检测 USB 配件"
            setOnClickListener {
                refreshNetworkInfo()
                checkAndAttachAccessory(sourceIntent = null, forceRestart = true)
            }
        }
        selfTestBtn = Button(this).apply {
            setOnClickListener { runReturnPathSelfTest() }
        }
        selfTestText = TextView(this).apply {
            setPadding(0, 20, 0, 0)
            text = "自检提示：在 PC 端启动首条映射对应的本地服务后，点击上方按钮验证双程连通。"
        }

        layout.addView(statusText)
        layout.addView(portMapText)
        layout.addView(mappingHeader)
        layout.addView(mappingsInput)
        layout.addView(mappingBtnRow)
        layout.addView(mappingStatusText)
        layout.addView(lanHeader)
        layout.addView(lanSwitch)
        layout.addView(whitelistInput)
        layout.addView(saveLanBtn)
        layout.addView(lanStatusText)
        layout.addView(attachBtn)
        layout.addView(selfTestBtn)
        layout.addView(selfTestText)
        setContentView(scroll)

        val filter = IntentFilter().apply {
            addAction(actionUsbPerm)
            addAction(BridgeService.ACTION_STATUS)
            addAction(BridgeService.ACTION_REJECTED)
            addAction(UsbManager.ACTION_USB_ACCESSORY_DETACHED)
        }
        ContextCompat.registerReceiver(this, eventReceiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)

        refreshNetworkInfo()
        refreshMappingStatusSummary()
        refreshLanStatusSummary()
    }

    /** F-1 fix: update intent and let the immediately-following onResume() perform a single attach */
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
    }

    /** Single unified attach entrypoint for cold start, hot attach (onNewIntent), and foreground resume */
    override fun onResume() {
        super.onResume()
        refreshNetworkInfo()
        refreshMappingStatusSummary()
        refreshLanStatusSummary()
        if (BridgeService.isRunning) {
            statusText.text = BridgeService.lastStatus
        } else if (!BridgeService.isStarting) {
            checkAndAttachAccessory(intent, forceRestart = false)
        }
    }

    private fun triggerServiceReload() {
        if (BridgeService.isRunning) {
            val reloadIntent = Intent(this, BridgeService::class.java).apply {
                action = BridgeService.ACTION_RELOAD_POLICY
            }
            startService(reloadIntent)
        }
    }

    private fun savePortMappings() {
        val raw = mappingsInput.text?.toString() ?: ""
        val parsed = PortMapping.parseList(raw)

        if (parsed.invalidEntries.isNotEmpty()) {
            mappingStatusText.text =
                "保存失败：格式无效（需 手机端口1024~65535:PC端口1~65535，且不可重复）：${parsed.invalidEntries.joinToString(", ")}"
            return
        }

        val normalized = parsed.mappings.joinToString("\n") { it.toConfigLine() }
        PortMappingStore.save(this, normalized)
        mappingsInput.setText(normalized)
        triggerServiceReload()
        refreshNetworkInfo()

        mappingStatusText.text = if (parsed.mappings.isEmpty()) {
            "已保存：当前端口映射清单为空（不监听任何转发端口）。"
        } else {
            "已保存并生效：共 ${parsed.mappings.size} 条端口映射（无需拔插 USB）。"
        }
    }

    private fun resetDefaultPortMappings() {
        val defaultRaw = PortMappingStore.resetDefault(this)
        mappingsInput.setText(defaultRaw)
        triggerServiceReload()
        refreshNetworkInfo()
        mappingStatusText.text = "已恢复默认映射（31118→21118 RustDesk，32222→22 SSH）并生效。"
    }

    private fun refreshMappingStatusSummary() {
        val mappings = PortMappingStore.loadMappings(this)
        mappingStatusText.text = "当前生效映射：${mappings.size} 条（手机监听端口 1024~65535 → PC 127.0.0.1）"
        val first = mappings.firstOrNull()
        selfTestBtn.text = if (first != null) {
            "回程自检 (${first.listenPort} → PC ${first.targetPort} → 回包)"
        } else {
            "回程自检（请先添加至少一条端口映射）"
        }
    }

    private fun saveLanSettings() {
        val enabled = lanSwitch.isChecked
        val raw = whitelistInput.text?.toString() ?: ""
        val parsed = LanAccessPolicy.parseWhitelist(raw)

        if (parsed.invalidEntries.isNotEmpty()) {
            lanStatusText.text = "保存失败：存在无效 IP 或网段（仅支持 IPv4 及 /8~/32）：${parsed.invalidEntries.joinToString(", ")}"
            return
        }

        val normalized = parsed.rules.joinToString("\n") { it.canonical }
        LanConfigStore.save(this, enabled, normalized)
        whitelistInput.setText(normalized)
        triggerServiceReload()

        refreshNetworkInfo()
        lanStatusText.text = when {
            !enabled -> "已关闭局域网接入（当前仅允许 Tailscale 与本机回环）。"
            parsed.rules.isEmpty() -> "已开启局域网开关，但白名单为空（安全策略：默认拒绝所有局域网连接），请至少填写 1 条允许的 IP 或网段。"
            else -> "已保存并生效：允许局域网长期接入，白名单共 ${parsed.rules.size} 条（单 IP 并发上限 16、防洪泛限流已启用）。"
        }
    }

    private fun refreshLanStatusSummary() {
        val policy = LanConfigStore.loadPolicy(this)
        val base = when {
            !policy.lanEnabled -> "局域网接入：已关闭（仅 Tailscale / 本机回环）"
            policy.rules.isEmpty() -> "局域网接入：已开启，但白名单为空（默认拒绝所有局域网 IP）"
            else -> "局域网接入：已开启（长期生效），白名单 ${policy.rules.size} 条"
        }
        val rej = BridgeService.lastRejected
        lanStatusText.text = if (rej.isNotEmpty()) "$base\n最近拦截：$rej" else base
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

    private fun refreshNetworkInfo() {
        val tsIp = TailscalePortForwarder.findTailscaleAddress()?.hostAddress
        val lanIps = LanAccessPolicy.findLanAddresses().mapNotNull { it.hostAddress }
        val policy = LanConfigStore.loadPolicy(this)
        val mappings = PortMappingStore.loadMappings(this)

        val sb = StringBuilder()
        if (tsIp != null) {
            sb.appendLine("Tailscale IP: $tsIp")
            for (m in mappings) {
                sb.appendLine("• $tsIp${m.toDisplaySummary()}")
            }
        } else {
            sb.appendLine("Tailscale: 未检测到 (100.64.0.0/10)")
        }

        if (policy.lanEnabled) {
            if (lanIps.isNotEmpty()) {
                val primaryLan = lanIps.first()
                sb.appendLine("局域网 IP: ${lanIps.joinToString(", ")}")
                for (m in mappings) {
                    sb.appendLine("• $primaryLan${m.toDisplaySummary()}")
                }
            } else {
                sb.appendLine("局域网 IP: 未检测到 Wi-Fi/以太网局域网地址")
            }
        } else if (tsIp == null) {
            sb.appendLine("当前未开启局域网接入，监听地址回退至 127.0.0.1。")
        }

        portMapText.text = sb.toString().trim()
        refreshMappingStatusSummary()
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
        statusText.text = "已授权 USB AOA，正在启动分流网桥..."
        val svc = Intent(this, BridgeService::class.java).apply {
            putExtra(UsbManager.EXTRA_ACCESSORY, accessory)
            putExtra(BridgeService.EXTRA_FORCE_RESTART, forceRestart)
        }
        startForegroundService(svc)
    }

    /** G5 built-in return-path self-test: connects to first mapped port -> USB -> PC target -> reads return bytes */
    private fun runReturnPathSelfTest() {
        val first = PortMappingStore.loadMappings(this).firstOrNull()
        if (first == null) {
            selfTestText.text = "自检跳过：当前端口映射清单为空，请先配置至少一条映射。"
            return
        }
        val rawHost = BridgeService.boundHost
        val host = if (rawHost == "0.0.0.0") "127.0.0.1" else rawHost
        val listenPort = first.listenPort
        val targetAddr = first.targetAddr
        selfTestText.text = "正在执行回程自检 ($host:$listenPort → PC $targetAddr)..."
        uiScope.launch {
            val result = withContext(Dispatchers.IO) {
                val startMs = System.currentTimeMillis()
                try {
                    Socket().use { sock ->
                        sock.connect(InetSocketAddress(host, listenPort), 3000)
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
                            "回程自检失败：连接已建立但对端立即关闭（PC 侧 $targetAddr 可能未启动服务）"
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
