#Requires -Version 5.1
<#
.SYNOPSIS
    为 Android AOA 相关 USB 接口安装 WinUSB 驱动（Windows 端首次使用 pc-bridge 的前置条件）。

.DESCRIPTION
    本脚本随包携带两套 libwdi/WinUSB 驱动（都放在 drivers\ 目录里）：

      1. 华为手机 AOA 切换前的 MTP 接口：USB\VID_12D1&PID_107E&MI_00
         华为（如 NOH-AN00）插线后是 12D1:107E 复合设备（MI_00=MTP/WPD，MI_01=USBSTOR），
         没有 ADB 接口也没有 AOA 厂商接口。libusb 能枚举但打不开它，pc-bridge 也无法发送
         AOA 握手请求。必须先把 MI_00 换成 WinUSB。
      2. Android AOA accessory 接口：USB\VID_18D1&PID_2D01&MI_00
         手机被切到 accessory 模式后以 VID_18D1 / PID_2D01（或 2D00）重新枚举，接口 Class 0xFF。
         Windows 没有匹配的内置 INF（黄色感叹号，Problem Code 28），需要 WinUSB 才能被 pc-bridge 打开。

    两套驱动都会安装：在场的设备立即切换驱动（pnputil /add-driver /install）；不在场的只注册（staged），
    设备出现时 Windows 自动绑定。

    ⚠ 给华为的 MTP 接口装上 WinUSB 后，该手机的 MTP 文件传输会不可用（Windows 不再加载 WPD 驱动）。
      用 -Uninstall 卸载驱动包可恢复。

.PARAMETER DriverDir
    驱动文件所在目录；默认依次找 <脚本目录>\drivers 与 <仓库>\docs\drivers。

.PARAMETER StageOnly
    只注册驱动包（不碰当前在场的设备）；设备下次出现时自动绑定。

.PARAMETER RequireDevice
    严格要求至少有目标设备在场（否则以 exit 2 失败）；安装后仍不就绪以 exit 4 失败。

.PARAMETER Uninstall
    卸载本仓库安装的两套驱动包（会解绑在场设备，不会删除手机侧数据）。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\install-aoa-winusb.ps1

.NOTES
    需要：管理员权限；Secure Boot 关闭（自签名内核驱动在开启 Secure Boot 时不会加载）。
    运行 pc-bridge 前请先 adb kill-server，否则 adb 会占着 accessory 复合设备的 MI_01 接口。
#>
[CmdletBinding()]
param(
    [string]$DriverDir,
    [switch]$StageOnly,
    [switch]$RequireDevice,
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'

function Write-Step([string]$Text) { Write-Host "[*] $Text" -ForegroundColor Cyan }
function Write-Ok([string]$Text) { Write-Host "[+] $Text" -ForegroundColor Green }
function Write-Warn2([string]$Text) { Write-Host "[!] $Text" -ForegroundColor Yellow }
function Write-Err([string]$Text) { Write-Host "[-] $Text" -ForegroundColor Red }

# ---- 0. 管理员权限 ----
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Err '需要管理员权限。请以管理员身份重新运行本脚本。'
    exit 1
}

# ---- 0. Secure Boot 检查（仅提示） ----
try {
    $sb = Confirm-SecureBootUEFI -ErrorAction Stop
    if ($sb) {
        Write-Warn2 'Secure Boot 处于开启状态：自签名驱动通常无法加载。请先关闭 Secure Boot，或改用 WHQL 签名驱动。'
    }
} catch {
    # 传统 BIOS / 非 UEFI 会抛异常，忽略
}

# ---- 1. 定位驱动包（支持：仓库布局 / 离线压缩包布局 / -DriverDir 显式指定） ----
$repoRoot = Split-Path -Parent $PSScriptRoot
$candidates = @()
if ($DriverDir) { $candidates += [pscustomobject]@{ Source = '-DriverDir'; Path = $DriverDir } }
$candidates += [pscustomobject]@{ Source = '包内 drivers\'; Path = (Join-Path $PSScriptRoot 'drivers') }
$candidates += [pscustomobject]@{ Source = '仓库 docs\drivers\'; Path = (Join-Path $repoRoot 'docs\drivers') }

$driverDir = $null
foreach ($c in $candidates) {
    if ($c.Path -and (Test-Path -LiteralPath (Join-Path $c.Path 'MTP_(Interface_0).inf'))) {
        $driverDir = $c.Path
        Write-Step "使用驱动目录（$($c.Source)）：$driverDir"
        break
    }
}
if (-not $driverDir) {
    Write-Err '没有找到驱动文件 MTP_(Interface_0).inf。'
    Write-Host '  - 仓库内运行：确保 docs\drivers\ 存在'
    Write-Host '  - 离线包内运行：确保 drivers\ 与本脚本同目录'
    Write-Host '  - 或显式指定：-DriverDir <驱动目录>'
    exit 1
}

# 两套驱动：华为 MTP 接口（AOA 切换前） + Android AOA accessory 接口（切换后）
$packages = @(
    [pscustomobject]@{
        Name       = 'Huawei MTP (pre-AOA)'
        HardwareId = 'USB\VID_12D1&PID_107E&MI_00'
        Inf        = 'MTP_(Interface_0).inf'
        Cat        = 'MTP_(Interface_0).cat'
        Cer        = 'huawei-12d1-107e-libwdi.cer'
        Thumbprint = '9A985E00BA79CBD5A53D14402C075524E5135693'
        Match      = 'mtp_\(interface_0\)'
    },
    [pscustomobject]@{
        Name       = 'AOA accessory (18D1:2D01)'
        HardwareId = 'USB\VID_18D1&PID_2D01&MI_00'
        Inf        = 'aoa-accessory-18d1-2d01.inf'
        Cat        = 'Android_Accessory_Interface_(Interface_0).cat'
        Cer        = 'aoa-winusb-libwdi.cer'
        Thumbprint = '2E13A445966B4F4F376E2681F13A1FBB885916EC'
        Match      = 'Android_Accessory_Interface|aoa-accessory-18d1'
    }
)

foreach ($pkg in $packages) {
    $pkg | Add-Member -NotePropertyName InfPath -NotePropertyValue (Join-Path $driverDir $pkg.Inf)
    $pkg | Add-Member -NotePropertyName CatPath -NotePropertyValue (Join-Path $driverDir $pkg.Cat)
    $pkg | Add-Member -NotePropertyName CerPath -NotePropertyValue (Join-Path $driverDir $pkg.Cer)
    foreach ($f in @($pkg.InfPath, $pkg.CatPath, $pkg.CerPath)) {
        if (-not (Test-Path -LiteralPath $f)) { Write-Err "缺少驱动包文件: $f"; exit 1 }
    }
}

function Get-TargetDevices {
    $found = @()
    foreach ($pkg in $packages) {
        $devs = Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue |
            Where-Object { $_.InstanceId -like "$($pkg.HardwareId)*" }
        foreach ($d in $devs) {
            $found += [pscustomobject]@{ Device = $d; Package = $pkg }
        }
    }
    return $found
}

function Get-DeviceState([string]$InstanceId) {
    $problem = (Get-PnpDeviceProperty -InstanceId $InstanceId -KeyName 'DEVPKEY_Device_ProblemCode' -ErrorAction SilentlyContinue).Data
    $service = (Get-PnpDeviceProperty -InstanceId $InstanceId -KeyName 'DEVPKEY_Device_Service' -ErrorAction SilentlyContinue).Data
    $inf = (Get-PnpDeviceProperty -InstanceId $InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath' -ErrorAction SilentlyContinue).Data
    $status = (Get-PnpDevice -PresentOnly -InstanceId $InstanceId -ErrorAction SilentlyContinue | Select-Object -First 1).Status
    $ready = ($status -eq 'OK' -and $problem -eq 0 -and $service -eq 'WinUSB')
    return [pscustomobject]@{ Status = $status; ProblemCode = $problem; Service = $service; Inf = $inf; Ready = $ready }
}

# ---- 2. 卸载分支 ----
if ($Uninstall) {
    Write-Step '查找已安装的驱动包…'
    $published = (& pnputil /enum-drivers) -join "`n"
    $targets = @()
    foreach ($block in ($published -split "`r?`n`r?`n")) {
        $m = [regex]::Match($block, '(oem\d+\.inf)')
        if (-not $m.Success) { continue }
        foreach ($pkg in $packages) {
            if ($block -match $pkg.Match) { $targets += $m.Groups[1].Value; break }
        }
    }
    $targets = @($targets | Select-Object -Unique)
    if ($targets.Count -eq 0) { Write-Warn2 '未找到已发布的 ZeroNet 驱动包，无需卸载。'; exit 0 }
    foreach ($target in $targets) {
        Write-Step "卸载 $target …"
        & pnputil /delete-driver $target /uninstall /force
    }
    Write-Ok '卸载完成。'
    exit 0
}

# ---- 3. 找设备（设备不在场也能先注册驱动包） ----
$targets = @()
if (-not $StageOnly) {
    Write-Step '查找目标接口（华为 12D1:107E&MI_00 / AOA 18D1:2D01&MI_00）…'
    $targets = @(Get-TargetDevices)
}

if ($StageOnly -or $targets.Count -eq 0) {
    if ($RequireDevice) {
        Write-Err '没有找到目标 USB 接口，且指定了 -RequireDevice。'
        Write-Host @'
  设备没插 / 没被识别，常见原因：
    - 手机没插线，或没开「USB 调试 / 选择 USB 用途」；
    - 华为手机：插线后应是 12D1:107E 复合设备（设备管理器里能看到 MTP 接口）；
    - 普通 Android 手机：需要先让 App 被 USB_ACCESSORY_ATTACHED 拉起（插线后打开 ZeroNet Gateway），
      或让 pc-bridge 完成一次 AOA 握手（它会主动把手机切到 accessory 模式）。
  去掉 -RequireDevice 可只注册驱动包（设备出现时自动绑定）。
'@
        exit 2
    }
    Write-Warn2 '当前没有目标 USB 设备在场 —— 将以「仅注册驱动包」模式继续（设备出现时自动绑定）。'
} else {
    foreach ($t in $targets) {
        Write-Step "目标设备: $($t.Device.InstanceId)  [$($t.Package.Name)]"
    }
    $allReady = $true
    foreach ($t in $targets) {
        $st = Get-DeviceState $t.Device.InstanceId
        if ($st.Ready) {
            Write-Ok "已就绪：$($t.Device.InstanceId) Status=OK, ProblemCode=0, Service=WinUSB, INF=$($st.Inf)"
        } else {
            $allReady = $false
            Write-Warn2 "当前状态: $($t.Device.InstanceId) Status=$($st.Status), ProblemCode=$($st.ProblemCode), Service=$($st.Service), INF=$($st.Inf)"
        }
    }
    if ($allReady) {
        Write-Ok '在场设备均已就绪；仍会确保两套驱动包都已注册到系统。'
    }
}

# ---- 4. 信任随包证书（两套驱动各一张 libwdi 自签名证书） ----
foreach ($pkg in $packages) {
    $imported = $false
    foreach ($store in 'Root', 'TrustedPublisher') {
        $found = Get-ChildItem "Cert:\LocalMachine\$store" -ErrorAction SilentlyContinue |
            Where-Object { $_.Thumbprint -eq $pkg.Thumbprint }
        if (-not $found) {
            Import-Certificate -FilePath $pkg.CerPath -CertStoreLocation "Cert:\LocalMachine\$store" | Out-Null
            Write-Ok "证书已导入 $store（$($pkg.Thumbprint)）"
            $imported = $true
        }
    }
    if (-not $imported) {
        Write-Ok "证书已在 Root + TrustedPublisher 中（$($pkg.Thumbprint)）"
    }
}

# ---- 5. 安装驱动（两套都注册；在场设备立即切换驱动，不在场的 staged） ----
foreach ($pkg in $packages) {
    $present = @($targets | Where-Object { $_.Package.HardwareId -eq $pkg.HardwareId })
    if ($present.Count -gt 0 -and -not $StageOnly) {
        Write-Step "安装 WinUSB INF（$($pkg.Inf)，pnputil /add-driver /install）…"
        $addOut = (& pnputil /add-driver $pkg.InfPath /install) 2>&1
    } else {
        Write-Step "注册 WinUSB 驱动包（$($pkg.Inf)，pnputil /add-driver，设备出现时自动绑定）…"
        $addOut = (& pnputil /add-driver $pkg.InfPath) 2>&1
    }
    $addOut | ForEach-Object { Write-Host "    $_" }
}

# ---- 6. 复查 ----
Start-Sleep -Seconds 2
$after = @(Get-TargetDevices)

if ($after.Count -eq 0) {
    Write-Ok '驱动包已注册到系统（staged）。'
    Write-Ok '设备出现时会自动绑定 WinUSB：华为 12D1:107E 的 MI_00（MTP 接口）或 AOA 18D1:2D01 的 MI_00。'
    Write-Host @'
  触发 AOA 切换的方式（任选其一）：
    - 手机插线后打开 ZeroNet Gateway，点「刷新 TAILSCALE 状态并检测 USB 配件」；
    - 或在 PC 端先 adb kill-server，再启动 pc-bridge，由它完成 AOA 握手把手机切过去。
'@
    if ($RequireDevice) { Write-Err '指定了 -RequireDevice：设备当前不在场。'; exit 3 }
    exit 0
}

$ok = $true
foreach ($t in $after) {
    $st = Get-DeviceState $t.Device.InstanceId
    if ($st.Ready) {
        Write-Ok "就绪：$($t.Device.InstanceId) Status=OK, ProblemCode=0, Service=WinUSB, INF=$($st.Inf)"
    } else {
        $ok = $false
        Write-Err "安装后仍未就绪: $($t.Device.InstanceId) Status=$($st.Status), ProblemCode=$($st.ProblemCode), Service=$($st.Service), INF=$($st.Inf)"
    }
}

if ($ok) {
    Write-Ok '安装成功。下一步：adb kill-server 后运行 pc-bridge，日志应出现 "USB AOA accessory connected"。'
    exit 0
}

Write-Host @'
  排查建议：
    - 重新插拔数据线，让手机重新枚举后再运行一次；
    - 若提示 "pending system reboot"，重启 Windows 后再试；
    - 若该接口此前被 libusbK / libusb-win32 绑定过，先用 Zadig 的 "Replace Driver" 换回 WinUSB；
    - 仍然失败时删除设备树中的该节点：pnputil /remove-device "<InstanceId>"，再插拔重试。
'@
exit 4
