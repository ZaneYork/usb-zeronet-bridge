#Requires -Version 5.1
<#
.SYNOPSIS
    为 Android AOA accessory 接口安装 WinUSB 驱动（Windows 端首次使用 pc-bridge 的前置条件）。

.DESCRIPTION
    Android 进入 AOA accessory 模式后会以 VID_18D1 / PID_2D00 或 PID_2D01 重新枚举，
    接口 Class 为 0xFF。Windows 没有匹配的内置 INF，设备管理器会显示黄色感叹号
    （Problem Code 28: 未安装驱动程序），libusb 打开时报 "Operation not supported"。

    本脚本使用仓库内自带的自签名驱动包（docs/drivers，由 libwdi/Zadig 生成）完成安装：
      1. 检查管理员权限
      2. 找到处于 accessory 模式的接口
      3. 把随包证书导入 Root + TrustedPublisher（仅在尚未导入时）
      4. pnputil 安装 INF
      5. 复查 PnP 状态并输出结论

.PARAMETER HardwareId
    要绑定的硬件 ID，默认 USB\VID_18D1&PID_2D01&MI_00（accessory + adb 复合模式）。
    纯 accessory 模式（PID_2D00）需要另一份 PID_2D00 的驱动包。

.PARAMETER Uninstall
    卸载本仓库安装的驱动包（不会删除手机侧数据）。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\install-aoa-winusb.ps1

.NOTES
    需要：管理员权限；Secure Boot 关闭（自签名内核驱动在开启 Secure Boot 时不会加载）。
    安装前请确保手机已经进入 accessory 模式（插线后运行一次 ZeroNet Gateway，
    或让 pc-bridge 完成一次 AOA 握手）。
#>
[CmdletBinding()]
param(
    [string]$HardwareId = 'USB\VID_18D1&PID_2D01&MI_00',
    [string]$DriverDir,
    # 只把驱动包注册进系统（不需要设备在场）；设备下次进入 accessory 模式时自动绑定
    [switch]$StageOnly,
    # 严格要求设备当前在场且安装后即就绪（否则以 exit 2 / exit 4 失败）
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
    if ($c.Path -and (Test-Path (Join-Path $c.Path 'aoa-accessory-18d1-2d01.inf'))) {
        $driverDir = $c.Path
        Write-Step "使用驱动目录（$($c.Source)）：$driverDir"
        break
    }
}
if (-not $driverDir) {
    Write-Err '没有找到驱动文件 aoa-accessory-18d1-2d01.inf。'
    Write-Host '  - 仓库内运行：确保 docs\drivers\ 存在'
    Write-Host '  - 离线包内运行：确保 drivers\ 与本脚本同目录'
    Write-Host '  - 或显式指定：-DriverDir <驱动目录>'
    exit 1
}

$infPath = Join-Path $driverDir 'aoa-accessory-18d1-2d01.inf'
$catPath = Join-Path $driverDir 'Android_Accessory_Interface_(Interface_0).cat'
$cerPath = Join-Path $driverDir 'aoa-winusb-libwdi.cer'

foreach ($f in @($infPath, $catPath, $cerPath)) {
    if (-not (Test-Path $f)) { Write-Err "缺少驱动包文件: $f"; exit 1 }
}

# ---- 2. 卸载分支 ----
if ($Uninstall) {
    Write-Step '查找已安装的驱动包…'
    $published = (& pnputil /enum-drivers) -join "`n"
    $target = $null
    foreach ($block in ($published -split "`r?`n`r?`n")) {
        if ($block -match 'Android_Accessory_Interface') {
            if ($block -match '(oem\d+\.inf)') { $target = $Matches[1] }
        }
    }
    if (-not $target) { Write-Warn2 '未找到已发布的 Android Accessibility 驱动包，无需卸载。'; exit 0 }
    Write-Step "卸载 $target …"
    & pnputil /delete-driver $target /uninstall /force
    Write-Ok '卸载完成。'
    exit 0
}

# ---- 3. 找设备（可选：设备不在 AOA 模式也能先注册驱动包） ----
$device = $null
if (-not $StageOnly) {
    Write-Step "查找 accessory 接口（匹配 ${HardwareId}*）…"
    $devices = Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue |
        Where-Object { $_.InstanceId -like "$HardwareId*" }
    if ($devices) { $device = $devices | Select-Object -First 1 }
}

if ($StageOnly -or -not $device) {
    if ($RequireDevice) {
        Write-Err '没有找到 accessory 接口，且指定了 -RequireDevice。'
        Write-Host @'
  设备没进入 AOA 模式，常见原因：
    - 手机没插线 / 没运行 ZeroNet Gateway；
    - 手机处于纯 ADB 模式（VID_18D1 PID_4EE7），需要先让 App 被 USB_ACCESSORY_ATTACHED 拉起；
    - pc-bridge 还没完成一次 AOA 握手（它会主动把手机切到 accessory 模式）。
  去掉 -RequireDevice 可只注册驱动包（设备出现时自动绑定）。
'@
        exit 2
    }
    Write-Warn2 '当前没有 accessory 设备在场 —— 将以「仅注册驱动包」模式继续（不影响后续自动绑定）。'
} else {
    Write-Step "目标设备: $($device.InstanceId)"
}

# ---- 4. 已就绪则直接返回 ----
if ($device) {
    $problem = (Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName 'DEVPKEY_Device_ProblemCode' -ErrorAction SilentlyContinue).Data
    $service = (Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName 'DEVPKEY_Device_Service' -ErrorAction SilentlyContinue).Data
    $inf = (Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath' -ErrorAction SilentlyContinue).Data
    if ($device.Status -eq 'OK' -and $problem -eq 0 -and $service -eq 'WinUSB') {
        Write-Ok "已就绪：Status=OK, ProblemCode=0, Service=WinUSB, INF=$inf"
        Write-Ok '无需重复安装。可直接运行 pc-bridge（记得先 adb kill-server）。'
        exit 0
    }
    Write-Warn2 "当前状态: Status=$($device.Status), ProblemCode=$problem, Service=$service, INF=$inf"
}

# ---- 5. 信任随包证书 ----
$thumbprint = '2E13A445966B4F4F376E2681F13A1FBB885916EC'
$needImport = $false
foreach ($store in 'Root', 'TrustedPublisher') {
    $found = Get-ChildItem "Cert:\LocalMachine\$store" -ErrorAction SilentlyContinue |
        Where-Object { $_.Thumbprint -eq $thumbprint }
    if (-not $found) { $needImport = $true; Write-Step "$store 缺少证书，稍后导入。" }
}
if ($needImport) {
    foreach ($store in 'Root', 'TrustedPublisher') {
        $found = Get-ChildItem "Cert:\LocalMachine\$store" -ErrorAction SilentlyContinue |
            Where-Object { $_.Thumbprint -eq $thumbprint }
        if (-not $found) {
            Import-Certificate -FilePath $cerPath -CertStoreLocation "Cert:\LocalMachine\$store" | Out-Null
            Write-Ok "证书已导入 $store"
        }
    }
} else {
    Write-Ok '证书已在 Root + TrustedPublisher 中。'
}

# ---- 6. 安装驱动 ----
if ($device) {
    Write-Step '安装 WinUSB INF（pnputil /add-driver /install）…'
    $addOut = (& pnputil /add-driver $infPath /install) 2>&1
} else {
    Write-Step '注册 WinUSB 驱动包（pnputil /add-driver，设备出现时自动绑定）…'
    $addOut = (& pnputil /add-driver $infPath) 2>&1
}
$addOut | ForEach-Object { Write-Host "    $_" }

# ---- 7. 复查 ----
Start-Sleep -Seconds 2
$device = Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue |
    Where-Object { $_.InstanceId -like "$HardwareId*" } | Select-Object -First 1

if (-not $device) {
    Write-Ok '驱动包已注册到系统（staged）。'
    Write-Ok '设备首次进入 accessory 模式（VID_18D1&PID_2D01）时会自动绑定 WinUSB，无需再跑本脚本。'
    Write-Host @'
  触发 accessory 模式的方式（任选其一）：
    - 手机插线后打开 ZeroNet Gateway，点「刷新 TAILSCALE 状态并检测 USB 配件」；
    - 或在 PC 端先 adb kill-server，再启动 pc-bridge，由它完成 AOA 握手把手机切过去。
'@
    if ($RequireDevice) { Write-Err '指定了 -RequireDevice：设备当前不在场。'; exit 3 }
    exit 0
}

$problem = (Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName 'DEVPKEY_Device_ProblemCode' -ErrorAction SilentlyContinue).Data
$service = (Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName 'DEVPKEY_Device_Service' -ErrorAction SilentlyContinue).Data
$inf = (Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath' -ErrorAction SilentlyContinue).Data

if ($device.Status -eq 'OK' -and $problem -eq 0 -and $service -eq 'WinUSB') {
    Write-Ok "安装成功：Status=OK, ProblemCode=0, Service=WinUSB, INF=$inf"
    Write-Ok '下一步：adb kill-server 后运行 pc-bridge，日志应出现 "USB AOA accessory connected"。'
    exit 0
}

Write-Err "安装后仍未就绪: Status=$($device.Status), ProblemCode=$problem, Service=$service, INF=$inf"
Write-Host @'
  排查建议：
    - 重新插拔数据线，让手机重新枚举后再运行一次；
    - 若提示 "pending system reboot"，重启 Windows 后再试；
    - 若该接口此前被 libusbK / libusb-win32 绑定过，先用 Zadig 的 "Replace Driver" 换回 WinUSB；
    - 仍然失败时删除设备树中的该节点：pnputil /remove-device "<InstanceId>"，再插拔重试。
'@
exit 4
