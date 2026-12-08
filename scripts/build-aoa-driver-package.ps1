<#
.SYNOPSIS
    生成「ZeroNet AOA WinUSB 离线驱动包」zip（含安装脚本、驱动文件、说明、校验和）。

.DESCRIPTION
    离线机器（没有网络、不能 clone 仓库）拿到本 zip 后，解压、用管理员 PowerShell 跑
    install-aoa-winusb.ps1 即可完成驱动安装。CI 会把同一个 zip 作为 Release 资产发布，
    也可以本地生成后拷贝进 U 盘。

.PARAMETER OutputDir
    产物目录，默认 <repo>/dist

.PARAMETER Version
    包版本号，默认读取 Cargo.toml 的 workspace version

.EXAMPLE
    pwsh -File scripts/build-aoa-driver-package.ps1
#>
[CmdletBinding()]
param(
    [string]$OutputDir,
    [string]$Version
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $OutputDir) { $OutputDir = Join-Path $repoRoot 'dist' }

$driverSrc = Join-Path $repoRoot 'docs\drivers'
$scriptSrc = Join-Path $repoRoot 'scripts\install-aoa-winusb.ps1'
$readmeSrc = Join-Path $driverSrc 'README-OFFLINE.md'

foreach ($f in @($driverSrc, $scriptSrc, $readmeSrc)) {
    if (-not (Test-Path $f)) { Write-Error "缺少输入文件: $f"; exit 1 }
}

if (-not $Version) {
    $cargo = Get-Content (Join-Path $repoRoot 'Cargo.toml') -Raw
    if ($cargo -match '(?m)^version\s*=\s*"([^"]+)"') { $Version = $Matches[1] }
    else { $Version = '0.0.0' }
}

$pkgName = 'ZeroNet-AOA-WinUSB-Driver'
$stageRoot = Join-Path $OutputDir 'aoa-driver-pkg'
$stageDir = Join-Path $stageRoot $pkgName
if (Test-Path $stageRoot) { Remove-Item $stageRoot -Recurse -Force }
New-Item -ItemType Directory -Path (Join-Path $stageDir 'drivers') -Force | Out-Null

Copy-Item $scriptSrc (Join-Path $stageDir 'install-aoa-winusb.ps1')
Copy-Item $readmeSrc (Join-Path $stageDir 'README-OFFLINE.md')
$driverFiles = Get-ChildItem $driverSrc -File | Where-Object { $_.Name -ne 'README-OFFLINE.md' }
foreach ($f in $driverFiles) { Copy-Item $f.FullName (Join-Path $stageDir 'drivers') }

# 包信息追加到 README 末尾
$stamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz')
$info = @"

---

## 包信息

- 包版本：$Version
- 构建时间：$stamp
- 构建来源：ZaneYork/usb-zeronet-bridge（scripts/build-aoa-driver-package.ps1）
- 文件清单与校验和：见同目录 SHA256SUMS.txt
"@
Add-Content -Path (Join-Path $stageDir 'README-OFFLINE.md') -Value $info -Encoding UTF8

# 校验和
$sums = Get-ChildItem $stageDir -Recurse -File | Sort-Object FullName | ForEach-Object {
    $rel = $_.FullName.Substring($stageDir.Length).TrimStart('\')
    $hash = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower()
    "{0}  {1}" -f $hash, $rel
}
$sumsHeader = @(
    "# ZeroNet AOA WinUSB Driver package $Version",
    "# generated $(Get-Date -Format o)",
    '# verify: Get-FileHash -Algorithm SHA256 <file>   (or: sha256sum -c SHA256SUMS.txt)',
    ''
)
Set-Content -Path (Join-Path $stageDir 'SHA256SUMS.txt') -Value ($sumsHeader + $sums) -Encoding UTF8

# 打包（固定文件名，便于 Release 资产恒定链接）
if (-not (Test-Path $OutputDir)) { New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null }
$zipPath = Join-Path $OutputDir "$pkgName.zip"
if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
Compress-Archive -Path (Join-Path $stageRoot $pkgName) -DestinationPath $zipPath -CompressionLevel Optimal

$zipHash = (Get-FileHash $zipPath -Algorithm SHA256).Hash.ToLower()
Set-Content -Path "$zipPath.sha256" -Value "$zipHash  $pkgName.zip" -Encoding ASCII

Write-Host "[+] 打包完成：$zipPath"
Write-Host "    size   : $((Get-Item $zipPath).Length) B"
Write-Host "    sha256 : $zipHash"
Write-Host "    内容   : $($driverFiles.Count + 3) 个文件（脚本 + 说明 + SHA256SUMS + $($driverFiles.Count) 个驱动文件）"
