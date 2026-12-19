#requires -Version 5.1
<#
.SYNOPSIS
    Загружает закреплённые версии ядер (sing-box, Xray) и wintun.dll в resources\cores.

.DESCRIPTION
    Идемпотентно: уже существующие файлы нужной версии не перекачиваются.
    Источники (GitHub Releases):
    sing-box 1.14.10 https://github.com/SagerNet/sing-box/releases/download/v1.14.10/sing-box-1.14.10-windows-amd64.zip
      Xray     26.11.9 https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-windows-64.zip
    wintun.dll и лицензии берутся из архива Xray (LICENSE-Wintun), libcronet.dll — из архива sing-box.
    Архивы кэшируются в .cache\downloads.

.PARAMETER Force
    Перекачать архивы и перезаписать файлы ядер, даже если версии совпадают.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\fetch_cores.ps1
#>
[CmdletBinding()]
param(
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
} catch {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

$SingBoxVersion = '1.14.10'
$XrayVersion = '26.11.9'
$SingBoxUrl = "https://github.com/SagerNet/sing-box/releases/download/v$SingBoxVersion/sing-box-$SingBoxVersion-windows-amd64.zip"
$XrayUrl = "https://github.com/XTLS/Xray-core/releases/download/v$XrayVersion/Xray-windows-64.zip"

$ScriptDir = $PSScriptRoot
$ProjectRoot = Split-Path -Parent $ScriptDir
$CoresDir = Join-Path (Join-Path $ProjectRoot 'resources') 'cores'
$CacheRoot = Join-Path $ProjectRoot '.cache'
$CacheDir = Join-Path $CacheRoot 'downloads'
function Write-Step([string]$Message) { Write-Host "[cores] $Message" -ForegroundColor Cyan }

function Invoke-Download {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [Parameter(Mandatory = $true)][string]$OutFile,
        [int]$Retries = 3
    )
    $part = "${OutFile}.part"
    for ($i = 1; $i -le $Retries; $i++) {
        try {
            if (Test-Path -LiteralPath $part) { Remove-Item -LiteralPath $part -Force -ErrorAction SilentlyContinue }
            Invoke-WebRequest -Uri $Uri -OutFile $part -UseBasicParsing -TimeoutSec 180 -Headers @{ 'User-Agent' = 'ShelbyThrone-builder/1.0' }
            if (-not (Test-Path -LiteralPath $part) -or (Get-Item -LiteralPath $part).Length -le 0) {
                throw 'получен пустой файл'
            }
            Move-Item -LiteralPath $part -Destination $OutFile -Force
            return
        } catch {
            if (Test-Path -LiteralPath $part) { Remove-Item -LiteralPath $part -Force -ErrorAction SilentlyContinue }
            if ($i -eq $Retries) {
                throw "Не удалось скачать $Uri после $Retries попыток: $($_.Exception.Message)"
            }
            Write-Warning "Повтор загрузки ($i/$Retries): $Uri"
            Start-Sleep -Seconds (2 * $i)
        }
    }
}

function Format-ProcessArgument {
    param([AllowNull()][string]$Arg)
    if ($null -eq $Arg -or $Arg.Length -eq 0) { return '""' }
    if ($Arg -notmatch '[\s"]') { return $Arg }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append([char]34)
    $backslashes = 0
    foreach ($ch in $Arg.ToCharArray()) {
        if ($ch -eq '\') {
            $backslashes++
        } elseif ($ch -eq '"') {
            [void]$sb.Append([char]92, ($backslashes * 2 + 1))
            [void]$sb.Append([char]34)
            $backslashes = 0
        } else {
            if ($backslashes -gt 0) { [void]$sb.Append([char]92, $backslashes); $backslashes = 0 }
            [void]$sb.Append($ch)
        }
    }
    if ($backslashes -gt 0) { [void]$sb.Append([char]92, ($backslashes * 2)) }
    [void]$sb.Append([char]34)
    return $sb.ToString()
}

function Invoke-Process {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$Arguments = @(),
        [string]$WorkingDirectory = ''
    )
    $argLine = (@($Arguments) | ForEach-Object { Format-ProcessArgument ([string]$_) }) -join ' '
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = $argLine
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    if ($WorkingDirectory) { $psi.WorkingDirectory = $WorkingDirectory }
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    [void]$p.Start()
    try {
        $stdout = $p.StandardOutput.ReadToEnd()
        $stderr = $p.StandardError.ReadToEnd()
        $p.WaitForExit()
        $code = $p.ExitCode
    } finally {
        $p.Dispose()
    }
    return [pscustomobject]@{
        ExitCode       = [int]$code
        StandardOutput = $stdout
        StandardError  = $stderr
        Output         = (($stdout + "`n" + $stderr).Trim())
    }
}
function Get-SingBoxVersion([string]$Exe) {
    if (-not (Test-Path -LiteralPath $Exe)) { return $null }
    try {
        $r = Invoke-Process -FilePath $Exe -Arguments @('version')
        if ($r.Output -match 'sing-box version\s+(\d+\.\d+\.\d+\S*)') { return $Matches[1] }
    } catch { }
    return $null
}

function Get-XrayVersion([string]$Exe) {
    if (-not (Test-Path -LiteralPath $Exe)) { return $null }
    try {
        $r = Invoke-Process -FilePath $Exe -Arguments @('version')
        if ($r.Output -match 'Xray\s+(\d+\.\d+\.\d+\S*)') { return $Matches[1] }
    } catch { }
    return $null
}

function Expand-ToCache {
    param([string]$ZipPath, [string]$ExtractDir)
    if (Test-Path -LiteralPath $ExtractDir) { Remove-Item -LiteralPath $ExtractDir -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $ExtractDir | Out-Null
    Expand-Archive -LiteralPath $ZipPath -DestinationPath $ExtractDir -Force
}

function Find-FileRecursive([string]$Root, [string]$Name) {
    $found = Get-ChildItem -LiteralPath $Root -Recurse -File -Filter $Name -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($found) { return $found.FullName }
    return $null
}

New-Item -ItemType Directory -Force -Path $CoresDir, $CacheDir | Out-Null

# --- sing-box -----------------------------------------------------------------
$sbExe = Join-Path $CoresDir 'sing-box.exe'
$sbZip = Join-Path $CacheDir "sing-box-$SingBoxVersion-windows-amd64.zip"
$sbExtract = Join-Path $CacheDir 'sing-box-extract'
$sbNeed = $Force -or -not (Test-Path -LiteralPath $sbExe)
if (-not $sbNeed) {
    $current = Get-SingBoxVersion $sbExe
    if ($current -ne $SingBoxVersion) {
        Write-Host "[cores] sing-box: найдено '$current', требуется $SingBoxVersion — обновляю."
        $sbNeed = $true
    }
}

if ($sbNeed) {
    if ($Force -or -not (Test-Path -LiteralPath $sbZip)) {
        Write-Step "Скачиваю sing-box $SingBoxVersion..."
        Invoke-Download -Uri $SingBoxUrl -OutFile $sbZip
    } else {
        Write-Step "Использую кэш sing-box: $sbZip"
    }
    Expand-ToCache -ZipPath $sbZip -ExtractDir $sbExtract
    $foundExe = Find-FileRecursive $sbExtract 'sing-box.exe'
    if (-not $foundExe) { throw "В архиве sing-box не найден sing-box.exe" }
    try {
        Copy-Item -LiteralPath $foundExe -Destination $sbExe -Force
    } catch {
        throw "Не удалось заменить $sbExe (возможно, sing-box.exe запущен). Закройте ядро и повторите: $($_.Exception.Message)"
    }
    $cronet = Find-FileRecursive $sbExtract 'libcronet.dll'
    if ($cronet) { Copy-Item -LiteralPath $cronet -Destination (Join-Path $CoresDir 'libcronet.dll') -Force }
    $license = Find-FileRecursive $sbExtract 'LICENSE'
    if ($license) { Copy-Item -LiteralPath $license -Destination (Join-Path $CoresDir 'LICENSE-sing-box.txt') -Force }
} else {
    Write-Step "sing-box $SingBoxVersion уже на месте — пропускаю."
    # Дозаполняем libcronet.dll / лицензию из уже распакованного кэша, если они есть.
    if (Test-Path -LiteralPath $sbExtract) {
        $cronet = Find-FileRecursive $sbExtract 'libcronet.dll'
        if ($cronet -and -not (Test-Path -LiteralPath (Join-Path $CoresDir 'libcronet.dll'))) {
            Copy-Item -LiteralPath $cronet -Destination (Join-Path $CoresDir 'libcronet.dll') -Force
        }
        $license = Find-FileRecursive $sbExtract 'LICENSE'
        if ($license -and -not (Test-Path -LiteralPath (Join-Path $CoresDir 'LICENSE-sing-box.txt'))) {
            Copy-Item -LiteralPath $license -Destination (Join-Path $CoresDir 'LICENSE-sing-box.txt') -Force
        }
    }
}

# --- Xray + wintun ------------------------------------------------------------
$xrayExe = Join-Path $CoresDir 'xray.exe'
$xrayZip = Join-Path $CacheDir "Xray-$XrayVersion-windows-64.zip"
$xrayExtract = Join-Path $CacheDir 'xray-extract'
$wintunDll = Join-Path $CoresDir 'wintun.dll'
$xrayNeed = $Force -or -not (Test-Path -LiteralPath $xrayExe)
if (-not $xrayNeed) {
    $current = Get-XrayVersion $xrayExe
    if ($current -ne $XrayVersion) {
        Write-Host "[cores] Xray: найдено '$current', требуется $XrayVersion — обновляю."
        $xrayNeed = $true
    }
}

$needExtract = $xrayNeed -or -not (Test-Path -LiteralPath $wintunDll) -or -not (Test-Path -LiteralPath (Join-Path $CoresDir 'LICENSE-wintun.txt'))
if ($needExtract -and -not (Test-Path -LiteralPath $xrayExtract)) {
    if ($Force -or -not (Test-Path -LiteralPath $xrayZip)) {
        Write-Step "Скачиваю Xray $XrayVersion..."
        Invoke-Download -Uri $XrayUrl -OutFile $xrayZip
    }
    Expand-ToCache -ZipPath $xrayZip -ExtractDir $xrayExtract
}

if ($xrayNeed) {
    if ($Force -or -not (Test-Path -LiteralPath $xrayZip)) {
        Write-Step "Скачиваю Xray $XrayVersion..."
        Invoke-Download -Uri $XrayUrl -OutFile $xrayZip
    } else {
        Write-Step "Использую кэш Xray: $xrayZip"
    }
    if (-not (Test-Path -LiteralPath $xrayExtract)) {
        Expand-ToCache -ZipPath $xrayZip -ExtractDir $xrayExtract
    }
    $foundExe = Find-FileRecursive $xrayExtract 'xray.exe'
    if (-not $foundExe) { throw "В архиве Xray не найден xray.exe" }
    try {
        Copy-Item -LiteralPath $foundExe -Destination $xrayExe -Force
    } catch {
        throw "Не удалось заменить $xrayExe (возможно, xray.exe запущен). Закройте ядро и повторите: $($_.Exception.Message)"
    }
} else {
    Write-Step "Xray $XrayVersion уже на месте — пропускаю."
}

if (Test-Path -LiteralPath $xrayExtract) {
    $wintun = Find-FileRecursive $xrayExtract 'wintun.dll'
    if ($wintun -and ($Force -or -not (Test-Path -LiteralPath $wintunDll))) {
        Copy-Item -LiteralPath $wintun -Destination $wintunDll -Force
        Write-Step "Скопирован wintun.dll."
    }
    $wintunLicense = Find-FileRecursive $xrayExtract 'LICENSE-Wintun'
    if ($wintunLicense -and ($Force -or -not (Test-Path -LiteralPath (Join-Path $CoresDir 'LICENSE-wintun.txt')))) {
        Copy-Item -LiteralPath $wintunLicense -Destination (Join-Path $CoresDir 'LICENSE-wintun.txt') -Force
    }
    $xrayLicense = Find-FileRecursive $xrayExtract 'LICENSE'
    if ($xrayLicense -and ($Force -or -not (Test-Path -LiteralPath (Join-Path $CoresDir 'LICENSE-xray.txt')))) {
        # LICENSE в архиве Xray — это MPL-2.0 (без LICENSE-Wintun).
        if ($xrayLicense -ne $wintunLicense) {
            Copy-Item -LiteralPath $xrayLicense -Destination (Join-Path $CoresDir 'LICENSE-xray.txt') -Force
        }
    }
}

# --- Проверка -----------------------------------------------------------------
$sbNow = Get-SingBoxVersion $sbExe
$xrayNow = Get-XrayVersion $xrayExe
$problems = @()
if ($sbNow -ne $SingBoxVersion) { $problems += "sing-box: ожидалось $SingBoxVersion, получено '$sbNow'" }
if ($xrayNow -ne $XrayVersion) { $problems += "Xray: ожидалось $XrayVersion, получено '$xrayNow'" }
if (-not (Test-Path -LiteralPath $wintunDll)) { $problems += 'wintun.dll отсутствует' }

Write-Host ''
Write-Host '=== Итог по ядрам ===' -ForegroundColor Green
foreach ($name in @('sing-box.exe', 'xray.exe', 'wintun.dll', 'libcronet.dll')) {
    $p = Join-Path $CoresDir $name
    if (Test-Path -LiteralPath $p) {
        $len = (Get-Item -LiteralPath $p).Length
        Write-Host ("  [ok] {0,-16} {1,12} байт" -f $name, $len)
    } else {
        Write-Host ("  [--] {0,-16} отсутствует" -f $name)
    }
}
Write-Host ("  sing-box: {0}" -f $(if ($sbNow) { $sbNow } else { 'не определяется' }))
Write-Host ("  Xray:     {0}" -f $(if ($xrayNow) { $xrayNow } else { 'не определяется' }))

if ($problems.Count -gt 0) {
    Write-Host ''
    Write-Host 'ПРОБЛЕМЫ:' -ForegroundColor Red
    $problems | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
    exit 1
}
Write-Host 'Ядра в порядке.' -ForegroundColor Green
exit 0
