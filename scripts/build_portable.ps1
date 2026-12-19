#requires -Version 5.1
<#
.SYNOPSIS
    Собирает нативный Rust-клиент ShelbyThrone и упаковывает портативную папку ShelbyThrone_portable.

.DESCRIPTION
    Основной скрипт финальной сборки (Windows PowerShell 5.1 / PowerShell 7).
    Клиент — нативный Rust + Slint (декларативный UI в native/ui), frontend/npm больше не используются.
    Шаги:
      1. Rust: cargo build --release в исключительно папке native\
         (cargo ищется в PATH и в %USERPROFILE%\.cargo\bin). При сетевой ошибке загрузки
         зависимостей автоматически пробуется повтор с --offline (если есть кэш cargo).
      2. По умолчанию cargo test --release --lib в native\ (отключается -SkipTests).
      3. Копирование native\target\release\ShelbyThrone.exe в портативную папку.
      4. Копирование runtime-файлов resources\cores и resources\rulesets.
      5. portable.flag, README_PORTABLE.md, data\ (скрипты, исходники списков и manifest в portable не попадают).
      6. Проверка ключевых файлов и запуск validate_rulesets.ps1 для .srs.

    Скрипт идемпотентен (data\ не очищается, кроме устаревшего data\webview), работает
    из любой текущей папки. При ошибке возвращает ненулевой код и явно сообщает, чего
    не хватает. Exe-пустышка не создаётся: если native-клиент ещё не собран, сборка
    завершается ошибкой, а существующий exe в портативной папке не перезаписывается.

.PARAMETER SourceDir
    Папка исходников ShelbyThrone_src. По умолчанию определяется автоматически
    (папка скрипта / её родитель / соседняя ShelbyThrone_src рядом с portable).

.PARAMETER OutputDir
    Портативная папка. По умолчанию — ..\ShelbyThrone_portable рядом с ShelbyThrone_src.

.PARAMETER ExeName
    Имя собранного exe (по умолчанию ShelbyThrone; файл native\target\release\ShelbyThrone.exe).

.PARAMETER SkipBuild
    Не запускать cargo: только упаковать уже собранный native\target\release\<ExeName>.exe
    (и имеющиеся ресурсы). Если exe нет — сборка завершится ошибкой.

.PARAMETER SkipTests
    Не запускать cargo test --release --lib.

.PARAMETER SkipRulesetValidation
    Не запускать validate_rulesets.ps1 (не рекомендуется).

.PARAMETER CargoOffline
    Передавать cargo флаг --offline с самого начала (сборка только из локального кэша cargo).

.PARAMETER SkipFrontend
    Устаревший параметр (frontend/npm удалён). Принимается для совместимости и игнорируется.

.PARAMETER ForceFrontend
    Устаревший параметр (frontend/npm удалён). Принимается для совместимости и игнорируется.

.PARAMETER SkipInstall
    Устаревший параметр (npm-зависимостей больше нет). Принимается для совместимости и игнорируется.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build_portable.ps1

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build_portable.ps1 -SkipTests

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File build_portable.ps1 -SourceDir C:\src\ShelbyThrone_src -SkipBuild
#>
[CmdletBinding()]
param(
    [string]$SourceDir = '',
    [string]$OutputDir = '',
    [string]$ExeName = 'ShelbyThrone',
    [switch]$SkipBuild,
    [switch]$SkipTests,
    [switch]$SkipRulesetValidation,
    [switch]$CargoOffline,
    [switch]$SkipFrontend,
    [switch]$ForceFrontend,
    [switch]$SkipInstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$ScriptDir = $PSScriptRoot
$script:CargoUseOffline = [bool]$CargoOffline

# --------------------------------------------------------------------------- helpers
function Write-Step([string]$Message) { Write-Host "[build] $Message" -ForegroundColor Cyan }
function Write-Ok([string]$Message) { Write-Host "  [ok] $Message" -ForegroundColor Green }
function Write-Warn2([string]$Message) { Write-Host "  [!] $Message" -ForegroundColor Yellow }
function Write-Bad2([string]$Message) { Write-Host "  [ОШИБКА] $Message" -ForegroundColor Red }

function Get-Tail([AllowNull()][string]$Text, [int]$Max = 6000) {
    if ($null -eq $Text) { return '' }
    if ($Text.Length -le $Max) { return $Text }
    return $Text.Substring($Text.Length - $Max)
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
        # Читаем оба потока одновременно. Последовательное ReadToEnd stdout,
        # а затем stderr зависает, как только cargo заполняет буфер stderr
        # прогресс-строками сборки (около 4 КБ).
        $outTask = $p.StandardOutput.ReadToEndAsync()
        $errTask = $p.StandardError.ReadToEndAsync()
        $p.WaitForExit()
        $stdout = $outTask.GetAwaiter().GetResult()
        $stderr = $errTask.GetAwaiter().GetResult()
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

function Invoke-CargoStep {
    param(
        [Parameter(Mandatory = $true)][string]$CargoExe,
        [Parameter(Mandatory = $true)][string]$WorkDir,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $true)][string]$Label
    )
    $baseArgs = @($Arguments)
    if ($script:CargoUseOffline) { $baseArgs += '--offline' }
    $r = Invoke-Process -FilePath $CargoExe -Arguments $baseArgs -WorkingDirectory $WorkDir
    if ($r.ExitCode -eq 0) {
        if ($script:CargoUseOffline) { Write-Ok "$Label (--offline) завершён." } else { Write-Ok "$Label завершён." }
        return $r
    }
    $networkPattern = '(?i)(failed to download|could not connect|network failure|spurious network error|failed to get|connection refused|timed out|dns error|failed to fetch|failed to query|error sending request|SSL connect error|Could not resolve host|failed to load source)'
    if (-not $script:CargoUseOffline -and ($r.Output -match $networkPattern)) {
        Write-Warn2 "${Label}: похоже на проблему с сетью/загрузкой зависимостей — пробую с --offline."
        $r2 = Invoke-Process -FilePath $CargoExe -Arguments (@($Arguments) + @('--offline')) -WorkingDirectory $WorkDir
        if ($r2.ExitCode -eq 0) {
            $script:CargoUseOffline = $true
            Write-Ok "$Label выполнен с --offline (зависимости взяты из локального кэша cargo)."
            return $r2
        }
        Write-Warn2 "$Label с --offline тоже не удался — показываю ошибку второй попытки."
        return $r2
    }
    return $r
}

function Test-IsSourceRoot([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    if (-not (Test-Path -LiteralPath (Join-Path (Join-Path $Path 'native') 'Cargo.toml'))) { return $false }
    return ((Test-Path -LiteralPath (Join-Path $Path 'scripts')) -or (Test-Path -LiteralPath (Join-Path $Path 'resources')))
}

function Copy-DirContents([string]$From, [string]$To, [string]$Label) {
    if (-not (Test-Path -LiteralPath $From)) { return $false }
    New-Item -ItemType Directory -Force -Path $To | Out-Null
    Copy-Item -Path (Join-Path $From '*') -Destination $To -Recurse -Force
    Write-Ok "$Label -> $To"
    return $true
}

# --------------------------------------------------------------------------- resolve paths
if ($SkipFrontend -or $ForceFrontend -or $SkipInstall) {
    Write-Warn2 'Параметры -SkipFrontend/-ForceFrontend/-SkipInstall устарели: frontend/npm в сборке больше нет, они игнорируются.'
}

if (-not $SourceDir) {
    $parentOfScriptDir = Split-Path -Parent $ScriptDir
    $candidates = @(
        $ScriptDir,
        $parentOfScriptDir,
        (Join-Path $ScriptDir 'ShelbyThrone_src'),
        (Join-Path $parentOfScriptDir 'ShelbyThrone_src')
    )
    foreach ($c in $candidates) {
        if (Test-IsSourceRoot $c) { $SourceDir = $c; break }
    }
}
if (-not $SourceDir -or -not (Test-Path -LiteralPath $SourceDir)) {
    Write-Host '[build] Не найден исходный проект ShelbyThrone_src (нужна папка native с Cargo.toml).' -ForegroundColor Red
    Write-Host '[build] Запустите скрипт из ShelbyThrone_src\scripts или укажите -SourceDir <путь к ShelbyThrone_src>.' -ForegroundColor Red
    exit 1
}
$SourceDir = (Resolve-Path -LiteralPath $SourceDir).Path
if (-not (Test-IsSourceRoot $SourceDir)) {
    Write-Host "[build] Папка '$SourceDir' не похожа на ShelbyThrone_src (нет native\Cargo.toml или рядом нет scripts/resources)." -ForegroundColor Red
    exit 1
}

if (-not $OutputDir) {
    if ((Split-Path -Leaf $SourceDir) -ieq 'ShelbyThrone_src') {
        $OutputDir = Join-Path (Split-Path -Parent $SourceDir) 'ShelbyThrone_portable'
    } else {
        $OutputDir = Join-Path $SourceDir 'ShelbyThrone_portable'
    }
} elseif (-not [IO.Path]::IsPathRooted($OutputDir)) {
    $OutputDir = [IO.Path]::GetFullPath((Join-Path (Get-Location).Path $OutputDir))
}
if ([IO.Path]::GetFullPath($OutputDir).TrimEnd('\') -ieq $SourceDir.TrimEnd('\')) {
    Write-Host '[build] OutputDir не может совпадать с SourceDir.' -ForegroundColor Red
    exit 1
}

Write-Host ''
Write-Host '=== ShelbyThrone: сборка портативной версии (нативный Rust-клиент) ===' -ForegroundColor Green
Write-Host "  Исходники:   $SourceDir"
Write-Host "  Native crate: $(Join-Path $SourceDir 'native')"
Write-Host "  Портативная: $OutputDir"
Write-Host "  Режим:       SkipBuild=$SkipBuild SkipTests=$SkipTests CargoOffline=$CargoOffline"
Write-Host ''

$failedSteps = New-Object System.Collections.Generic.List[string]
$exeMissing = $false
$nativeDir = Join-Path $SourceDir 'native'
$exeSrc = Join-Path (Join-Path (Join-Path $nativeDir 'target') 'release') ($ExeName + '.exe')

if (-not (Test-Path -LiteralPath (Join-Path $nativeDir 'Cargo.toml'))) {
    Write-Host "[build] Не найден $nativeDir\Cargo.toml — исходники нативного клиента отсутствуют." -ForegroundColor Red
    exit 1
}

# --------------------------------------------------------------------------- 1. cargo build
if (-not $SkipBuild) {
    $cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
    if (Test-Path -LiteralPath (Join-Path $cargoBin 'cargo.exe')) {
        if ($env:PATH -notlike "*$cargoBin*") {
            $env:PATH = "$cargoBin;$env:PATH"
            Write-Step "В PATH добавлен $cargoBin"
        }
    }
    $cargoCmd = Get-Command 'cargo.exe' -ErrorAction SilentlyContinue
    $cargoExe = $null
    if ($cargoCmd) {
        $cargoExe = $cargoCmd.Source
    } elseif (Test-Path -LiteralPath (Join-Path $cargoBin 'cargo.exe')) {
        $cargoExe = Join-Path $cargoBin 'cargo.exe'
    }
    if (-not $cargoExe) {
        $failedSteps.Add('cargo не найден')
        throw 'cargo не найден. Установите Rust (rustup, toolchain x86_64-pc-windows-msvc) и Visual Studio Build Tools с компонентом C++.'
    }

    Write-Step 'cargo build --release (native)'
    $cr = Invoke-CargoStep -CargoExe $cargoExe -WorkDir $nativeDir -Arguments @('build', '--release') -Label 'cargo build --release'
    if ($cr.ExitCode -ne 0) {
        $failedSteps.Add('cargo build')
        throw "cargo build --release завершился с кодом $($cr.ExitCode):`n$(Get-Tail $cr.Output)"
    }

    if (-not $SkipTests) {
        Write-Step 'cargo test --release --lib (native)'
        $tr = Invoke-CargoStep -CargoExe $cargoExe -WorkDir $nativeDir -Arguments @('test', '--release', '--lib') -Label 'cargo test --release --lib'
        if ($tr.ExitCode -ne 0) {
            $failedSteps.Add('cargo test')
            throw "cargo test --release --lib завершился с кодом $($tr.ExitCode):`n$(Get-Tail $tr.Output)"
        }
    } else {
        Write-Step 'Тесты пропущены (-SkipTests).'
    }
} else {
    Write-Step 'Rust-сборка и тесты пропущены (-SkipBuild): упаковываю уже собранный exe.'
}

# --------------------------------------------------------------------------- 2. exe
if (-not (Test-Path -LiteralPath $exeSrc)) {
    $exeMissing = $true
    Write-Bad2 "Не найден собранный exe: $exeSrc"
    $relDir = Join-Path (Join-Path $nativeDir 'target') 'release'
    if (Test-Path -LiteralPath $relDir) {
        $exeCandidates = @(Get-ChildItem -LiteralPath $relDir -File -Filter '*.exe' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
        if ($exeCandidates.Count -gt 0) {
            Write-Warn2 "В target\release есть: $($exeCandidates -join ', '). Если имя отличается, укажите -ExeName."
        }
    }
    $existingPortableExe = Join-Path $OutputDir ($ExeName + '.exe')
    if (Test-Path -LiteralPath $existingPortableExe) {
        Write-Warn2 "В портативной папке уже есть $ExeName.exe — он оставлен без изменений (новый exe не найден, старый не перезаписываю)."
    }
    Write-Warn2 'Соберите клиент: запустите скрипт без -SkipBuild (нужны Rust/Cargo и Visual Studio Build Tools C++).'
}

# --------------------------------------------------------------------------- 3-5. copy
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

if (Test-Path -LiteralPath $exeSrc) {
    $exeDst = Join-Path $OutputDir ($ExeName + '.exe')
    try {
        Copy-Item -LiteralPath $exeSrc -Destination $exeDst -Force
    } catch {
        throw "Не удалось скопировать exe в $exeDst (возможно, приложение запущено). Закройте ShelbyThrone и повторите: $($_.Exception.Message)"
    }
    Write-Ok "Exe -> $exeDst ($((Get-Item -LiteralPath $exeDst).Length) байт)"
}

$resourcesDir = Join-Path $SourceDir 'resources'
$coresSrc = Join-Path $resourcesDir 'cores'
$rulesSrc = Join-Path $resourcesDir 'rulesets'
$outResources = Join-Path $OutputDir 'resources'
$outCores = Join-Path $outResources 'cores'
$outRules = Join-Path $outResources 'rulesets'
New-Item -ItemType Directory -Force -Path $outResources | Out-Null

if (-not (Copy-DirContents $coresSrc $outCores 'resources\cores')) {
    Write-Warn2 "В исходниках отсутствует $coresSrc (ядра не скопированы)."
}
$helperSrc = Join-Path $nativeDir 'target\release\discord-helper.exe'
if (Test-Path -LiteralPath $helperSrc -PathType Leaf) {
    Copy-Item -LiteralPath $helperSrc -Destination (Join-Path $outCores 'discord-helper.exe') -Force
    Write-Ok "Помощник Discord -> resources\cores\discord-helper.exe"
} else {
    Write-Warn2 "Не найден $helperSrc (помощник Discord не обновлён)."
}
$proxyDllSrc = Join-Path $nativeDir 'target\release\shelby_discord_proxy.dll'
$proxyDllDst = Join-Path $outCores 'shelby-discord-proxy.dll'
if (Test-Path -LiteralPath $proxyDllSrc -PathType Leaf) {
    Copy-Item -LiteralPath $proxyDllSrc -Destination $proxyDllDst -Force
    Copy-Item -LiteralPath $proxyDllSrc -Destination (Join-Path $coresSrc 'shelby-discord-proxy.dll') -Force
    Write-Ok "Модуль Discord-прокси -> resources\cores\shelby-discord-proxy.dll"
} else {
    Write-Warn2 "Не найден $proxyDllSrc (модуль Discord-прокси не обновлён)."
}
if (-not (Copy-DirContents $rulesSrc $outRules 'resources\rulesets')) {
    Write-Warn2 "В исходниках отсутствует $rulesSrc (правила не скопированы)."
}

# Чистим устаревшие .srs в портативной папке (которых нет в registry.json).
$outRegistry = Join-Path $outRules 'registry.json'
if (Test-Path -LiteralPath $outRegistry -PathType Leaf) {
    try {
        $reg = Get-Content -LiteralPath $outRegistry -Raw -Encoding UTF8 | ConvertFrom-Json
        $allowed = New-Object System.Collections.Generic.HashSet[string]
        foreach ($e in @($reg)) {
            $p = $e.PSObject.Properties['file']
            if ($p -and $p.Value) { [void]$allowed.Add([string]$p.Value) }
        }
        foreach ($f in @(Get-ChildItem -LiteralPath $outRules -File -Filter '*.srs' -ErrorAction SilentlyContinue)) {
            if (-not $allowed.Contains($f.Name)) {
                Remove-Item -LiteralPath $f.FullName -Force
                Write-Host "  [clean] удалён устаревший $($f.Name)"
            }
        }
    } catch {
        Write-Warn2 "Не удалось прочитать registry.json для чистки устаревших .srs: $($_.Exception.Message)"
    }
}

# README
$readmeSrc = Join-Path $SourceDir 'README_PORTABLE.md'
$readmeDst = Join-Path $OutputDir 'README_PORTABLE.md'
if (Test-Path -LiteralPath $readmeSrc) {
    Copy-Item -LiteralPath $readmeSrc -Destination $readmeDst -Force
    Write-Ok "README_PORTABLE.md -> $readmeDst"
} elseif (Test-Path -LiteralPath $readmeDst) {
    Write-Step 'README_PORTABLE.md: в исходниках нет, оставляю существующий в портативной папке.'
} else {
    Write-Warn2 "Нет README_PORTABLE.md ни в исходниках, ни в $OutputDir."
}

# portable.flag
$flagPath = Join-Path $OutputDir 'portable.flag'
if (-not (Test-Path -LiteralPath $flagPath)) {
    [IO.File]::WriteAllText($flagPath, "ShelbyThrone portable`n", $Utf8NoBom)
    Write-Ok "Создан portable.flag"
} else {
    Write-Step 'portable.flag уже есть — оставляю.'
}

# data\ (не очищаем пользовательские данные; убираем только устаревшие webview-артефакты)
$dataDir = Join-Path $OutputDir 'data'
if (-not (Test-Path -LiteralPath $dataDir)) { New-Item -ItemType Directory -Force -Path $dataDir | Out-Null }
$keepPath = Join-Path $dataDir '.keep'
if (-not (Test-Path -LiteralPath $keepPath)) { [IO.File]::WriteAllText($keepPath, '', $Utf8NoBom) }
$legacyWebview = Join-Path $dataDir 'webview'
if (Test-Path -LiteralPath $legacyWebview) {
    try {
        Remove-Item -LiteralPath $legacyWebview -Recurse -Force
        Write-Ok 'Удалён устаревший data\webview (нативный клиент его не использует).'
    } catch {
        Write-Warn2 "Не удалось удалить устаревший data\webview: $($_.Exception.Message)"
    }
}

# --------------------------------------------------------------------------- 6. validate .srs
$validationOk = $true
$validationScript = Join-Path $SourceDir 'scripts\validate_rulesets.ps1'
if (-not $SkipRulesetValidation) {
    if (Test-Path -LiteralPath $validationScript) {
        Write-Step 'Валидирую .srs в портативной папке...'
        $cacheDir = Join-Path $OutputDir '.cache'
        $cacheExisted = Test-Path -LiteralPath $cacheDir
        & $validationScript -RulesDir $outRules -Quiet
        if ($LASTEXITCODE -ne 0) {
            $validationOk = $false
            $failedSteps.Add('.srs валидация')
        }
        if (-not $cacheExisted -and (Test-Path -LiteralPath $cacheDir)) {
            Remove-Item -LiteralPath $cacheDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    } else {
        $validationOk = $false
        $failedSteps.Add('validate_rulesets.ps1 отсутствует')
        Write-Bad2 "Не найден $validationScript — валидация .srs не выполнена."
    }
} else {
    Write-Step 'Валидация .srs пропущена (-SkipRulesetValidation).'
}

# Чистим portable от служебных файлов, не нужных конечному пользователю.
# (Валидация выше уже отработала и использовала manifest.json.)
$outBranding = Join-Path $outResources 'branding'
foreach ($junk in @(
    $outBranding,
    (Join-Path $OutputDir 'scripts'),
    (Join-Path $OutputDir '.cache'),
    (Join-Path $OutputDir 'build_portable.ps1'),
    (Join-Path $OutputDir 'build_portable.sh'),
    (Join-Path $outRules 'src'),
    (Join-Path $outRules 'manifest.json')
)) {
    if (Test-Path -LiteralPath $junk) {
        try { Remove-Item -LiteralPath $junk -Recurse -Force; Write-Host "  [clean] удалён служебный $(Split-Path -Leaf $junk)" }
        catch { Write-Warn2 "Не удалось удалить служебный $junk : $($_.Exception.Message)" }
    }
}

# --------------------------------------------------------------------------- 7. required files
$required = @(
    @{ Label = "$ExeName.exe"; Path = (Join-Path $OutputDir ($ExeName + '.exe')) },
    @{ Label = 'resources\cores\sing-box.exe'; Path = (Join-Path $outCores 'sing-box.exe') },
    @{ Label = 'resources\cores\xray.exe'; Path = (Join-Path $outCores 'xray.exe') },
    @{ Label = 'resources\cores\discord-helper.exe'; Path = (Join-Path $outCores 'discord-helper.exe') },
    @{ Label = 'resources\cores\shelby-discord-proxy.dll'; Path = (Join-Path $outCores 'shelby-discord-proxy.dll') },
    @{ Label = 'resources\cores\wintun.dll'; Path = (Join-Path $outCores 'wintun.dll') },
    @{ Label = 'resources\rulesets\registry.json'; Path = (Join-Path $outRules 'registry.json') },
    @{ Label = 'resources\rulesets\steam-workshop.srs'; Path = (Join-Path $outRules 'steam-workshop.srs') },
    @{ Label = 'resources\rulesets\cloudflare-basic.srs'; Path = (Join-Path $outRules 'cloudflare-basic.srs') },
    @{ Label = 'README_PORTABLE.md'; Path = $readmeDst },
    @{ Label = 'portable.flag'; Path = $flagPath },
    @{ Label = 'data\'; Path = $dataDir }
)
$missing = New-Object System.Collections.Generic.List[string]
foreach ($r in $required) {
    if (-not (Test-Path -LiteralPath $r.Path)) { $missing.Add($r.Label) }
}

# --------------------------------------------------------------------------- summary
$regCount = 0
$forkopCount = 0
$customCount = 0
$validCount = 0
if (Test-Path -LiteralPath $outRegistry -PathType Leaf) {
    try {
        $regObj = Get-Content -LiteralPath $outRegistry -Raw -Encoding UTF8 | ConvertFrom-Json
        $regArr = @($regObj)
        $regCount = $regArr.Count
        foreach ($e in $regArr) {
            $catP = $e.PSObject.Properties['category']
            if ($catP -and $catP.Value -eq 'forkop') { $forkopCount++ }
            if ($catP -and $catP.Value -eq 'custom') { $customCount++ }
        }
        $manifestPath = Join-Path $outRules 'manifest.json'
        if (Test-Path -LiteralPath $manifestPath -PathType Leaf) {
            $mfObj = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
            $cntP = $mfObj.PSObject.Properties['counts']
            if ($cntP -and $cntP.Value.PSObject.Properties['valid']) { $validCount = [int]$cntP.Value.valid }
        }
    } catch { }
}

Write-Host ''
Write-Host '=== Итог сборки ===' -ForegroundColor Green
foreach ($r in $required) {
    if (Test-Path -LiteralPath $r.Path) {
        $len = ''
        if (Test-Path -LiteralPath $r.Path -PathType Leaf) {
            $len = ' (' + (Get-Item -LiteralPath $r.Path).Length + ' байт)'
        }
        Write-Host ("  [ok] {0}{1}" -f $r.Label, $len) -ForegroundColor Green
    } else {
        Write-Host ("  [--] {0}" -f $r.Label) -ForegroundColor Red
    }
}
Write-Host "  Списков в registry: $regCount (forkop: $forkopCount, custom: $customCount)"
Write-Host "  Валидация .srs: $(if ($SkipRulesetValidation) { 'пропущена' } elseif ($validationOk) { 'OK' } else { 'ОШИБКА' })"
Write-Host "  Портативная папка: $OutputDir"

if ($missing.Count -gt 0 -or -not $validationOk -or $exeMissing) {
    Write-Host ''
    Write-Host 'СБОРКА НЕ ЗАВЕРШЕНА.' -ForegroundColor Red
    if ($missing.Count -gt 0) {
        Write-Host "Не хватает файлов: $($missing -join ', ')" -ForegroundColor Red
    }
    if (-not $validationOk) { Write-Host 'Валидация .srs не пройдена — см. вывод выше.' -ForegroundColor Red }
    if ($exeMissing) { Write-Host "Нет $ExeName.exe — соберите нативный клиент (build_portable.ps1 без -SkipBuild) и повторите." -ForegroundColor Red }
    exit 1
}

Write-Host ''
Write-Host 'ГОТОВО: портативная сборка собрана и проверена.' -ForegroundColor Green
exit 0
