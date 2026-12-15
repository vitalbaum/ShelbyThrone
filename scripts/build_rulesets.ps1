#requires -Version 5.1
<#
.SYNOPSIS
    Собирает все .srs для ShelbyThrone: forkop-lists + кастомные списки, registry.json, manifest.json и QA-отчёт.

.DESCRIPTION
    1. Определяет последний релиз ushan0v/forkop-lists (или берёт закреплённый тег из -Tag).
    2. Скачивает ВСЕ .srs из релиза (кэш: .cache\forkop\<tag>\), проверяет sha256 по manifest.json релиза,
       копирует как resources\rulesets\forkop-<name>.srs.
    3. Компилирует кастомные списки из resources\rulesets\src\*.json через
       "sing-box rule-set compile" (steam-workshop.srs, cloudflare-basic.srs).
    4. Валидирует: сигнатура "SRS", "sing-box rule-set decompile", подсчёт записей, для кастомных —
       "sing-box rule-set match" по каждому домену + отрицательная проверка.
       (Команды "rule-set validate" в sing-box 1.14 нет.)
    5. Пишет registry.json, manifest.json, qa\rulesets_report.json/.md.
    6. Вызывает validate_rulesets.ps1 (включая sing-box check с конфигом из всех rule-set).

    Скрипт идемпотентен, работает из любой текущей папки (пути относительно скрипта).

.PARAMETER Tag
    Тег релиза forkop-lists. По умолчанию — последний релиз через GitHub API,
    при недоступности API — закреплённый 2026-12-13-1637.

.PARAMETER Force
    Перекачать файлы релиза и перекомпилировать кастомные списки, даже если они уже есть.

.PARAMETER SkipDownload
    Не обращаться к сети за forkop (использовать только кэш .cache\forkop\<tag>).
    Кастомные списки при этом компилируются из локальных JSON.

.PARAMETER Offline
    Полностью офлайн-режим: без GitHub API, только кэш закреплённого тега.

.PARAMETER SkipCustom
    Не перекомпилировать кастомные .srs (должны уже существовать).

.PARAMETER SkipValidate
    Не запускать validate_rulesets.ps1 (быстрый режим; registry/manifest всё равно проверяются).

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build_rulesets.ps1

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build_rulesets.ps1 -Tag 2026-12-13-1637 -Force
#>
[CmdletBinding()]
param(
    [string]$Tag = '',
    [switch]$Force,
    [switch]$SkipDownload,
    [switch]$SkipCustom,
    [switch]$SkipValidate,
    [switch]$Offline
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
} catch {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

$Repo = 'ushan0v/forkop-lists'
$PinnedTag = '2026-12-13-1637'
$ScriptDir = $PSScriptRoot
$ProjectRoot = Split-Path -Parent $ScriptDir
$ResourcesDir = Join-Path $ProjectRoot 'resources'
$RulesDir = Join-Path $ResourcesDir 'rulesets'
$CoresDir = Join-Path $ResourcesDir 'cores'
$SingBox = Join-Path $CoresDir 'sing-box.exe'
$CacheRoot = Join-Path $ProjectRoot '.cache'
$ForkopCacheRoot = Join-Path $CacheRoot 'forkop'
$RulesCache = Join-Path $CacheRoot 'rulesets'
$QaDir = Join-Path $ProjectRoot 'qa'
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

# --------------------------------------------------------------------------- utils
function Write-Step([string]$Message) { Write-Host "[rulesets] $Message" -ForegroundColor Cyan }
function Write-Ok([string]$Message) { Write-Host "  [ok] $Message" -ForegroundColor Green }
function Write-Bad([string]$Message) { Write-Host "  [!!] $Message" -ForegroundColor Red }

function ConvertTo-JsonString {
    param([AllowNull()][string]$Text)
    if ($null -eq $Text) { $Text = '' }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    foreach ($ch in $Text.ToCharArray()) {
        $code = [int]$ch
        switch ($code) {
            34 { [void]$sb.Append('\"') }
            92 { [void]$sb.Append('\\') }
            8 { [void]$sb.Append('\b') }
            12 { [void]$sb.Append('\f') }
            10 { [void]$sb.Append('\n') }
            13 { [void]$sb.Append('\r') }
            9 { [void]$sb.Append('\t') }
            default {
                if ($code -lt 32) { [void]$sb.Append(('\u{0:x4}' -f $code)) } else { [void]$sb.Append($ch) }
            }
        }
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function ConvertTo-JsonText {
    param($Value, [int]$Level = 0)
    $pad = '  ' * $Level
    $padIn = '  ' * ($Level + 1)
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [string]) { return (ConvertTo-JsonString $Value) }
    if ($Value -is [bool]) { if ($Value) { return 'true' } else { return 'false' } }
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [double] -or $Value -is [decimal]) {
        return $Value.ToString([Globalization.CultureInfo]::InvariantCulture)
    }
    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        $dict = [ordered]@{}
        foreach ($prop in $Value.PSObject.Properties) { $dict[$prop.Name] = $prop.Value }
        return (ConvertTo-JsonText $dict $Level)
    }
    if ($Value -is [System.Collections.IDictionary]) {
        if ($Value.Count -eq 0) { return '{}' }
        $parts = New-Object System.Collections.Generic.List[string]
        foreach ($k in $Value.Keys) {
            $v = $Value[$k]
            $parts.Add($padIn + (ConvertTo-JsonString ([string]$k)) + ': ' + (ConvertTo-JsonText $v ($Level + 1)))
        }
        return "{`n" + ($parts -join ",`n") + "`n$pad}"
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $items = @($Value)
        if ($items.Count -eq 0) { return '[]' }
        $parts = New-Object System.Collections.Generic.List[string]
        foreach ($it in $items) {
            $parts.Add($padIn + (ConvertTo-JsonText $it ($Level + 1)))
        }
        return "[`n" + ($parts -join ",`n") + "`n$pad]"
    }
    return (ConvertTo-JsonString ([string]$Value))
}

function Write-JsonFile {
    param([string]$Path, $Value)
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $text = (ConvertTo-JsonText $Value 0) + "`n"
    [IO.File]::WriteAllText($Path, $text, $Utf8NoBom)
}

function Get-Sha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-SrsMagic([string]$Path) {
    $fs = [IO.File]::OpenRead($Path)
    try {
        $buf = New-Object byte[] 3
        $n = $fs.Read($buf, 0, 3)
        if ($n -lt 3) { return '' }
        return [Text.Encoding]::ASCII.GetString($buf)
    } finally {
        $fs.Dispose()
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
function Invoke-Download {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [Parameter(Mandatory = $true)][string]$OutFile,
        [int]$Retries = 4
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

function Get-RuleSetEntryCount([string]$JsonPath) {
    $j = Get-Content -LiteralPath $JsonPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $count = 0
    $listKeys = @('domain', 'domain_suffix', 'domain_keyword', 'domain_regex', 'ip_cidr')
    foreach ($rule in @($j.rules)) {
        if ($null -eq $rule) { continue }
        foreach ($key in $listKeys) {
            $p = $rule.PSObject.Properties[$key]
            if ($null -eq $p) { continue }
            $value = $p.Value
            if ($null -eq $value) { continue }
            if ($value -is [string]) { $count += 1 }
            elseif ($value -is [System.Collections.IEnumerable]) { $count += @($value).Count }
        }
    }
    return [int]$count
}

# --------------------------------------------------------------------------- catalog
# Читаемые русские названия и описания списков forkop-lists (источник: README релиза).
$forkopCatalog = [ordered]@{
    'ru-blocked-all' = @{ name = 'RU Blocked (всё)';        description = 'Объединённый список заблокированных в России доменов и подсетей (РКН и гео).' }
    'ru-blocked-rkn' = @{ name = 'RU Blocked (РКН)';        description = 'Реестр Роскомнадзора: домены и подсети заблокированных ресурсов.' }
    'ru-blocked-geo' = @{ name = 'RU Blocked (гео)';        description = 'Ресурсы, заблокированные в России по географии: домены и подсети.' }
    'ru-only'        = @{ name = 'RU Only';                 description = 'Домены российских сервисов и сайтов (список «только РФ»).' }
    'ua-blocked'     = @{ name = 'UA Blocked';              description = 'Домены, заблокированные на Украине.' }
    'ai'             = @{ name = 'AI';                      description = 'Домены и подсети популярных AI-сервисов.' }
    'chatgpt'        = @{ name = 'ChatGPT';                 description = 'Домены OpenAI и ChatGPT.' }
    'claude'         = @{ name = 'Claude';                  description = 'Домены Anthropic / Claude и их подсети.' }
    'cloudflare'     = @{ name = 'Cloudflare';              description = 'Домены и подсети Cloudflare.' }
    'digitalocean'   = @{ name = 'DigitalOcean';            description = 'Домены и подсети DigitalOcean.' }
    'discord'        = @{ name = 'Discord';                 description = 'Домены и подсети Discord.' }
    'facebook'       = @{ name = 'Facebook';                description = 'Домены Facebook и Messenger.' }
    'gemini'         = @{ name = 'Gemini';                  description = 'Домены Google Gemini.' }
    'github'         = @{ name = 'GitHub';                  description = 'Домены GitHub.' }
    'google-play'    = @{ name = 'Google Play';             description = 'Домены Google Play.' }
    'hetzner'        = @{ name = 'Hetzner';                 description = 'Домены и подсети Hetzner.' }
    'instagram'      = @{ name = 'Instagram';               description = 'Домены Instagram и Threads.' }
    'ovh'            = @{ name = 'OVH';                     description = 'Домены и подсети OVH.' }
    'roblox'         = @{ name = 'Roblox';                  description = 'Домены и подсети Roblox.' }
    'spotify'        = @{ name = 'Spotify';                 description = 'Домены Spotify.' }
    'supercell'      = @{ name = 'Supercell';               description = 'Домены игр Supercell.' }
    'telegram'       = @{ name = 'Telegram';                description = 'Домены и подсети Telegram.' }
    'tiktok'         = @{ name = 'TikTok';                  description = 'Домены TikTok.' }
    'twitch'         = @{ name = 'Twitch';                  description = 'Домены Twitch.' }
    'whatsapp'       = @{ name = 'WhatsApp';                description = 'Домены и подсети WhatsApp.' }
    'x'              = @{ name = 'X (Twitter)';             description = 'Домены и подсети X (Twitter).' }
    'youtube'        = @{ name = 'YouTube';                 description = 'Домены YouTube.' }
    'ads'            = @{ name = 'Ads';                     description = 'Рекламные и трекинговые домены.' }
}

$forkopOrder = @(
    'ru-blocked-all', 'ru-blocked-rkn', 'ru-blocked-geo', 'ru-only', 'ua-blocked',
    'ai', 'chatgpt', 'claude', 'cloudflare', 'digitalocean', 'discord', 'facebook', 'gemini',
    'github', 'google-play', 'hetzner', 'instagram', 'ovh', 'roblox', 'spotify', 'supercell',
    'telegram', 'tiktok', 'twitch', 'whatsapp', 'x', 'youtube', 'ads'
)

$customSets = @(
    [ordered]@{
        id             = 'steam-workshop'
        name           = 'STEAM WORKSHOP'
        description    = 'Домены Steam Community, загрузок и статики мастерской Steam.'
        file           = 'steam-workshop.srs'
        sourceJson     = 'src\steam-workshop.json'
        defaultEnabled = $true
        negativeDomain = 'shelby-negative-check.invalid'
    },
    [ordered]@{
        id             = 'cloudflare-basic'
        name           = 'CLOUDFLARE БАЗОВЫЙ'
        description    = 'Домены Cloudflare, проверок challenges.cloudflare.com и ECH.'
        file           = 'cloudflare-basic.srs'
        sourceJson     = 'src\cloudflare-basic.json'
        defaultEnabled = $false
        negativeDomain = 'shelby-negative-check.invalid'
    }
)

# --------------------------------------------------------------------------- start
New-Item -ItemType Directory -Force -Path $RulesDir, $RulesCache, $ForkopCacheRoot, $QaDir | Out-Null
if (-not (Test-Path -LiteralPath $SingBox)) {
    throw "Не найден $SingBox. Сначала запустите scripts\fetch_cores.ps1 (или скопируйте ядра в resources\cores)."
}
$sbVersionResult = Invoke-Process -FilePath $SingBox -Arguments @('version')
if ($sbVersionResult.ExitCode -ne 0 -or $sbVersionResult.Output -notmatch 'sing-box version\s+(\S+)') {
    throw "Не удалось определить версию sing-box ($SingBox): $($sbVersionResult.Output)"
}
$sbVersion = $Matches[1]
Write-Step "sing-box: $sbVersion"

# --------------------------------------------------------------------------- resolve release
$headers = @{ 'User-Agent' = 'ShelbyThrone-builder/1.0'; 'Accept' = 'application/vnd.github+json' }
$releaseInfo = $null
if (-not $Tag) {
    if ($Offline) {
        $Tag = $PinnedTag
    } else {
        try {
            $releaseInfo = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers $headers -TimeoutSec 45
            $Tag = [string]$releaseInfo.tag_name
            if (-not $Tag) { throw 'пустой tag_name' }
        } catch {
            Write-Warning "GitHub API недоступен ($($_.Exception.Message)). Использую закреплённый тег $PinnedTag."
            $Tag = $PinnedTag
        }
    }
}
if ($Tag -notmatch '^[A-Za-z0-9._-]+$') { throw "Недопустимый тег релиза: '$Tag'." }
$tagCache = Join-Path $ForkopCacheRoot $Tag
New-Item -ItemType Directory -Force -Path $tagCache | Out-Null
Write-Step "forkop-lists: тег $Tag"

if ($null -eq $releaseInfo -and -not $Offline -and -not $SkipDownload) {
    try {
        $releaseInfo = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/tags/$Tag" -Headers $headers -TimeoutSec 45
    } catch {
        Write-Warning "Не удалось получить данные релиза через API ($($_.Exception.Message)); список файлов возьму из manifest.json релиза."
        $releaseInfo = $null
    }
}
if ($null -ne $releaseInfo) {
    try {
        $rawRelease = $releaseInfo | ConvertTo-Json -Depth 20
        [IO.File]::WriteAllText((Join-Path $tagCache 'release.json'), $rawRelease, $Utf8NoBom)
    } catch { }
}

# --------------------------------------------------------------------------- forkop manifest
$forkopManifest = $null
$forkopManifestPath = Join-Path $tagCache 'forkop-manifest.json'
$forkopManifestUrl = "https://github.com/$Repo/releases/download/$Tag/manifest.json"
if ($Offline -or $SkipDownload) {
    if (Test-Path -LiteralPath $forkopManifestPath) {
        $forkopManifest = Get-Content -LiteralPath $forkopManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    } elseif (-not $releaseInfo) {
        throw "Нет кэша manifest.json релиза ($forkopManifestPath) и нет данных API. Запустите без -SkipDownload/-Offline."
    }
} else {
    if ($Force -or -not (Test-Path -LiteralPath $forkopManifestPath)) {
        try {
            Invoke-Download -Uri $forkopManifestUrl -OutFile $forkopManifestPath
        } catch {
            if ($releaseInfo) {
                Write-Warning "manifest.json релиза не скачан ($($_.Exception.Message)); использую список ассетов API без контрольных сумм."
            } else {
                throw "Не удалось скачать $forkopManifestUrl : $($_.Exception.Message)"
            }
        }
    }
    if (Test-Path -LiteralPath $forkopManifestPath) {
        try {
            $forkopManifest = Get-Content -LiteralPath $forkopManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
        } catch {
            Write-Warning "manifest.json релиза повреждён: $($_.Exception.Message)"
            $forkopManifest = $null
        }
    }
}

$forkopListKeys = New-Object System.Collections.Generic.List[string]
if ($forkopManifest) {
    foreach ($p in $forkopManifest.lists.PSObject.Properties) {
        if (-not $forkopListKeys.Contains($p.Name)) { $forkopListKeys.Add($p.Name) }
    }
}
if ($releaseInfo) {
    foreach ($a in @($releaseInfo.assets)) {
        if ([string]$a.name -match '^(.+)\.srs$') {
            $k = $Matches[1]
            if (-not $forkopListKeys.Contains($k)) { $forkopListKeys.Add($k) }
        }
    }
}
if ($forkopListKeys.Count -eq 0) {
    throw "Не удалось определить список .srs в релизе $Tag (ни API, ни manifest.json)."
}

$orderedKeys = New-Object System.Collections.Generic.List[string]
foreach ($k in $forkopOrder) {
    if ($forkopListKeys.Contains($k)) {
        $orderedKeys.Add($k)
        [void]$forkopListKeys.Remove($k)
    } else {
        Write-Warning "Список '$k' из каталога отсутствует в релизе $Tag — пропущен."
    }
}
foreach ($k in ($forkopListKeys | Sort-Object)) { $orderedKeys.Add($k) }
$missingMeta = @($orderedKeys | Where-Object { -not $forkopCatalog.Contains($_) })
if ($missingMeta.Count -gt 0) {
    Write-Warning "Новые списки без описания в каталоге: $($missingMeta -join ', '). Будут добавлены с названием из релиза."
}
Write-Step "Списков forkop в релизе: $($orderedKeys.Count)"

# --------------------------------------------------------------------------- download forkop .srs
$forkopSrsEntries = @()
foreach ($key in $orderedKeys) {
    $assetName = "$key.srs"
    $cacheFile = Join-Path $tagCache $assetName
    $destFile = Join-Path $RulesDir ("forkop-$key.srs")

    $expectedSha = $null
    $srcTitle = $key
    $srcDomains = $null
    $srcIpv4 = $null
    $srcIpv6 = $null
    if ($forkopManifest) {
        $p = $forkopManifest.lists.PSObject.Properties[$key]
        if ($p) {
            $v = $p.Value
            $shaProp = $v.PSObject.Properties['sha256']
            if ($shaProp) { $expectedSha = ([string]$shaProp.Value).ToLowerInvariant() }
            $titleProp = $v.PSObject.Properties['title']
            if ($titleProp -and $titleProp.Value) { $srcTitle = [string]$titleProp.Value }
            $dProp = $v.PSObject.Properties['domains']; if ($dProp) { $srcDomains = [int]$dProp.Value }
            $d4Prop = $v.PSObject.Properties['ipv4']; if ($d4Prop) { $srcIpv4 = [int]$d4Prop.Value }
            $d6Prop = $v.PSObject.Properties['ipv6']; if ($d6Prop) { $srcIpv6 = [int]$d6Prop.Value }
        }
    }

    $needDownload = $Force -or -not (Test-Path -LiteralPath $cacheFile)
    if (-not $needDownload -and $expectedSha) {
        $cachedSha = Get-Sha256 $cacheFile
        if ($cachedSha -ne $expectedSha) {
            Write-Warning "Кэш $assetName не совпал по sha256 — перекачиваю."
            $needDownload = $true
        }
    }
    if ($needDownload) {
        if ($SkipDownload -or $Offline) {
            throw "Нет кэшированного файла $cacheFile (режим без сети). Запустите скрипт с доступом к сети."
        }
        $url = "https://github.com/$Repo/releases/download/$Tag/$assetName"
        Invoke-Download -Uri $url -OutFile $cacheFile
    }
    if ($expectedSha) {
        $actualSha = Get-Sha256 $cacheFile
        if ($actualSha -ne $expectedSha) {
            throw "sha256 $assetName не совпадает с manifest.json релиза: ожидалось $expectedSha, получено $actualSha"
        }
    }
    try {
        Copy-Item -LiteralPath $cacheFile -Destination $destFile -Force
    } catch {
        throw "Не удалось записать $destFile : $($_.Exception.Message)"
    }

    if ($forkopCatalog.Contains($key)) {
        $meta = $forkopCatalog[$key]
        $name = $meta.name
        $description = $meta.description
    } else {
        $name = $srcTitle
        $description = 'Домены и подсети из списка forkop-lists.'
    }

    $forkopSrsEntries += [ordered]@{
        id             = "forkop-$key"
        name           = $name
        description    = $description
        file           = "forkop-$key.srs"
        category       = 'forkop'
        source         = 'forkop-lists'
        sourceUrl      = "https://github.com/$Repo/releases/download/$Tag/$assetName"
        entryCount     = $null
        defaultEnabled = $false
        sourceMeta     = @{
            key          = $key
            tag          = $Tag
            releaseUrl   = "https://github.com/$Repo/releases/tag/$Tag"
            sourceSha256 = $expectedSha
            sourceDomains = $srcDomains
            sourceIpv4    = $srcIpv4
            sourceIpv6    = $srcIpv6
        }
    }
    Write-Host "  скачан $assetName ($((Get-Item -LiteralPath $destFile).Length) байт)"
}

# --------------------------------------------------------------------------- custom .srs
if (-not $SkipCustom) {
    foreach ($c in $customSets) {
        $srcJson = Join-Path $RulesDir $c.sourceJson
        if (-not (Test-Path -LiteralPath $srcJson)) { throw "Не найден исходник кастомного списка: $srcJson" }
        $tmpOut = Join-Path $RulesCache ("custom\" + $c.file)
        $tmpDir = Split-Path -Parent $tmpOut
        if (-not (Test-Path -LiteralPath $tmpDir)) { New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null }
        if (Test-Path -LiteralPath $tmpOut) { Remove-Item -LiteralPath $tmpOut -Force }
        $r = Invoke-Process -FilePath $SingBox -Arguments @('rule-set', 'compile', $srcJson, '-o', $tmpOut) -WorkingDirectory $RulesDir
        if ($r.ExitCode -ne 0) {
            throw "Компиляция $($c.sourceJson) не удалась (код $($r.ExitCode)): $($r.Output)"
        }
        if (-not (Test-Path -LiteralPath $tmpOut) -or (Get-SrsMagic $tmpOut) -ne 'SRS') {
            throw "После компиляции $($c.sourceJson) не получен бинарный SRS: $tmpOut"
        }
        Copy-Item -LiteralPath $tmpOut -Destination (Join-Path $RulesDir $c.file) -Force
        Write-Host "  скомпилирован $($c.file)"
    }
} else {
    Write-Step "Кастомные списки не перекомпилируются (-SkipCustom)."
}

# --------------------------------------------------------------------------- registry skeleton
$registryEntries = New-Object System.Collections.Generic.List[object]
foreach ($c in $customSets) {
    if (-not (Test-Path -LiteralPath (Join-Path $RulesDir $c.file))) {
        throw "Нет кастомного .srs: $(Join-Path $RulesDir $c.file). Запустите без -SkipCustom."
    }
    $registryEntries.Add([ordered]@{
        id             = $c.id
        name           = $c.name
        description    = $c.description
        file           = $c.file
        category       = 'custom'
        source         = 'ShelbyThrone'
        sourceUrl      = ''
        entryCount     = $null
        defaultEnabled = [bool]$c.defaultEnabled
        sourceMeta     = @{ sourceJson = $c.sourceJson; negativeDomain = $c.negativeDomain }
    })
}
foreach ($e in $forkopSrsEntries) { $registryEntries.Add($e) }

# Дополнительные глобальные списки (allow-domains) не входят в релиз forkop-lists,
# но должны сохраняться при пересборке. Обновляются отдельно из приложения.
$existingRegistryPath = Join-Path $RulesDir 'registry.json'
if (Test-Path -LiteralPath $existingRegistryPath) {
    try {
        $existingEntries = @(Get-Content -LiteralPath $existingRegistryPath -Raw -Encoding UTF8 | ConvertFrom-Json)
        foreach ($e in $existingEntries) {
            if ([string]$e.category -eq 'forkop' -and [string]$e.source -eq 'allow-domains') {
                $registryEntries.Add([ordered]@{
                    id             = [string]$e.id
                    name           = [string]$e.name
                    description    = [string]$e.description
                    file           = [string]$e.file
                    category       = 'forkop'
                    source         = 'allow-domains'
                    sourceUrl      = [string]$e.sourceUrl
                    entryCount     = $null
                    defaultEnabled = [bool]$e.defaultEnabled
                })
            }
        }
    } catch {
        Write-Warning "Не удалось сохранить дополнительные глобальные списки из registry.json: $($_.Exception.Message)"
    }
}

# Удаляем устаревшие .srs, которых нет в текущем наборе (например, если список убрали из релиза).
$expectedFileSet = New-Object System.Collections.Generic.HashSet[string]
foreach ($e in $registryEntries) { [void]$expectedFileSet.Add([string]$e.file) }
foreach ($f in @(Get-ChildItem -LiteralPath $RulesDir -File -Filter '*.srs' -ErrorAction SilentlyContinue)) {
    if (-not $expectedFileSet.Contains($f.Name)) {
        try {
            Remove-Item -LiteralPath $f.FullName -Force
            Write-Warning "Удалён устаревший .srs, которого нет в текущем наборе: $($f.Name)"
        } catch {
            Write-Warning "Не удалось удалить устаревший $($f.Name): $($_.Exception.Message)"
        }
    }
}

# --------------------------------------------------------------------------- validate files
$decompiledDir = Join-Path $RulesCache 'decompiled'
New-Item -ItemType Directory -Force -Path $decompiledDir | Out-Null
$validationById = @{}
$errors = New-Object System.Collections.Generic.List[string]
$fileManifestEntries = New-Object System.Collections.Generic.List[object]

foreach ($entry in $registryEntries) {
    $id = [string]$entry.id
    $filePath = Join-Path $RulesDir ([string]$entry.file)
    $errs = New-Object System.Collections.Generic.List[string]
    $signatureOk = $false
    $decompileOk = $false
    $matchResult = $null
    $sizeBytes = $null
    $sha = $null
    $entryCount = $null

    if (-not (Test-Path -LiteralPath $filePath)) {
        $errs.Add("файл не найден: $filePath")
    } else {
        $sizeBytes = (Get-Item -LiteralPath $filePath).Length
        $sha = Get-Sha256 $filePath
        $magic = Get-SrsMagic $filePath
        $signatureOk = ($magic -eq 'SRS')
        if (-not $signatureOk) { $errs.Add("неверная сигнатура SRS: '$magic'") }

        $decOut = Join-Path $decompiledDir ($id + '.json')
        if (Test-Path -LiteralPath $decOut) { Remove-Item -LiteralPath $decOut -Force }
        $dr = Invoke-Process -FilePath $SingBox -Arguments @('rule-set', 'decompile', $filePath, '-o', $decOut)
        if ($dr.ExitCode -eq 0 -and (Test-Path -LiteralPath $decOut)) {
            try {
                $entryCount = Get-RuleSetEntryCount $decOut
                $decompileOk = $true
            } catch {
                $errs.Add("не удалось разобрать декомпилированный JSON: $($_.Exception.Message)")
            }
        } else {
            $errs.Add("rule-set decompile завершился с кодом $($dr.ExitCode): $($dr.Output)")
        }
        $entry.entryCount = $entryCount

        if ($entry.category -eq 'custom') {
            $srcJson = Join-Path $RulesDir ([string]$entry.sourceMeta.sourceJson)
            $expectedDomains = @()
            if (-not (Test-Path -LiteralPath $srcJson)) {
                $errs.Add("нет исходного JSON: $srcJson")
            } else {
                try {
                    $srcObj = Get-Content -LiteralPath $srcJson -Raw -Encoding UTF8 | ConvertFrom-Json
                    foreach ($rule in @($srcObj.rules)) {
                        foreach ($key in @('domain', 'domain_suffix')) {
                            $p = $rule.PSObject.Properties[$key]
                            if ($p) { $expectedDomains += @($p.Value) }
                        }
                    }
                    $expectedDomains = @($expectedDomains | Select-Object -Unique)
                } catch {
                    $errs.Add("не удалось разобрать $srcJson : $($_.Exception.Message)")
                }
            }
            $matched = @()
            $unmatched = @()
            foreach ($d in $expectedDomains) {
                $m = Invoke-Process -FilePath $SingBox -Arguments @('rule-set', 'match', $filePath, [string]$d, '-f', 'binary')
                if ($m.Output -match 'match rules') { $matched += [string]$d } else { $unmatched += [string]$d }
            }
            $negDomain = [string]$entry.sourceMeta.negativeDomain
            $neg = Invoke-Process -FilePath $SingBox -Arguments @('rule-set', 'match', $filePath, $negDomain, '-f', 'binary')
            $negativeOk = -not ($neg.Output -match 'match rules')
            $matchOk = ($expectedDomains.Count -gt 0) -and ($unmatched.Count -eq 0) -and ($matched.Count -eq $expectedDomains.Count) -and $negativeOk
            if (-not $matchOk) {
                $errs.Add("rule-set match не прошёл: совпало $($matched.Count)/$($expectedDomains.Count), не совпало [$($unmatched -join ', ')], отрицательная проверка '$negDomain' ok=$negativeOk")
            }
            $matchResult = [ordered]@{
                checked     = $true
                expected    = @($expectedDomains)
                matched     = @($matched)
                unmatched   = @($unmatched)
                negative    = [ordered]@{ domain = $negDomain; ok = $negativeOk }
                ok          = [bool]$matchOk
            }
        }
    }

    $ok = ($errs.Count -eq 0)
    if (-not $ok) {
        foreach ($e in $errs) { $errors.Add("${id}: $($e)") }
        Write-Bad "$id — $($errs -join '; ')"
    } else {
        Write-Ok "$id — $entryCount записей, $sizeBytes байт"
    }

    $validationResult = [ordered]@{
        srsSignature = [bool]$signatureOk
        decompile    = [bool]$decompileOk
        match        = $matchResult
        ok           = [bool]$ok
    }
    $validationById[$id] = $validationResult

    $fileManifestEntries.Add([ordered]@{
        id          = $id
        file        = [string]$entry.file
        category    = [string]$entry.category
        source      = [string]$entry.source
        entryCount  = $entryCount
        sizeBytes   = $sizeBytes
        sha256      = $sha
        validation  = $validationResult
    })
}

if ($errors.Count -gt 0) {
    Write-Host ''
    Write-Host "ОШИБКИ ВАЛИДАЦИИ ($($errors.Count)):" -ForegroundColor Red
    $errors | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
    throw 'Сборка .srs остановлена: есть невалидные файлы. registry.json/manifest.json не обновлялись.'
}

# --------------------------------------------------------------------------- registry.json
$registryOut = New-Object System.Collections.Generic.List[object]
foreach ($entry in $registryEntries) {
    $registryOut.Add([ordered]@{
        id             = [string]$entry.id
        name           = [string]$entry.name
        description    = [string]$entry.description
        file           = [string]$entry.file
        category       = [string]$entry.category
        source         = [string]$entry.source
        sourceUrl      = [string]$entry.sourceUrl
        entryCount     = $entry.entryCount
        defaultEnabled = [bool]$entry.defaultEnabled
    })
}
$registryPath = Join-Path $RulesDir 'registry.json'
Write-JsonFile -Path $registryPath -Value @($registryOut.ToArray())

# --------------------------------------------------------------------------- manifest.json
$generatedAt = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
$forkopCount = $forkopSrsEntries.Count
$customCount = $customSets.Count
$invalidCount = @($fileManifestEntries | Where-Object { -not $_.validation.ok }).Count
$forkopManifestGenerated = $null
if ($forkopManifest) {
    $gp = $forkopManifest.PSObject.Properties['generated']
    if ($gp) { $forkopManifestGenerated = [string]$gp.Value }
}
$forkopInfo = [ordered]@{
    repository          = $Repo
    tag                 = $Tag
    releaseUrl          = "https://github.com/$Repo/releases/tag/$Tag"
    manifestGeneratedAt = $forkopManifestGenerated
    listsCount          = $forkopCount
}
$validationMethod = "Сигнатура SRS + 'sing-box rule-set decompile' + подсчёт записей; для кастомных — 'sing-box rule-set match' по каждому домену и отрицательная проверка. Отдельный validate_rulesets.ps1 дополнительно выполняет 'sing-box check' с конфигом, подключающим все rule-set. В sing-box 1.14 команды 'rule-set validate' нет."
$manifest = [ordered]@{
    schemaVersion    = 1
    generatedAt      = $generatedAt
    singBoxVersion   = $sbVersion
    forkop           = $forkopInfo
    counts           = [ordered]@{
        total   = $registryOut.Count
        forkop  = $forkopCount
        custom  = $customCount
        valid   = ($registryOut.Count - $invalidCount)
        invalid = $invalidCount
    }
    validationMethod = $validationMethod
    files            = @($fileManifestEntries.ToArray())
}
$manifestPath = Join-Path $RulesDir 'manifest.json'
Write-JsonFile -Path $manifestPath -Value $manifest

# --------------------------------------------------------------------------- validate + QA
$validateScript = Join-Path $ScriptDir 'validate_rulesets.ps1'
$validationReportPath = Join-Path $RulesCache 'validation-report.json'
$validateReport = $null
if (-not $SkipValidate) {
    if (-not (Test-Path -LiteralPath $validateScript)) {
        throw "Не найден $validateScript — не могу выполнить финальную валидацию."
    }
    if (Test-Path -LiteralPath $validationReportPath) { Remove-Item -LiteralPath $validationReportPath -Force }
    Write-Step 'Запускаю validate_rulesets.ps1...'
    & $validateScript -RulesDir $RulesDir -JsonReport $validationReportPath
    $vcode = $LASTEXITCODE
    if ($vcode -ne 0) {
        throw "validate_rulesets.ps1 завершился с кодом $vcode — см. отчёт выше."
    }
    if (Test-Path -LiteralPath $validationReportPath) {
        $validateReport = Get-Content -LiteralPath $validationReportPath -Raw -Encoding UTF8 | ConvertFrom-Json
    }
}

$qaFiles = New-Object System.Collections.Generic.List[object]
foreach ($f in $fileManifestEntries) {
    $qaFiles.Add([ordered]@{
        id          = $f.id
        file        = $f.file
        category    = $f.category
        source      = $f.source
        entryCount  = $f.entryCount
        sizeBytes   = $f.sizeBytes
        sha256      = $f.sha256
        valid       = $f.validation.ok
        srsSignature = $f.validation.srsSignature
        decompile   = $f.validation.decompile
        match       = $f.validation.match
    })
}
$totalBytes = 0
foreach ($f in $fileManifestEntries) { if ($f.sizeBytes) { $totalBytes += [long]$f.sizeBytes } }
$registrySha = Get-Sha256 $registryPath
$manifestSha = Get-Sha256 $manifestPath
$configCheck = $null
if ($validateReport) { $configCheck = $validateReport.configCheck }

$qa = [ordered]@{
    schemaVersion    = 1
    generatedAt      = $generatedAt
    singBoxVersion   = $sbVersion
    forkop           = $forkopInfo
    validationMethod = $validationMethod
    summary          = [ordered]@{
        total           = $registryOut.Count
        forkop          = $forkopCount
        custom          = $customCount
        valid           = $registryOut.Count
        invalid         = $invalidCount
        totalSizeBytes  = $totalBytes
        registrySha256  = $registrySha
        manifestSha256  = $manifestSha
        configCheckOk   = $(if ($validateReport) { $validateReport.configCheck.ok } else { $null })
    }
    configCheck = $configCheck
    files       = @($qaFiles.ToArray())
}
$qaJsonPath = Join-Path $QaDir 'rulesets_report.json'
Write-JsonFile -Path $qaJsonPath -Value $qa

$md = New-Object System.Collections.Generic.List[string]
$md.Add('# Отчёт о .srs — ShelbyThrone')
$md.Add('')
$md.Add("- Сформирован (UTC): $generatedAt")
$md.Add("- sing-box: $sbVersion")
if ($forkopManifestGenerated) {
    $md.Add("- forkop-lists: тег ``$Tag``, manifest сгенерирован $forkopManifestGenerated")
} else {
    $md.Add("- forkop-lists: тег ``$Tag``")
}
$md.Add("- Источник forkop: https://github.com/$Repo/releases/tag/$Tag")
$md.Add("- Списков: $($registryOut.Count) (forkop: $forkopCount, кастомных: $customCount)")
$md.Add("- Валидных: $($registryOut.Count) / $($registryOut.Count); общий размер .srs: $totalBytes байт")
$md.Add("- Метод: $validationMethod")
if ($configCheck) {
    $md.Add("- ``sing-box check`` с конфигом из всех rule-set: **$(if ($configCheck.ok) { 'OK' } else { 'ОШИБКА' })** ($($configCheck.ruleSetCount) rule-set, файл ``$($configCheck.configFile)``)")
} else {
    $md.Add('- ``sing-box check`` с конфигом из всех rule-set: не запускался (-SkipValidate)')
}
$md.Add("- ``registry.json`` sha256: ``$registrySha``")
$md.Add("- ``manifest.json`` sha256: ``$manifestSha``")
$md.Add('')
$md.Add('| id | файл | категория | записей | размер, байт | sha256 | валидно |')
$md.Add('|---|---|---|---:|---:|---|---|')
foreach ($f in $qaFiles) {
    $md.Add("| ``$($f.id)`` | ``$($f.file)`` | $($f.category) | $($f.entryCount) | $($f.sizeBytes) | ``$($f.sha256)`` | $(if ($f.valid) { 'да' } else { 'НЕТ' }) |")
}
$md.Add('')
$md.Add('## Примечания')
$md.Add('')
$md.Add('- ``entryCount`` вычислен из декомпилированного ``.srs`` (суммарное число записей в массивах правил).')
$md.Add('- Для кастомных списков в ``resources/rulesets/src/`` лежат исходные JSON; они компилируются командой ``sing-box rule-set compile``.')
$md.Add('- ``rule-set validate`` в sing-box 1.14 отсутствует; валидация = сигнатура SRS + decompile + match (кастомные) + ``sing-box check`` конфига.')
$md.Add('- Временный конфиг проверки лежит в ``.cache/rulesets/config-check.json`` (не в ``data/``), TUN не используется.')
$md.Add('')
$qaMdPath = Join-Path $QaDir 'rulesets_report.md'
[IO.File]::WriteAllText($qaMdPath, ($md -join "`n"), $Utf8NoBom)

Write-Host ''
Write-Host '=== Итог ===' -ForegroundColor Green
Write-Host "  forkop-lists: $Repo @ $Tag"
Write-Host "  Списков: $($registryOut.Count) (forkop: $forkopCount, custom: $customCount)"
Write-Host "  Итого .srs: $totalBytes байт"
Write-Host "  registry.json: $registryPath"
Write-Host "  manifest.json: $manifestPath"
Write-Host "  QA-отчёт: $qaJsonPath"
if ($configCheck) { Write-Host "  sing-box check (все rule-set): $(if ($configCheck.ok) { 'OK' } else { 'ОШИБКА' })" }
exit 0
