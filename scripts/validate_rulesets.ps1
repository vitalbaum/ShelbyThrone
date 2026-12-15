#requires -Version 5.1
<#
.SYNOPSIS
    Полная проверка .srs ShelbyThrone: registry.json, manifest.json, сигнатуры SRS, decompile, match, sha256,
    а также "sing-box check" с временным конфигом, подключающим ВСЕ rule-set.

.DESCRIPTION
    Валидация в sing-box 1.14: команды "rule-set validate" нет, поэтому используется:
      - сигнатура "SRS" в первых 3 байтах;
      - "sing-box rule-set decompile" и подсчёт записей;
      - для кастомных списков — "sing-box rule-set match" по каждому домену из src\*.json
        и отрицательная проверка (домен не должен совпадать);
      - "sing-box check -c <config>" с конфигом из всех локальных rule-set (без TUN).
    Временный конфиг лежит в <корень>\.cache\rulesets\config-check.json (не в data\ и не в resources\).

    Код возврата: 0 — всё валидно, 1 — есть ошибки.

.PARAMETER RulesDir
    Папка с .srs, registry.json и manifest.json. По умолчанию определяется от расположения скрипта
    (resources\rulesets в исходниках или в portable-папке).

.PARAMETER JsonReport
    Путь для машинного отчёта JSON (необязательно).

.PARAMETER Quiet
    Не печатать построчный отчёт (только итог/ошибки).

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\validate_rulesets.ps1
#>
[CmdletBinding()]
param(
    [string]$RulesDir = '',
    [string]$JsonReport = '',
    [switch]$Quiet
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

# --------------------------------------------------------------------------- helpers
function Write-Info([string]$Message) { if (-not $Quiet) { Write-Host $Message } }
function Write-OkLine([string]$Message) { if (-not $Quiet) { Write-Host "  [ok] $Message" -ForegroundColor Green } }
function Write-WarnLine([string]$Message) { if (-not $Quiet) { Write-Host "  [!!] $Message" -ForegroundColor Yellow } }
function Write-ErrLine([string]$Message) { Write-Host "  [ОШИБКА] $Message" -ForegroundColor Red }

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
            $parts.Add($padIn + (ConvertTo-JsonString ([string]$k)) + ': ' + (ConvertTo-JsonText $Value[$k] ($Level + 1)))
        }
        return "{`n" + ($parts -join ",`n") + "`n$pad}"
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $items = @($Value)
        if ($items.Count -eq 0) { return '[]' }
        $parts = New-Object System.Collections.Generic.List[string]
        foreach ($it in $items) { $parts.Add($padIn + (ConvertTo-JsonText $it ($Level + 1))) }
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

function Get-Prop {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p) { return $null }
    return $p.Value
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

function Get-DomainsFromSourceJson([string]$JsonPath) {
    $srcObj = Get-Content -LiteralPath $JsonPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $domains = @()
    foreach ($rule in @($srcObj.rules)) {
        foreach ($key in @('domain', 'domain_suffix')) {
            $p = $rule.PSObject.Properties[$key]
            if ($p) { $domains += @($p.Value) }
        }
    }
    return @($domains | Select-Object -Unique)
}

# --------------------------------------------------------------------------- resolve dirs
$ScriptDir = $PSScriptRoot
if (-not $RulesDir) {
    $candidates = @(
        (Join-Path $ScriptDir 'resources\rulesets'),
        (Join-Path (Split-Path -Parent $ScriptDir) 'resources\rulesets')
    )
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath (Join-Path $c 'registry.json')) { $RulesDir = $c; break }
    }
}
if (-not $RulesDir -or -not (Test-Path -LiteralPath (Join-Path $RulesDir 'registry.json'))) {
    Write-Host '[validate] Не найден registry.json. Укажите папку с помощью -RulesDir.' -ForegroundColor Red
    exit 1
}
$RulesDir = (Resolve-Path -LiteralPath $RulesDir).Path
$ResourcesDir = Split-Path -Parent $RulesDir
$ProjectRoot = Split-Path -Parent $ResourcesDir
$CoresDir = Join-Path $ResourcesDir 'cores'
$SingBox = Join-Path $CoresDir 'sing-box.exe'
$CacheDir = Join-Path (Join-Path $ProjectRoot '.cache') 'rulesets'
$registryPath = Join-Path $RulesDir 'registry.json'
$manifestPath = Join-Path $RulesDir 'manifest.json'

$failures = New-Object System.Collections.Generic.List[string]
$warnings = New-Object System.Collections.Generic.List[string]
$fileResults = New-Object System.Collections.Generic.List[object]

function Add-Failure([string]$Message) { $failures.Add($Message) }
function Add-Warning([string]$Message) { $warnings.Add($Message) }

Write-Info '=== Валидация .srs ShelbyThrone ==='
Write-Info "Папка: $RulesDir"

if (-not (Test-Path -LiteralPath $SingBox)) {
    Write-ErrLine "Не найден sing-box.exe: $SingBox. Запустите scripts\fetch_cores.ps1."
    exit 1
}
$sbVersionResult = Invoke-Process -FilePath $SingBox -Arguments @('version')
if ($sbVersionResult.ExitCode -ne 0 -or $sbVersionResult.Output -notmatch 'sing-box version\s+(\S+)') {
    Write-ErrLine "Не удалось определить версию sing-box: $($sbVersionResult.Output)"
    exit 1
}
$sbVersion = $Matches[1]
Write-Info "sing-box: $sbVersion"

# --------------------------------------------------------------------------- read registry/manifest
if (-not (Test-Path -LiteralPath $manifestPath)) {
    Write-ErrLine "Не найден manifest.json: $manifestPath"
    exit 1
}
try {
    $registry = Get-Content -LiteralPath $registryPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $registry = @($registry)
} catch {
    Write-ErrLine "registry.json не читается: $($_.Exception.Message)"
    exit 1
}
try {
    $manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
} catch {
    Write-ErrLine "manifest.json не читается: $($_.Exception.Message)"
    exit 1
}
if ($registry.Count -eq 0) {
    Write-ErrLine 'registry.json пуст.'
    exit 1
}

$registrySha = Get-Sha256 $registryPath
$manifestSha = Get-Sha256 $manifestPath

$manifestFiles = @(Get-Prop $manifest 'files')
$manifestById = @{}
$manifestByFile = @{}
foreach ($mf in $manifestFiles) {
    if ($null -eq $mf) { continue }
    $mfId = [string](Get-Prop $mf 'id')
    $mfFile = [string](Get-Prop $mf 'file')
    if ($mfId) { $manifestById[$mfId] = $mf }
    if ($mfFile) { $manifestByFile[$mfFile] = $mf }
}

$ids = New-Object System.Collections.Generic.HashSet[string]
$fileNames = New-Object System.Collections.Generic.HashSet[string]
$categoryCounts = @{}
$enabledIds = New-Object System.Collections.Generic.List[string]

# --------------------------------------------------------------------------- per-entry validation
foreach ($entry in $registry) {
    if ($null -eq $entry) { Add-Failure 'registry.json содержит пустой элемент.'; continue }
    $id = [string](Get-Prop $entry 'id')
    $displayId = if ($id) { $id } else { '<без id>' }
    $errs = New-Object System.Collections.Generic.List[string]
    $fileRel = [string](Get-Prop $entry 'file')
    $filePath = if ($fileRel) { Join-Path $RulesDir $fileRel } else { '' }

    foreach ($fld in @('id', 'name', 'description', 'file', 'category', 'source', 'sourceUrl', 'entryCount', 'defaultEnabled')) {
        if ($null -eq $entry.PSObject.Properties[$fld]) { $errs.Add("нет обязательного поля '$fld'") }
    }
    if (-not $id) { $errs.Add('пустой id') }
    if ($id -and -not $ids.Add($id)) { $errs.Add("дублирующийся id '$id'") }
    if (-not $fileRel) { $errs.Add('пустое поле file') }
    if ($fileRel -and -not $fileNames.Add($fileRel)) { $errs.Add("дублирующийся файл '$fileRel'") }

    $category = [string](Get-Prop $entry 'category')
    $source = [string](Get-Prop $entry 'source')
    $sourceUrl = [string](Get-Prop $entry 'sourceUrl')
    $name = [string](Get-Prop $entry 'name')
    $description = [string](Get-Prop $entry 'description')
    $regEntryCount = $entry.PSObject.Properties['entryCount']
    $regEntryValue = if ($regEntryCount) { $regEntryCount.Value } else { $null }
    $regDefault = Get-Prop $entry 'defaultEnabled'
    if ([string]::IsNullOrWhiteSpace($name)) { $errs.Add('пустое name') }
    if ([string]::IsNullOrWhiteSpace($description)) { $errs.Add('пустое description') }
    if ($category -eq 'forkop') {
        if ($source -eq 'forkop-lists') {
            if (-not $sourceUrl) { $errs.Add('category=forkop требует непустой sourceUrl') }
            if ($id -and -not $id.StartsWith('forkop-')) { $errs.Add("id '$id' не начинается с 'forkop-'") }
            if ($fileRel -and -not $fileRel.StartsWith('forkop-')) { $errs.Add("file '$fileRel' не начинается с 'forkop-'") }
        } elseif ($source -eq 'allow-domains') {
            if (-not $sourceUrl) { $errs.Add('список allow-domains требует непустой sourceUrl') }
            if ($id -and -not $id.StartsWith('allow-')) { $errs.Add("id '$id' не начинается с 'allow-'") }
            if ($fileRel -and -not $fileRel.EndsWith('.srs')) { $errs.Add("file '$fileRel' должен быть .srs") }
        } else {
            $errs.Add("category=forkop требует source='forkop-lists' или 'allow-domains', получено '$source'")
        }
    } elseif ($category -eq 'custom') {
        if ($source -ne 'ShelbyThrone') { $errs.Add("category=custom требует source='ShelbyThrone', получено '$source'") }
    } else {
        $errs.Add("неожиданная category '$category' (ожидается forkop/custom)")
    }
    if ($category -and $categoryCounts.ContainsKey($category)) { $categoryCounts[$category]++ } else { $categoryCounts[$category] = 1 }
    if ($regDefault -eq $true) { $enabledIds.Add($displayId) }

    $sizeBytes = $null
    $sha = $null
    $entryCount = $null
    $signatureOk = $false
    $decompileOk = $false
    $matchResult = $null
    $manifestOk = $false

    if ($filePath -and (Test-Path -LiteralPath $filePath -PathType Leaf)) {
        $sizeBytes = (Get-Item -LiteralPath $filePath).Length
        $sha = Get-Sha256 $filePath
        $magic = Get-SrsMagic $filePath
        $signatureOk = ($magic -eq 'SRS')
        if (-not $signatureOk) { $errs.Add("неверная сигнатура SRS: '$magic'") }

        $decDir = Join-Path $CacheDir 'validate'
        if (-not (Test-Path -LiteralPath $decDir)) { New-Item -ItemType Directory -Force -Path $decDir | Out-Null }
        $safeId = if ($id) { $id -replace '[^A-Za-z0-9._-]', '_' } else { 'entry' }
        $decOut = Join-Path $decDir ($safeId + '.json')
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

        if ($null -ne $regEntryValue -and $null -ne $entryCount) {
            if ([int]$regEntryValue -ne [int]$entryCount) {
                $errs.Add("entryCount в registry ($regEntryValue) не совпадает с декомпилированным ($entryCount)")
            }
        }

        if ($category -eq 'custom') {
            $srcJson = Join-Path (Join-Path $RulesDir 'src') ($id + '.json')
            $expectedDomains = @()
            if (-not (Test-Path -LiteralPath $srcJson)) {
                $errs.Add("нет исходного JSON: $srcJson")
            } else {
                try { $expectedDomains = Get-DomainsFromSourceJson $srcJson } catch { $errs.Add("не удалось разобрать $srcJson : $($_.Exception.Message)") }
            }
            $matched = @()
            $unmatched = @()
            foreach ($d in $expectedDomains) {
                $m = Invoke-Process -FilePath $SingBox -Arguments @('rule-set', 'match', $filePath, [string]$d, '-f', 'binary')
                if ($m.Output -match 'match rules') { $matched += [string]$d } else { $unmatched += [string]$d }
            }
            $negDomain = 'shelby-negative-check.invalid'
            $neg = Invoke-Process -FilePath $SingBox -Arguments @('rule-set', 'match', $filePath, $negDomain, '-f', 'binary')
            $negativeOk = -not ($neg.Output -match 'match rules')
            $matchOk = ($expectedDomains.Count -gt 0) -and ($unmatched.Count -eq 0) -and ($matched.Count -eq $expectedDomains.Count) -and $negativeOk
            if (-not $matchOk) {
                $errs.Add("rule-set match не прошёл: совпало $($matched.Count)/$($expectedDomains.Count), не совпало [$($unmatched -join ', ')], отрицательная проверка ok=$negativeOk")
            }
            $matchResult = [ordered]@{
                checked   = $true
                expected  = @($expectedDomains)
                matched   = @($matched)
                unmatched = @($unmatched)
                negative  = [ordered]@{ domain = $negDomain; ok = $negativeOk }
                ok        = [bool]$matchOk
            }
        }
    } else {
        $errs.Add("файл не найден: $fileRel")
    }

    # manifest entry
    $mf = if ($id -and $manifestById.ContainsKey($id)) { $manifestById[$id] } else { $null }
    if ($null -eq $mf) {
        $errs.Add('нет записи в manifest.json')
    } else {
        $mfFile = [string](Get-Prop $mf 'file')
        if ($mfFile -ne $fileRel) { $errs.Add("manifest.json: file '$mfFile' не совпадает с registry '$fileRel'") }
        $mfSha = [string](Get-Prop $mf 'sha256')
        if ($sha -and $mfSha -and ($mfSha.ToLowerInvariant() -ne $sha)) { $errs.Add("sha256 в manifest.json не совпадает с файлом") }
        $mfSize = Get-Prop $mf 'sizeBytes'
        if ($null -ne $mfSize -and $null -ne $sizeBytes -and ([long]$mfSize -ne [long]$sizeBytes)) { $errs.Add("sizeBytes в manifest.json не совпадает с файлом") }
        $mfCount = Get-Prop $mf 'entryCount'
        if ($null -ne $mfCount -and $null -ne $entryCount -and ([int]$mfCount -ne [int]$entryCount)) { $errs.Add("entryCount в manifest.json не совпадает с декомпилированным ($entryCount)") }
        $mfValidation = Get-Prop $mf 'validation'
        $mfValOk = Get-Prop $mfValidation 'ok'
        if ($mfValOk -ne $true) { $errs.Add('manifest.json: validation.ok не true') }
        $manifestOk = ($errs.Count -eq 0)
    }

    $ok = ($errs.Count -eq 0)
    if (-not $ok) {
        foreach ($e in $errs) { Add-Failure "${displayId}: $e" }
        if (-not $Quiet) { Write-ErrLine "${displayId}: $($errs -join '; ')" }
    } elseif (-not $Quiet) {
        Write-OkLine "$displayId — $entryCount записей, $sizeBytes байт, sha256 $($sha.Substring(0, 12))…"
    }

    $fileResults.Add([ordered]@{
        id               = $id
        file             = $fileRel
        category         = $category
        source           = $source
        sizeBytes        = $sizeBytes
        sha256           = $sha
        entryCount       = $entryCount
        registryEntryCount = $regEntryValue
        srsSignature     = [bool]$signatureOk
        decompile        = [bool]$decompileOk
        match            = $matchResult
        manifestMatched  = [bool]$manifestOk
        ok               = [bool]$ok
        errors           = @($errs.ToArray())
    })
}

# --------------------------------------------------------------------------- registry-level checks
foreach ($requiredId in @('steam-workshop', 'cloudflare-basic')) {
    if (-not $ids.Contains($requiredId)) { Add-Failure "В registry.json отсутствует обязательный список '$requiredId'." }
}
if ($enabledIds.Count -ne 1 -or $enabledIds[0] -ne 'steam-workshop') {
    Add-Failure "defaultEnabled=true должен быть только у 'steam-workshop'; сейчас: [$($enabledIds -join ', ')]"
}
if (@($registry | Where-Object { (Get-Prop $_ 'category') -eq 'forkop' }).Count -eq 0) {
    Add-Failure 'В registry.json нет ни одного списка forkop.'
}

# manifest-level checks
$mfForkop = Get-Prop $manifest 'forkop'
$mfTag = [string](Get-Prop $mfForkop 'tag')
if (-not $mfTag) { Add-Failure 'manifest.json: не указан forkop.tag' }
$mfForkopLists = Get-Prop $mfForkop 'listsCount'
$registryForkopCount = @($registry | Where-Object { (Get-Prop $_ 'category') -eq 'forkop' -and (Get-Prop $_ 'source') -eq 'forkop-lists' }).Count
if ($null -ne $mfForkopLists -and ([int]$mfForkopLists -ne $registryForkopCount)) {
    Add-Failure "manifest.json: forkop.listsCount ($mfForkopLists) не совпадает с registry ($registryForkopCount)"
}
$mfCounts = Get-Prop $manifest 'counts'
$mfTotal = Get-Prop $mfCounts 'total'
if ($null -ne $mfTotal -and ([int]$mfTotal -ne $registry.Count)) {
    Add-Failure "manifest.json: counts.total ($mfTotal) не совпадает с registry ($($registry.Count))"
}
if ($manifestById.Count -ne $registry.Count) {
    Add-Failure "manifest.json: число файлов ($($manifestById.Count)) не совпадает с registry ($($registry.Count))"
}
if (-not (Get-Prop $manifest 'singBoxVersion')) { Add-Failure 'manifest.json: не указан singBoxVersion' }
if (-not (Get-Prop $manifest 'validationMethod')) { Add-Failure 'manifest.json: не указан validationMethod' }

# лишние .srs в папке
$knownFiles = $fileNames
foreach ($f in @(Get-ChildItem -LiteralPath $RulesDir -File -Filter '*.srs' -ErrorAction SilentlyContinue)) {
    if (-not $knownFiles.Contains($f.Name)) {
        Add-Warning "Файл $($f.Name) есть в папке, но отсутствует в registry.json."
    }
}

# --------------------------------------------------------------------------- sing-box check (all rule-sets)
$configRel = '.cache/rulesets/config-check.json'
$configPath = Join-Path $CacheDir 'config-check.json'
$configOk = $false
$configError = ''
$ruleSetConfig = New-Object System.Collections.Generic.List[object]
$tags = New-Object System.Collections.Generic.List[string]
foreach ($entry in $registry) {
    $id = [string](Get-Prop $entry 'id')
    $file = [string](Get-Prop $entry 'file')
    if (-not $id -or -not $file) { continue }
    $p = Join-Path $RulesDir $file
    if (-not (Test-Path -LiteralPath $p)) { continue }
    $ruleSetConfig.Add([ordered]@{
        tag    = $id
        type   = 'local'
        format = 'binary'
        path   = $p
    })
    $tags.Add($id)
}
if ($ruleSetConfig.Count -gt 0) {
    $config = [ordered]@{
        log       = [ordered]@{ level = 'error'; timestamp = $true }
        outbounds = @([ordered]@{ type = 'direct'; tag = 'direct' })
        route     = [ordered]@{
            rule_set = @($ruleSetConfig.ToArray())
            rules    = @([ordered]@{ rule_set = @($tags.ToArray()); outbound = 'direct' })
            final    = 'direct'
        }
    }
    if (-not (Test-Path -LiteralPath $CacheDir)) { New-Item -ItemType Directory -Force -Path $CacheDir | Out-Null }
    Write-JsonFile -Path $configPath -Value $config
    $cr = Invoke-Process -FilePath $SingBox -Arguments @('check', '-c', $configPath)
    if ($cr.ExitCode -eq 0) {
        $configOk = $true
        Write-Info "sing-box check (все $($ruleSetConfig.Count) rule-set, конфиг $configRel): OK"
    } else {
        $configError = $cr.Output
        Add-Failure "sing-box check не прошёл (код $($cr.ExitCode)): $configError"
        if (-not $Quiet) { Write-ErrLine "sing-box check: $configError" }
    }
} else {
    Add-Failure 'Нет ни одного существующего rule-set для конфиг-проверки.'
}

# --------------------------------------------------------------------------- summary
$okCount = @($fileResults | Where-Object { $_.ok }).Count
$failedCount = $registry.Count - $okCount

Write-Info ''
Write-Info '=== Итог валидации ==='
Write-Info "  Списков: $($registry.Count) (forkop: $registryForkopCount, custom: $(if ($categoryCounts.ContainsKey('custom')) { $categoryCounts['custom'] } else { 0 }))"
Write-Info "  Валидно: $okCount / $($registry.Count)"
Write-Info "  sing-box: $sbVersion; rule-set validate в 1.14 отсутствует — используются decompile/match/check"
Write-Info "  registry.json sha256: $registrySha"
Write-Info "  manifest.json sha256: $manifestSha"
if ($warnings.Count -gt 0) {
    Write-Host ''
    Write-Host "Предупреждения ($($warnings.Count)):" -ForegroundColor Yellow
    $warnings | ForEach-Object { Write-Host "  - $_" -ForegroundColor Yellow }
}
if ($failures.Count -gt 0) {
    Write-Host ''
    Write-Host "Ошибки ($($failures.Count)):" -ForegroundColor Red
    $failures | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
}

$overallOk = ($failures.Count -eq 0)
Write-Host ''
if ($overallOk) {
    Write-Host "ВАЛИДАЦИЯ ПРОЙДЕНА: $okCount/$($registry.Count) файлов, sing-box check OK." -ForegroundColor Green
} else {
    Write-Host "ВАЛИДАЦИЯ НЕ ПРОЙДЕНА: ошибок $($failures.Count)." -ForegroundColor Red
}

if ($JsonReport) {
    $report = [ordered]@{
        schemaVersion  = 1
        generatedAt    = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        singBoxVersion = $sbVersion
        rulesDir       = $RulesDir
        registrySha256 = $registrySha
        manifestSha256 = $manifestSha
        forkop         = [ordered]@{
            tag        = $mfTag
            repository = [string](Get-Prop $mfForkop 'repository')
            releaseUrl = [string](Get-Prop $mfForkop 'releaseUrl')
        }
        configCheck    = [ordered]@{
            ok           = [bool]$configOk
            ruleSetCount = $ruleSetConfig.Count
            configFile   = $configRel
            error        = $configError
        }
        files          = @($fileResults.ToArray())
        summary        = [ordered]@{
            total    = $registry.Count
            ok       = $okCount
            failed   = $failedCount
            warnings = @($warnings.ToArray())
            errors   = @($failures.ToArray())
        }
        ok             = [bool]$overallOk
    }
    try {
        Write-JsonFile -Path $JsonReport -Value $report
    } catch {
        Write-Host "Не удалось записать JSON-отчёт ${JsonReport}: $($_.Exception.Message)" -ForegroundColor Red
        exit 1
    }
}

if ($overallOk) { exit 0 } else { exit 1 }
