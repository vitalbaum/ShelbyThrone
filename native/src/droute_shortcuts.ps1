param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('replace', 'restore')]
    [string]$Mode,
    [Parameter(Mandatory = $true)]
    [string]$Backup,
    [string]$Launcher = '',
    [string]$WrapLauncher = '',
    [string]$LauncherArguments = '',
    [int]$IncludeRootLauncher = 1,
    [int]$MatchSunbird = 0,
    [string]$SunbirdDir = '',
    [string]$PhoenixRoot = '',
    [string]$DrouteState = ''
)

# Droute itself only replaces shortcuts that point inside the Discord install
# root. Sunbird launches Discord through %LOCALAPPDATA%\Sunbird\sunbird.exe, so
# those shortcuts are outside Droute's reach. Keep a JSON backup and point them
# to drun.exe while ShelbyThrone's droute integration is enabled.

$ErrorActionPreference = 'Stop'
$shell = New-Object -ComObject WScript.Shell
$records = New-Object System.Collections.ArrayList

if (Test-Path -LiteralPath $Backup -PathType Leaf) {
    $raw = Get-Content -LiteralPath $Backup -Raw -Encoding UTF8
    if ($raw -and $raw.Trim().Length -gt 0) {
        $loaded = $raw | ConvertFrom-Json
        foreach ($item in @($loaded)) {
            if ($null -ne $item -and $item.Path) {
                [void]$records.Add([pscustomobject]@{
                    Path = [string]$item.Path
                    TargetPath = [string]$item.TargetPath
                    Arguments = [string]$item.Arguments
                    WorkingDirectory = [string]$item.WorkingDirectory
                    Description = [string]$item.Description
                    IconLocation = [string]$item.IconLocation
                    WindowStyle = [int]$item.WindowStyle
                    Hotkey = [string]$item.Hotkey
                })
            }
        }
    }
}

if ($Mode -eq 'restore') {
    $restored = 0
    foreach ($rec in @($records)) {
        if (Test-Path -LiteralPath $rec.Path -PathType Leaf) {
            try {
                $shortcut = $shell.CreateShortcut($rec.Path)
                $shortcut.TargetPath = $rec.TargetPath
                $shortcut.Arguments = $rec.Arguments
                $shortcut.WorkingDirectory = $rec.WorkingDirectory
                $shortcut.Description = $rec.Description
                $shortcut.IconLocation = $rec.IconLocation
                if ($rec.WindowStyle -gt 0) { $shortcut.WindowStyle = $rec.WindowStyle }
                if ($rec.Hotkey) { $shortcut.Hotkey = $rec.Hotkey }
                $shortcut.Save()
                $restored++
            } catch {
                Write-Warning ("Could not restore shortcut {0}: {1}" -f $rec.Path, $_.Exception.Message)
            }
        }
    }
    # Сборки до этого исправления разрешали самому Droute заменять ярлыки. Он хранит их
    # копии в integration.xml. Возвращаем такие ярлыки без запуска его
    # деинсталлятора и только если ярлык всё ещё ведёт на drun.exe.
    if ($DrouteState -and $Launcher -and (Test-Path -LiteralPath $DrouteState -PathType Leaf)) {
        try {
            [xml]$state = Get-Content -LiteralPath $DrouteState -Raw -Encoding UTF8
            $launcherFull = [IO.Path]::GetFullPath($Launcher)
            foreach ($rec in @($state.DrouteIntegration.Shortcuts.Shortcut)) {
                $path = [string]$rec.Path
                if (-not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
                try {
                    $shortcut = $shell.CreateShortcut($path)
                    $currentTarget = [string]$shortcut.TargetPath
                    if ($currentTarget -and -not [string]::Equals([IO.Path]::GetFullPath($currentTarget), $launcherFull, [StringComparison]::OrdinalIgnoreCase)) { continue }
                    $shortcut.TargetPath = [string]$rec.TargetPath
                    $shortcut.Arguments = [string]$rec.Arguments
                    $shortcut.WorkingDirectory = [string]$rec.WorkingDirectory
                    $shortcut.Description = [string]$rec.Description
                    $shortcut.IconLocation = [string]$rec.IconLocation
                    $windowStyle = 0
                    if ([int]::TryParse([string]$rec.WindowStyle, [ref]$windowStyle) -and $windowStyle -gt 0) {
                        $shortcut.WindowStyle = $windowStyle
                    }
                    if ([string]$rec.Hotkey) { $shortcut.Hotkey = [string]$rec.Hotkey }
                    $shortcut.Save()
                    $restored++
                } catch {
                    Write-Warning ("Could not restore Droute shortcut {0}: {1}" -f $path, $_.Exception.Message)
                }
            }
        } catch {
            Write-Warning ("Could not read Droute shortcut backup: {0}" -f $_.Exception.Message)
        }
    }
    # Если в старой сборке ярлык уже указывал на drun.exe, но его оригинала не
    # оказалось в списке резервных копий, возвращаем обычный запуск Sunbird.
    $fallbackExe = ''
    if ($SunbirdDir) { $fallbackExe = Join-Path $SunbirdDir 'sunbird.exe' }
    if ($Launcher -and $fallbackExe -and (Test-Path -LiteralPath $fallbackExe -PathType Leaf)) {
        $launcherFull = [IO.Path]::GetFullPath($Launcher)
        $fallbackRoots = @(
            [Environment]::GetFolderPath([Environment+SpecialFolder]::DesktopDirectory),
            [Environment]::GetFolderPath([Environment+SpecialFolder]::Programs),
            [IO.Path]::Combine([Environment]::GetFolderPath([Environment+SpecialFolder]::ApplicationData), 'Microsoft', 'Internet Explorer', 'Quick Launch', 'User Pinned', 'TaskBar')
        ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique
        foreach ($root in $fallbackRoots) {
            foreach ($file in @(Get-ChildItem -LiteralPath $root -Filter '*.lnk' -File -Recurse -ErrorAction SilentlyContinue)) {
                try {
                    $shortcut = $shell.CreateShortcut($file.FullName)
                    $target = [string]$shortcut.TargetPath
                    if (-not $target -or -not [string]::IsNullOrWhiteSpace([string]$shortcut.Arguments)) { continue }
                    if (-not [string]::Equals([IO.Path]::GetFullPath($target), $launcherFull, [StringComparison]::OrdinalIgnoreCase)) { continue }
                    $shortcut.TargetPath = $fallbackExe
                    $shortcut.Arguments = ''
                    $shortcut.WorkingDirectory = $SunbirdDir
                    $shortcut.Save()
                    $restored++
                } catch {
                    Write-Warning ("Could not repair launcher shortcut {0}: {1}" -f $file.FullName, $_.Exception.Message)
                }
            }
        }
    }
    # Новый способ запуска Phoenix: обёртка выбирает конкретный корень перед
    # стартом drun. Если резервный JSON потерялся, восстанавливаем оригинал по
    # аргументам --launch-phoenix "<корень>" <sunbird>. Это только аварийный
    # путь; обычно настройки ярлыка восстанавливаются из резервной копии выше.
    if ($WrapLauncher -and (Test-Path -LiteralPath $WrapLauncher -PathType Leaf)) {
        $wrapFull = [IO.Path]::GetFullPath($WrapLauncher)
        $fallbackRoots = @(
            [Environment]::GetFolderPath([Environment+SpecialFolder]::DesktopDirectory),
            [Environment]::GetFolderPath([Environment+SpecialFolder]::Programs),
            [IO.Path]::Combine([Environment]::GetFolderPath([Environment+SpecialFolder]::ApplicationData), 'Microsoft', 'Internet Explorer', 'Quick Launch', 'User Pinned', 'TaskBar')
        ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique
        foreach ($root in $fallbackRoots) {
            foreach ($file in @(Get-ChildItem -LiteralPath $root -Filter '*.lnk' -File -Recurse -ErrorAction SilentlyContinue)) {
                try {
                    $shortcut = $shell.CreateShortcut($file.FullName)
                    $target = [string]$shortcut.TargetPath
                    if (-not $target -or -not [string]::Equals([IO.Path]::GetFullPath($target), $wrapFull, [StringComparison]::OrdinalIgnoreCase)) { continue }
                    $match = [regex]::Match([string]$shortcut.Arguments, '--launch-phoenix\s+"([^"]+)"\s+([01])')
                    if (-not $match.Success) { continue }
                    $phoenixRoot = $match.Groups[1].Value
                    $useSunbird = $match.Groups[2].Value -eq '1'
                    $replacement = ''
                    if ($useSunbird -and $SunbirdDir) {
                        $candidate = Join-Path $SunbirdDir 'sunbird.exe'
                        if (Test-Path -LiteralPath $candidate -PathType Leaf) { $replacement = $candidate }
                    }
                    if (-not $replacement -and (Test-Path -LiteralPath $phoenixRoot -PathType Directory)) {
                        foreach ($dir in @(Get-ChildItem -LiteralPath $phoenixRoot -Directory -Filter 'phoenix-*' -ErrorAction SilentlyContinue | Sort-Object Name -Descending)) {
                            foreach ($exeName in @('Discord.exe', 'DiscordCanary.exe')) {
                                $candidate = Join-Path $dir.FullName $exeName
                                if (Test-Path -LiteralPath $candidate -PathType Leaf) { $replacement = $candidate; break }
                            }
                            if ($replacement) { break }
                        }
                        if (-not $replacement) {
                            foreach ($candidate in @((Join-Path $phoenixRoot 'app\Discord.exe'), (Join-Path $phoenixRoot 'Discord.exe'))) {
                                if (Test-Path -LiteralPath $candidate -PathType Leaf) { $replacement = $candidate; break }
                            }
                        }
                    }
                    if (-not $replacement) { continue }
                    $shortcut.TargetPath = $replacement
                    $shortcut.Arguments = ''
                    $shortcut.WorkingDirectory = [IO.Path]::GetDirectoryName($replacement)
                    $shortcut.IconLocation = $replacement + ',0'
                    $shortcut.Save()
                    $restored++
                } catch {
                    Write-Warning ("Could not repair wrapped Phoenix shortcut {0}: {1}" -f $file.FullName, $_.Exception.Message)
                }
            }
        }
    }
    Remove-Item -LiteralPath $Backup -Force -ErrorAction SilentlyContinue
    Write-Output ("restored={0}" -f $restored)
    exit 0
}

if (-not $Launcher -or -not (Test-Path -LiteralPath $Launcher -PathType Leaf)) {
    throw "drun.exe was not found. Install droute before redirecting shortcuts."
}

$searchRoots = @(
    [Environment]::GetFolderPath([Environment+SpecialFolder]::DesktopDirectory),
    [Environment]::GetFolderPath([Environment+SpecialFolder]::Programs),
    [IO.Path]::Combine([Environment]::GetFolderPath([Environment+SpecialFolder]::ApplicationData), 'Microsoft', 'Internet Explorer', 'Quick Launch', 'User Pinned', 'TaskBar')
) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique

$files = New-Object System.Collections.Generic.List[string]
foreach ($root in $searchRoots) {
    Get-ChildItem -LiteralPath $root -Filter '*.lnk' -File -Recurse -ErrorAction SilentlyContinue |
        ForEach-Object { $files.Add($_.FullName) }
}

$byPath = @{}
for ($i = 0; $i -lt $records.Count; $i++) {
    $byPath[[string]$records[$i].Path] = $i
}

$launcherFull = [IO.Path]::GetFullPath($Launcher)
$wrapFull = ''
if ($WrapLauncher -and (Test-Path -LiteralPath $WrapLauncher -PathType Leaf)) {
    $wrapFull = [IO.Path]::GetFullPath($WrapLauncher)
}
$sunbirdRoot = ''
if ($SunbirdDir) {
    $sunbirdRoot = [IO.Path]::GetFullPath($SunbirdDir).TrimEnd('\') + '\'
}
$phoenixRootFull = ''
if ($PhoenixRoot) {
    $phoenixRootFull = [IO.Path]::GetFullPath($PhoenixRoot).TrimEnd('\') + '\'
}

$redirected = 0
foreach ($file in $files) {
    $shortcut = $null
    try {
        $shortcut = $shell.CreateShortcut($file)
        $target = [string]$shortcut.TargetPath
        if ([string]::IsNullOrWhiteSpace($target)) { continue }
        if ([string]::Equals($target, $launcherFull, [StringComparison]::OrdinalIgnoreCase)) { continue }
        if ($wrapFull -and [string]::Equals($target, $wrapFull, [StringComparison]::OrdinalIgnoreCase)) { continue }
        # Служебные ярлыки вроде Sunbird «access gate only» передают свои
        # аргументы; не превращаем их в обычный запуск через drun.
        if (-not [string]::IsNullOrWhiteSpace([string]$shortcut.Arguments)) { continue }

        $targetFull = [IO.Path]::GetFullPath($target)
        $isSunbird = ($MatchSunbird -ne 0) -and $targetFull.EndsWith('\sunbird\sunbird.exe', [StringComparison]::OrdinalIgnoreCase)
        if (-not $isSunbird -and $sunbirdRoot) {
            $isSunbird = ($MatchSunbird -ne 0) -and $targetFull.StartsWith($sunbirdRoot, [StringComparison]::OrdinalIgnoreCase)
        }
        $isPhoenixDirect = $false
        if ($phoenixRootFull -and $targetFull.StartsWith($phoenixRootFull, [StringComparison]::OrdinalIgnoreCase)) {
            if ($IncludeRootLauncher -ne 0) {
                $isPhoenixDirect = $true
            } else {
                $relative = $targetFull.Substring($phoenixRootFull.Length)
                # В смешанном корне (Discord\app-* и Discord\phoenix-*) обычный
                # Discord.exe запускает Electron. Перенаправляем только ярлыки,
                # которые прямо ведут в конкретную папку phoenix-*.
                $isPhoenixDirect = [regex]::IsMatch($relative, '^phoenix-[^\\]+\\')
            }
        }
        $isPhoenix = $isSunbird -or $isPhoenixDirect
        if (-not $isPhoenix) { continue }

        $key = $file
        if (-not $byPath.ContainsKey($key)) {
            [void]$records.Add([pscustomobject]@{
                Path = $file
                TargetPath = $target
                Arguments = [string]$shortcut.Arguments
                WorkingDirectory = [string]$shortcut.WorkingDirectory
                Description = [string]$shortcut.Description
                IconLocation = [string]$shortcut.IconLocation
                WindowStyle = [int]$shortcut.WindowStyle
                Hotkey = [string]$shortcut.Hotkey
            })
            $byPath[$key] = $records.Count - 1
        }

        $icon = [string]$shortcut.IconLocation
        if ([string]::IsNullOrWhiteSpace($icon) -or $icon.Trim() -eq ',0') {
            $shortcut.IconLocation = $target + ',0'
        }
        $launchTarget = $launcherFull
        $launchArguments = ''
        if ($wrapFull) {
            $launchTarget = $wrapFull
            $launchArguments = $LauncherArguments
        }
        $shortcut.TargetPath = $launchTarget
        $shortcut.Arguments = $launchArguments
        $shortcut.WorkingDirectory = [IO.Path]::GetDirectoryName($launchTarget)
        $shortcut.Save()
        $redirected++
    } catch {
        Write-Warning ("Could not inspect shortcut {0}: {1}" -f $file, $_.Exception.Message)
    }
}

if ($records.Count -gt 0) {
    $parent = [IO.Path]::GetDirectoryName($Backup)
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    $json = ConvertTo-Json -InputObject $records.ToArray() -Depth 4
    Set-Content -LiteralPath $Backup -Value $json -Encoding UTF8
}

Write-Output ("redirected={0}" -f $redirected)
exit 0
