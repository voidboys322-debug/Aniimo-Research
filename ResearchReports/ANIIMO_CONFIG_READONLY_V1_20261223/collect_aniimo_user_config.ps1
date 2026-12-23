# Aniimo user configuration inventory - READ ONLY
# Compatible with Windows PowerShell 5.1.
# Reads likely Unity config files, Player.log, and PlayerPrefs registry locations.
# Does not edit game files, registry values, caches, or process memory.

$ErrorActionPreference = "SilentlyContinue"
$script:Report = New-Object System.Collections.Generic.List[string]
$script:Hits = 0
$script:FilesScanned = 0
$script:RegistryValues = 0

function Add-ReportLine {
    param([string]$Text)
    [void]$script:Report.Add($Text)
}

function Get-SafeValue {
    param($Value)
    if ($null -eq $Value) { return "<null>" }
    if ($Value -is [byte[]]) {
        if ($Value.Length -eq 0) { return "byte[0]" }
        $n = [Math]::Min($Value.Length - 1, 15)
        return ("byte[" + $Value.Length + "]=" + ([BitConverter]::ToString($Value[0..$n])))
    }
    $s = [string]$Value
    if ($s -match '(?i)token|password|secret|authorization|session|email|account|userid|deviceid|credential') {
        return "[REDACTED: sensitive-looking value]"
    }
    if ($s.Length -gt 160) { $s = $s.Substring(0,160) + "..." }
    return $s
}

function Get-ConfigFiles {
    param([string]$Root,[int]$MaxFiles = 800,[int]$MaxDepth = 4)
    if (-not (Test-Path -LiteralPath $Root -PathType Container)) { return }
    $allowed = @(".ini",".cfg",".json",".xml",".txt",".log",".yaml",".yml",".prefs",".config",".properties")
    $skip = @("cache","shadercache","webcache","crashdumps","temp","tmp","assetbundles")
    $queue = New-Object System.Collections.Queue
    $queue.Enqueue([pscustomobject]@{Path=$Root;Depth=0})
    $seen = @{}
    $found = 0
    while ($queue.Count -gt 0 -and $found -lt $MaxFiles) {
        $item = $queue.Dequeue()
        $current = [string]$item.Path
        $key = $current.ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        foreach ($file in (Get-ChildItem -LiteralPath $current -File -Force -ErrorAction SilentlyContinue)) {
            if ($found -ge $MaxFiles) { break }
            if (($allowed -contains $file.Extension.ToLowerInvariant()) -and $file.Length -le 1572864) {
                $found++
                Write-Output $file
            }
        }
        if ([int]$item.Depth -lt $MaxDepth) {
            foreach ($dir in (Get-ChildItem -LiteralPath $current -Directory -Force -ErrorAction SilentlyContinue)) {
                if ($skip -notcontains $dir.Name.ToLowerInvariant()) {
                    $queue.Enqueue([pscustomobject]@{Path=$dir.FullName;Depth=([int]$item.Depth + 1)})
                }
            }
        }
    }
}

$knownLog = Join-Path $env:USERPROFILE "AppData\LocalLow\Aniimo\Aniimo\Player.log"
$company = $null
$product = "Aniimo"

Add-ReportLine "ANIIMO USER CONFIG READ-ONLY INVENTORY"
Add-ReportLine ("DATE=" + (Get-Date -Format "yyyy-MM-dd HH:mm:ss"))
Add-ReportLine "READ_ONLY=True"
Add-ReportLine "GAME_FILES_MODIFIED=False"
Add-ReportLine "REGISTRY_MODIFIED=False"
Add-ReportLine "PROCESS_MEMORY_ACCESSED=False"

if (Test-Path -LiteralPath $knownLog -PathType Leaf) {
    Add-ReportLine ""
    Add-ReportLine "[PLAYER_LOG_IDENTITY]"
    $head = @(Get-Content -LiteralPath $knownLog -TotalCount 250 -ErrorAction SilentlyContinue)
    foreach ($line in $head) {
        if ($line -match '(?i)Company Name:\s*(.+)$') { $company = $Matches[1].Trim() }
        if ($line -match '(?i)Product Name:\s*(.+)$') { $product = $Matches[1].Trim() }
        if ($line -match '(?i)persistentDataPath|Company Name:|Product Name:') {
            if ($line -match '(?i)token|password|secret|email|account|userid|deviceid') {
                Add-ReportLine "[sensitive Player.log line omitted]"
            } else {
                Add-ReportLine ($line.Substring(0,[Math]::Min($line.Length,220)))
            }
        }
    }
    Add-ReportLine ("PLAYER_LOG=" + $knownLog)
} else {
    Add-ReportLine ("PLAYER_LOG_NOT_FOUND=" + $knownLog)
}

Add-ReportLine ""
Add-ReportLine "[CONFIG_SEARCH_ROOTS]"
$roots = New-Object System.Collections.Generic.List[string]
$roots.Add((Join-Path $env:USERPROFILE "AppData\LocalLow\Aniimo\Aniimo"))
$roots.Add((Join-Path $env:LOCALAPPDATA "Aniimo"))
$roots.Add((Join-Path $env:APPDATA "Aniimo"))
$roots.Add((Join-Path $env:USERPROFILE "Documents\My Games\Aniimo"))
if ($company -and $product) {
    $roots.Add((Join-Path (Join-Path $env:USERPROFILE "AppData\LocalLow") (Join-Path $company $product)))
}
$uniqueRoots = @($roots | Select-Object -Unique)
foreach ($root in $uniqueRoots) {
    Add-ReportLine ($root + " | EXISTS=" + (Test-Path -LiteralPath $root -PathType Container))
}

Add-ReportLine ""
Add-ReportLine "[PLAYERPREFS_REGISTRY]"
$registryPaths = New-Object System.Collections.Generic.List[string]
if ($company -and $product) {
    $registryPaths.Add(("HKCU:\Software\" + $company + "\" + $product))
}
$registryPaths.Add("HKCU:\Software\Aniimo")
$registryPaths.Add("HKCU:\Software\Unity\UnityEditor\Aniimo")
$seenRegistry = @{}
foreach ($regPath in ($registryPaths | Select-Object -Unique)) {
    if ($seenRegistry.ContainsKey($regPath.ToLowerInvariant())) { continue }
    $seenRegistry[$regPath.ToLowerInvariant()] = $true
    if (-not (Test-Path -LiteralPath $regPath)) {
        Add-ReportLine ($regPath + " | NOT_FOUND")
        continue
    }
    Add-ReportLine ($regPath + " | FOUND")
    $props = Get-ItemProperty -LiteralPath $regPath
    foreach ($prop in $props.PSObject.Properties) {
        if ($prop.Name -like "PS*") { continue }
        if ($prop.Name -match '(?i)token|password|secret|auth|session|email|account|userid|deviceid|credential') {
            Add-ReportLine ("  " + $prop.Name + "=[REDACTED]")
            continue
        }
        $value = Get-SafeValue $prop.Value
        Add-ReportLine ("  " + $prop.Name + " = " + $value)
        $script:RegistryValues++
    }
}

Add-ReportLine ""
Add-ReportLine "[TEXT_CONFIG_MATCHES]"
$pattern = '(?i)grass|vegetation|foliage|terrain|density|detail|quality|graphics|render|texture|shadow|view.?distance|draw.?distance|cull|lod|anisotropic|anti.?alias|resolution|frame.?rate|fps|vsync|setting'
$secretPattern = '(?i)token|password|secret|authorization|session|email|account|userid|deviceid|credential'
foreach ($root in $uniqueRoots) {
    if (-not (Test-Path -LiteralPath $root -PathType Container)) { continue }
    foreach ($file in (Get-ConfigFiles -Root $root -MaxFiles 800 -MaxDepth 4)) {
        $script:FilesScanned++
        try {
            $raw = Get-Content -LiteralPath $file.FullName -Raw -ErrorAction Stop
            if ($null -eq $raw -or $raw.IndexOf([char]0) -ge 0) { continue }
            $lineNo = 0
            foreach ($line in ($raw -split '\r?\n')) {
                $lineNo++
                $matches = [regex]::Matches($line,$pattern)
                foreach ($m in $matches) {
                    if ($script:Hits -ge 80) { break }
                    if ($line -match $secretPattern) {
                        $snippet = "[line omitted: sensitive-looking content]"
                    } else {
                        $start = [Math]::Max(0,$m.Index - 100)
                        $length = [Math]::Min(300,$line.Length - $start)
                        $snippet = $line.Substring($start,$length)
                        $snippet = $snippet -replace '\s+',' '
                    }
                    Add-ReportLine ("FILE=" + $file.FullName + " LINE=" + $lineNo)
                    Add-ReportLine ("  " + $snippet)
                    $script:Hits++
                }
            }
        } catch {
            # Continue read-only collection when a file is locked or has an unsupported encoding.
        }
        if ($script:Hits -ge 80) { break }
    }
    if ($script:Hits -ge 80) { break }
}

Add-ReportLine ""
Add-ReportLine "[SUMMARY]"
Add-ReportLine ("TEXT_FILES_SCANNED=" + $script:FilesScanned)
Add-ReportLine ("MATCH_LINES=" + $script:Hits)
Add-ReportLine ("REGISTRY_VALUES_READ=" + $script:RegistryValues)
Add-ReportLine "NO_FILES_OR_SETTINGS_WERE_CHANGED"

$output = $script:Report -join [Environment]::NewLine
Write-Output $output
try {
    $output | & "$env:SystemRoot\System32\clip.exe"
    Write-Host ""
    Write-Host "RESULT_COPIED_TO_CLIPBOARD=True"
} catch {
    Write-Host "CLIPBOARD_COPY_FAILED. Select and copy the output above."
}
