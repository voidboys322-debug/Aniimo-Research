# Aniimo user configuration inventory V2 - READ ONLY
# Windows PowerShell 5.1. Reads logs, file names, text settings and Aniimo registry subtree.
# Never writes to game files, registry, caches or process memory.

$ErrorActionPreference = "SilentlyContinue"
$script:Report = New-Object System.Collections.Generic.List[string]
$script:FilesListed = 0
$script:TextFilesScanned = 0
$script:LogMatches = 0
$script:ConfigMatches = 0
$script:RegistryKeys = 0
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
        return ("byte[" + $Value.Length + "]=" + [BitConverter]::ToString($Value[0..$n]))
    }
    $s = [string]$Value
    if ($s -match '(?i)token|password|secret|authorization|session|email|account|userid|deviceid|credential') {
        return "[REDACTED]"
    }
    if ($s.Length -gt 180) { $s = $s.Substring(0,180) + "..." }
    return $s
}

function Get-InventoryFiles {
    param([string]$Root,[int]$MaxFiles=600,[int]$MaxDepth=4)
    if (-not (Test-Path -LiteralPath $Root -PathType Container)) { return }
    $allowed = @(".ini",".cfg",".json",".xml",".txt",".log",".yaml",".yml",".prefs",".config",".properties",".sav",".dat",".bin")
    $skip = @("cache","shadercache","webcache","crashdumps","temp","tmp","assetbundles")
    $queue = New-Object System.Collections.Queue
    $queue.Enqueue([pscustomobject]@{Path=$Root;Depth=0})
    $seen = @{}
    $count = 0
    while ($queue.Count -gt 0 -and $count -lt $MaxFiles) {
        $item = $queue.Dequeue()
        $path = [string]$item.Path
        $key = $path.ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true

        foreach ($file in (Get-ChildItem -LiteralPath $path -File -Force -ErrorAction SilentlyContinue)) {
            if ($count -ge $MaxFiles) { break }
            if ($allowed -contains $file.Extension.ToLowerInvariant()) {
                $count++
                Write-Output $file
            }
        }

        if ([int]$item.Depth -lt $MaxDepth) {
            foreach ($dir in (Get-ChildItem -LiteralPath $path -Directory -Force -ErrorAction SilentlyContinue)) {
                if ($skip -notcontains $dir.Name.ToLowerInvariant()) {
                    $queue.Enqueue([pscustomobject]@{Path=$dir.FullName;Depth=([int]$item.Depth + 1)})
                }
            }
        }
    }
}

$base = Join-Path $env:USERPROFILE "AppData\LocalLow\Aniimo\Aniimo"
$logs = @(
    (Join-Path $base "Player.log"),
    (Join-Path $base "Player-prev.log")
)
$logPattern = '(?i)(PlayerPrefs|persistentDataPath|Company Name|Product Name|companyName|productName|Application Identifier|vegetation|foliage|grass|density|terrainDetail|detail.?density|shadow.?distance|view.?distance|draw.?distance|anti.?alias|texture.?quality|vsync|resolution|quality.?setting|setting.?save|config.?path|save.?path|graphics.?quality|render.?quality)'
$noisePattern = '(?i)XRender\.Pipeline\.Settings\.XPlatformSupport:Initialize|XRender\.Runtime\.Interface\.XRenderRuntimeInitializeOnLoad'
$secretPattern = '(?i)token|password|secret|authorization|session|email|account|userid|deviceid|credential'

Add-ReportLine "ANIIMO USER CONFIG READ-ONLY INVENTORY V2"
Add-ReportLine ("DATE=" + (Get-Date -Format "yyyy-MM-dd HH:mm:ss"))
Add-ReportLine "READ_ONLY=True"
Add-ReportLine "GAME_FILES_MODIFIED=False"
Add-ReportLine "REGISTRY_MODIFIED=False"
Add-ReportLine "PROCESS_MEMORY_ACCESSED=False"

Add-ReportLine ""
Add-ReportLine "[PLAYER_LOG_TARGETED_SEARCH]"
$seenLogLines = @{}
foreach ($log in $logs) {
    if (-not (Test-Path -LiteralPath $log -PathType Leaf)) {
        Add-ReportLine ("NOT_FOUND=" + $log)
        continue
    }
    $fileInfo = Get-Item -LiteralPath $log
    Add-ReportLine ("LOG=" + $log + " SIZE_BYTES=" + $fileInfo.Length)
    try {
        $logResults = @(Select-String -LiteralPath $log -Pattern $logPattern -ErrorAction SilentlyContinue)
        foreach ($match in $logResults) {
            if ($match.Line -match $noisePattern) { continue }
            $key = $log.ToLowerInvariant() + "|" + $match.LineNumber + "|" + $match.Line
            if ($seenLogLines.ContainsKey($key)) { continue }
            $seenLogLines[$key] = $true
            if ($script:LogMatches -ge 100) { break }
            if ($match.Line -match $secretPattern) {
                $line = "[sensitive-looking line omitted]"
            } else {
                $line = $match.Line -replace '\s+',' '
                if ($line.Length -gt 260) { $line = $line.Substring(0,260) + "..." }
            }
            Add-ReportLine ("FILE=" + $log + " LINE=" + $match.LineNumber)
            Add-ReportLine ("  " + $line)
            $script:LogMatches++
        }
    } catch {
        Add-ReportLine ("LOG_READ_ERROR=" + $log)
    }
}
if ($script:LogMatches -eq 0) { Add-ReportLine "NO_TARGETED_LOG_MATCHES" }

Add-ReportLine ""
Add-ReportLine "[LOCALLOW_FILE_INVENTORY]"
if (Test-Path -LiteralPath $base -PathType Container) {
    foreach ($file in (Get-InventoryFiles -Root $base -MaxFiles 600 -MaxDepth 4)) {
        $script:FilesListed++
        $size = [Math]::Round(($file.Length / 1KB),1)
        Add-ReportLine ("FILE=" + $file.FullName + " SIZE_KB=" + $size + " LASTWRITE=" + $file.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss"))
    }
} else {
    Add-ReportLine ("ROOT_NOT_FOUND=" + $base)
}

Add-ReportLine ""
Add-ReportLine "[TEXT_CONFIGURATION_CONTENT_MATCHES]"
$configPattern = '(?i)(grass|vegetation|foliage|terrain|density|detail.?density|quality|graphics|render|texture|shadow|view.?distance|draw.?distance|cull|lod|anisotropic|anti.?alias|resolution|frame.?rate|fps|vsync|setting|PlayerPrefs)'
foreach ($file in (Get-InventoryFiles -Root $base -MaxFiles 600 -MaxDepth 4)) {
    if ($file.Length -gt 1048576) { continue }
    if ($file.Extension.ToLowerInvariant() -notin @(".ini",".cfg",".json",".xml",".txt",".yaml",".yml",".prefs",".config",".properties")) { continue }
    if ($file.Name -match '^Player(-prev)?\.log$') { continue }
    $script:TextFilesScanned++
    try {
        $lineNo = 0
        foreach ($line in (Get-Content -LiteralPath $file.FullName -ErrorAction Stop)) {
            $lineNo++
            if ($line -match $configPattern) {
                if ($script:ConfigMatches -ge 100) { break }
                if ($line -match $secretPattern) {
                    $snippet = "[sensitive-looking line omitted]"
                } else {
                    $snippet = $line -replace '\s+',' '
                    if ($snippet.Length -gt 260) { $snippet = $snippet.Substring(0,260) + "..." }
                }
                Add-ReportLine ("FILE=" + $file.FullName + " LINE=" + $lineNo)
                Add-ReportLine ("  " + $snippet)
                $script:ConfigMatches++
            }
        }
    } catch {
        # Skip locked, binary-looking or unsupported text files.
    }
    if ($script:ConfigMatches -ge 100) { break }
}
if ($script:ConfigMatches -eq 0) { Add-ReportLine "NO_TEXT_CONFIG_MATCHES" }

Add-ReportLine ""
Add-ReportLine "[REGISTRY_ANIIMO_SUBTREE]"
$regRoot = "HKCU:\Software\Aniimo"
if (Test-Path -LiteralPath $regRoot) {
    $queue = New-Object System.Collections.Queue
    $queue.Enqueue([pscustomobject]@{Path=$regRoot;Depth=0})
    $visited = @{}
    while ($queue.Count -gt 0 -and $script:RegistryKeys -lt 80) {
        $item = $queue.Dequeue()
        $path = [string]$item.Path
        $key = $path.ToLowerInvariant()
        if ($visited.ContainsKey($key)) { continue }
        $visited[$key] = $true
        $script:RegistryKeys++
        Add-ReportLine ("KEY=" + $path)
        try {
            $props = Get-ItemProperty -LiteralPath $path
            foreach ($prop in $props.PSObject.Properties) {
                if ($prop.Name -like "PS*") { continue }
                if ($script:RegistryValues -ge 120) { break }
                $rawValue = $prop.Value
                $typeName = if ($null -eq $rawValue) { "null" } else { $rawValue.GetType().Name }
                if ($prop.Name -match '(?i)quality|graphics|render|grass|vegetation|foliage|density|detail|shadow|texture|resolution|vsync|setting|config') {
                    $value = Get-SafeValue $rawValue
                } elseif ($rawValue -is [int] -or $rawValue -is [long] -or $rawValue -is [double] -or $rawValue -is [float]) {
                    $value = Get-SafeValue $rawValue
                } elseif ($rawValue -is [byte[]]) {
                    $value = "binary[" + $rawValue.Length + "]"
                } else {
                    $value = "[value hidden; type=" + $typeName + "]"
                }
                Add-ReportLine ("  VALUE " + $prop.Name + " = " + $value)
                $script:RegistryValues++
            }
            if ([int]$item.Depth -lt 3) {
                foreach ($child in (Get-ChildItem -LiteralPath $path -ErrorAction SilentlyContinue)) {
                    $queue.Enqueue([pscustomobject]@{Path=$child.PSPath;Depth=([int]$item.Depth + 1)})
                }
            }
        } catch {
            Add-ReportLine ("KEY_READ_ERROR=" + $path)
        }
    }
} else {
    Add-ReportLine "HKCU:\Software\Aniimo NOT_FOUND"
}

Add-ReportLine ""
Add-ReportLine "[UNITY_EDITOR_REGISTRY_CANDIDATES]"
$unityRoot = "HKCU:\Software\Unity\UnityEditor"
if (Test-Path -LiteralPath $unityRoot) {
    $candidateCount = 0
    foreach ($child in (Get-ChildItem -LiteralPath $unityRoot -ErrorAction SilentlyContinue)) {
        if ($child.Name -match '(?i)aniimo') {
            Add-ReportLine ("CANDIDATE_KEY=" + $child.PSPath)
            $candidateCount++
        }
    }
    if ($candidateCount -eq 0) { Add-ReportLine "NO_ANIIMO_NAMED_UNITY_EDITOR_KEYS" }
} else {
    Add-ReportLine "UNITY_EDITOR_ROOT_NOT_FOUND"
}

Add-ReportLine ""
Add-ReportLine "[SUMMARY]"
Add-ReportLine ("FILES_LISTED=" + $script:FilesListed)
Add-ReportLine ("TARGETED_LOG_LINES=" + $script:LogMatches)
Add-ReportLine ("TEXT_FILES_SCANNED=" + $script:TextFilesScanned)
Add-ReportLine ("TEXT_CONFIG_MATCHES=" + $script:ConfigMatches)
Add-ReportLine ("REGISTRY_KEYS_READ=" + $script:RegistryKeys)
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
