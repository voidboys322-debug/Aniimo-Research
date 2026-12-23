# Aniimo graphics preference inspector - READ ONLY
# Windows PowerShell 5.1. Reads only the 64-bit HKCU\Software\Aniimo subtree.
# Decodes printable text stored in relevant REG_BINARY preferences.
# No registry writes, game-file edits, cache operations or process-memory access.

$ErrorActionPreference = "Continue"
$script:Out = New-Object System.Collections.Generic.List[string]
$script:KeysRead = 0
$script:ValuesRead = 0
$script:Errors = 0

function Add-Out {
    param([string]$Text)
    [void]$script:Out.Add($Text)
}

function Convert-BinaryToText {
    param([byte[]]$Bytes)
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) { return "" }
    $trimmed = [byte[]]$Bytes
    $end = $trimmed.Length
    while ($end -gt 0 -and $trimmed[$end - 1] -eq 0) { $end-- }
    if ($end -eq 0) { return "" }
    $slice = New-Object byte[] $end
    [Array]::Copy($trimmed,$slice,$end)
    $utf8 = [System.Text.Encoding]::UTF8.GetString($slice)
    $ascii = [System.Text.Encoding]::ASCII.GetString($slice)
    $candidate = $utf8
    if (($candidate.ToCharArray() | Where-Object { [int]$_ -lt 32 -and [int]$_ -notin @(9,10,13) }).Count -gt 0) {
        $candidate = $ascii
    }
    $printable = 0
    foreach ($ch in $candidate.ToCharArray()) {
        if ([int]$ch -ge 32 -and [int]$ch -le 126) { $printable++ }
    }
    if ($candidate.Length -gt 0 -and ($printable / [double]$candidate.Length) -ge 0.85) {
        if ($candidate.Length -gt 500) { $candidate = $candidate.Substring(0,500) + "..." }
        return $candidate
    }
    return "[non-text binary length=" + $Bytes.Length + " prefix=" + [BitConverter]::ToString($Bytes[0..([Math]::Min($Bytes.Length-1,31))]) + "]"
}

$interesting = '(?i)(CBT2_|VideoQuality|Graphics|Quality|Shadow|Terrain|Grass|Vegetation|Foliage|Density|Distance|Effect|Animation|Resolution|FrameRate|Vsync|Cull|LOD|Detail)'
$sensitive = '(?i)(token|password|secret|auth|session|email|account|userid|deviceid|credential|serverName|serverId)'
$rootPath = "Software\Aniimo"

Add-Out "ANIIMO GRAPHICS PREFERENCE INSPECTOR"
Add-Out ("DATE=" + (Get-Date -Format "yyyy-MM-dd HH:mm:ss"))
Add-Out "READ_ONLY=True"
Add-Out "REGISTRY_MODIFIED=False"
Add-Out "GAME_FILES_MODIFIED=False"
Add-Out "PROCESS_MEMORY_ACCESSED=False"

$baseKey = $null
$rootKey = $null
try {
    $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::CurrentUser,
        [Microsoft.Win32.RegistryView]::Registry64
    )
    $rootKey = $baseKey.OpenSubKey($rootPath,$false)
    if ($null -eq $rootKey) {
        Add-Out "REGISTRY_ROOT_NOT_FOUND"
    } else {
        $queue = New-Object System.Collections.Queue
        $queue.Enqueue([pscustomobject]@{Key=$rootKey;Path=$rootPath;Depth=0})
        $rootKey = $null
        while ($queue.Count -gt 0 -and $script:KeysRead -lt 200) {
            $item = $queue.Dequeue()
            $key = $item.Key
            $path = [string]$item.Path
            $script:KeysRead++
            $valueNames = @($key.GetValueNames())
            foreach ($name in $valueNames) {
                if ($name -match $sensitive) { continue }
                if ($name -notmatch $interesting) { continue }
                try {
                    $kind = $key.GetValueKind($name)
                    $value = $key.GetValue($name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    $display = ""
                    switch ($kind.ToString()) {
                        "DWord" { $display = [string]$value }
                        "QWord" { $display = [string]$value }
                        "String" {
                            $display = [string]$value
                            if ($display.Length -gt 240) { $display = $display.Substring(0,240) + "..." }
                        }
                        "ExpandString" { $display = "[expand string omitted]" }
                        "Binary" { $display = Convert-BinaryToText -Bytes ([byte[]]$value) }
                        "MultiString" { $display = "[multi-string count=" + @($value).Count + "]" }
                        default { $display = "[" + $kind.ToString() + "]" }
                    }
                    Add-Out ("KEY=" + $path)
                    Add-Out ("  NAME=" + $name + " TYPE=" + $kind + " DATA=" + $display)
                    $script:ValuesRead++
                } catch {
                    $script:Errors++
                    Add-Out ("VALUE_READ_ERROR=" + $name)
                }
            }

            if ([int]$item.Depth -lt 5) {
                foreach ($childName in $key.GetSubKeyNames()) {
                    if ($queue.Count -ge 200) { break }
                    try {
                        $child = $key.OpenSubKey($childName,$false)
                        if ($null -ne $child) {
                            $queue.Enqueue([pscustomobject]@{
                                Key=$child
                                Path=($path + "\" + $childName)
                                Depth=([int]$item.Depth + 1)
                            })
                        }
                    } catch {
                        $script:Errors++
                        Add-Out ("SUBKEY_READ_ERROR=" + $childName)
                    }
                }
            }
            try { $key.Dispose() } catch {}
        }
    }
} catch {
    $script:Errors++
    Add-Out ("REGISTRY_ERROR=" + $_.Exception.Message)
} finally {
    if ($null -ne $rootKey) { try { $rootKey.Dispose() } catch {} }
    if ($null -ne $baseKey) { try { $baseKey.Dispose() } catch {} }
}

Add-Out ""
Add-Out "[SUMMARY]"
Add-Out ("REGISTRY_KEYS_READ=" + $script:KeysRead)
Add-Out ("MATCHING_VALUES_READ=" + $script:ValuesRead)
Add-Out ("READ_ERRORS=" + $script:Errors)
Add-Out "NO_SETTINGS_WERE_CHANGED"

$output = $script:Out -join [Environment]::NewLine
Write-Output $output
try {
    $output | & "$env:SystemRoot\System32\clip.exe"
    Write-Host ""
    Write-Host "RESULT_COPIED_TO_CLIPBOARD=True"
} catch {
    Write-Host "CLIPBOARD_COPY_FAILED. Select and copy the output above."
}
