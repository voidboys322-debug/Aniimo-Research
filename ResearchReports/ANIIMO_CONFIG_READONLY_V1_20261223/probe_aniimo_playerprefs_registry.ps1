# Aniimo PlayerPrefs registry probe - READ ONLY
# Windows PowerShell 5.1. Reads HKCU\Software\Aniimo with explicit .NET Registry APIs.
# No registry writes, game-file edits, cache operations, or process-memory access.

$ErrorActionPreference = "Continue"
$script:Lines = New-Object System.Collections.Generic.List[string]
$script:KeyCount = 0
$script:ValueCount = 0
$script:ErrorCount = 0

function Add-Line {
    param([string]$Text)
    [void]$script:Lines.Add($Text)
}

function Format-SafeRegistryValue {
    param([string]$Name,$Value,[Microsoft.Win32.RegistryValueKind]$Kind)

    if ($Name -match '(?i)token|password|secret|auth|session|email|account|userid|deviceid|credential') {
        return "[REDACTED: sensitive-looking value name]"
    }
    if ($null -eq $Value) { return "<null>" }

    switch ($Kind.ToString()) {
        "DWord" { return [string]$Value }
        "QWord" { return [string]$Value }
        "String" {
            $s = [string]$Value
            if ($s -match '(?i)token|password|secret|authorization|session|email|account|userid|deviceid|credential') {
                return "[REDACTED: sensitive-looking string]"
            }
            if ($s.Length -gt 180) { return "[string length=" + $s.Length + "]" }
            return $s
        }
        "ExpandString" {
            $s = [string]$Value
            if ($s -match '(?i)token|password|secret|authorization|session|email|account|userid|deviceid|credential') {
                return "[REDACTED: sensitive-looking string]"
            }
            if ($s.Length -gt 180) { return "[expand-string length=" + $s.Length + "]" }
            return $s
        }
        "MultiString" {
            $a = @($Value)
            return "[multi-string count=" + $a.Count + "]"
        }
        "Binary" {
            $bytes = [byte[]]$Value
            if ($bytes.Length -eq 0) { return "binary[0]" }
            $n = [Math]::Min($bytes.Length - 1, 23)
            return ("binary[" + $bytes.Length + "] prefix=" + [BitConverter]::ToString($bytes[0..$n]))
        }
        default { return "[" + $Kind.ToString() + "]" }
    }
}

function Read-RegistryView {
    param(
        [Microsoft.Win32.RegistryView]$View,
        [string]$ViewLabel
    )

    Add-Line ""
    Add-Line ("[REGISTRY_VIEW_" + $ViewLabel + "]")
    $baseKey = $null
    $rootKey = $null
    $queue = New-Object System.Collections.Queue
    $visited = 0

    try {
        $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
            [Microsoft.Win32.RegistryHive]::CurrentUser,
            $View
        )
        $rootKey = $baseKey.OpenSubKey("Software\Aniimo",$false)
        if ($null -eq $rootKey) {
            Add-Line "HKCU\Software\Aniimo NOT_FOUND_IN_THIS_VIEW"
            return
        }

        $queue.Enqueue([pscustomobject]@{
            Key = $rootKey
            RelativePath = "Software\Aniimo"
            Depth = 0
        })

        while ($queue.Count -gt 0 -and $visited -lt 100) {
            $item = $queue.Dequeue()
            $key = $item.Key
            $path = [string]$item.RelativePath
            $visited++
            $script:KeyCount++
            Add-Line ("KEY=" + $path)

            try {
                foreach ($valueName in $key.GetValueNames()) {
                    if ($script:ValueCount -ge 250) { break }
                    try {
                        $kind = $key.GetValueKind($valueName)
                        $value = $key.GetValue(
                            $valueName,
                            $null,
                            [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
                        )
                        $safe = Format-SafeRegistryValue -Name $valueName -Value $value -Kind $kind
                        $displayName = $valueName
                        if ($displayName.Length -gt 120) {
                            $displayName = $displayName.Substring(0,120) + "..."
                        }
                        Add-Line ("  VALUE_NAME=" + $displayName + " TYPE=" + $kind + " DATA=" + $safe)
                        $script:ValueCount++
                    } catch {
                        $script:ErrorCount++
                        Add-Line ("  VALUE_READ_ERROR=" + $valueName)
                    }
                }

                if ([int]$item.Depth -lt 5) {
                    foreach ($childName in $key.GetSubKeyNames()) {
                        if ($queue.Count -ge 100) { break }
                        $child = $null
                        try {
                            $child = $key.OpenSubKey($childName,$false)
                            if ($null -ne $child) {
                                $queue.Enqueue([pscustomobject]@{
                                    Key = $child
                                    RelativePath = ($path + "\" + $childName)
                                    Depth = ([int]$item.Depth + 1)
                                })
                            }
                        } catch {
                            $script:ErrorCount++
                            Add-Line ("  SUBKEY_OPEN_ERROR=" + $childName)
                        }
                    }
                }
            } catch {
                $script:ErrorCount++
                Add-Line ("KEY_READ_ERROR=" + $path + " MESSAGE=" + $_.Exception.Message)
            }

            try { $key.Dispose() } catch {}
        }
    } catch {
        $script:ErrorCount++
        Add-Line ("REGISTRY_VIEW_ERROR=" + $ViewLabel + " MESSAGE=" + $_.Exception.Message)
    } finally {
        if ($null -ne $rootKey) {
            try { $rootKey.Dispose() } catch {}
        }
        if ($null -ne $baseKey) {
            try { $baseKey.Dispose() } catch {}
        }
    }
}

Add-Line "ANIIMO PLAYERPREFS REGISTRY PROBE"
Add-Line ("DATE=" + (Get-Date -Format "yyyy-MM-dd HH:mm:ss"))
Add-Line "READ_ONLY=True"
Add-Line "REGISTRY_MODIFIED=False"
Add-Line "GAME_FILES_MODIFIED=False"
Add-Line "PROCESS_MEMORY_ACCESSED=False"

Read-RegistryView -View ([Microsoft.Win32.RegistryView]::Registry64) -ViewLabel "64"
Read-RegistryView -View ([Microsoft.Win32.RegistryView]::Registry32) -ViewLabel "32"

Add-Line ""
Add-Line "[SUMMARY]"
Add-Line ("REGISTRY_KEYS_READ=" + $script:KeyCount)
Add-Line ("REGISTRY_VALUES_READ=" + $script:ValueCount)
Add-Line ("READ_ERRORS=" + $script:ErrorCount)
Add-Line "NO_SETTINGS_WERE_CHANGED"

$output = $script:Lines -join [Environment]::NewLine
Write-Output $output
try {
    $output | & "$env:SystemRoot\System32\clip.exe"
    Write-Host ""
    Write-Host "RESULT_COPIED_TO_CLIPBOARD=True"
} catch {
    Write-Host "CLIPBOARD_COPY_FAILED. Select and copy the output above."
}
