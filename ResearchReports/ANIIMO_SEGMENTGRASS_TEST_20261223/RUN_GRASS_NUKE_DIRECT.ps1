#Requires -Version 5.1
$ErrorActionPreference = "Stop"

# Aniimo procedural-grass test: three shader reflection edits.
# Directly replaces the three live .uab files. Does NOT create backups.
# The Python stage must rebuild and reload-validate every output first.

$GameRoot = "E:\Program Files (x86)\Steam\steamapps\common\Aniimo"
$Python = Join-Path $env:LOCALAPPDATA "Programs\Python\Python311\python.exe"
$RepoBranch = "aniimo-segmentgrass-test-20261223"
$ScriptUrl = "https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research/$RepoBranch/ResearchReports/ANIIMO_SEGMENTGRASS_TEST_20261223/aniimo_segmentgrass_reflection_patch.py"

$Specs = @(
    @{ Name="allshaders_cs_r_0f31810f2733bb60e95915dd855746c0.uab"; Size=763178; Sha="018474cbda8f739078aa1a653b8746f215b365e197266c9d7bb52e75567480bc" },
    @{ Name="allshaders_cs_l_5c1dae35c80aa8e779cddece14c41dd9.uab"; Size=624506; Sha="a4a8946494236540f49d553e53df01aaebb518a9022c5812925d7fd456989283" },
    @{ Name="allshaders_cs_0_50681c9c1ea5fe7f0f5b5d5b16dbbdce.uab"; Size=1140988; Sha="2b6fc663f8b412cd318d0dfd1b247420efacd93ecb9339b0193faa15a1ac3d5a" }
)

$PackageDir = Join-Path $GameRoot "Aniimo_Data\StreamingAssets\cvs\res\uab\win\DefaultPackage"
$TimeTag = Get-Date -Format "yyyyMMdd_HHmmss"
$WorkDir = Join-Path $env:TEMP "Aniimo_Grass_Nuke_$TimeTag"
$StageDir = Join-Path $PackageDir ".grass_nuke_stage_$TimeTag"
$ReportDir = Join-Path ([Environment]::GetFolderPath("Desktop")) "Aniimo_Grass_Nuke_$TimeTag"
$ReportPath = Join-Path $ReportDir "RESULT.txt"
$PatchScript = Join-Path $WorkDir "aniimo_grass_patch.py"
$PythonToUse = $Python
$ReplacementCount = 0

function Write-Report {
    param([string]$Message)
    Add-Content -LiteralPath $ReportPath -Value $Message -Encoding UTF8
    Write-Host $Message
}

function Invoke-ReplaceNoBackup {
    param(
        [Parameter(Mandatory=$true)][string]$ReplacementPath,
        [Parameter(Mandatory=$true)][string]$TargetPath
    )
    # ReplaceFileW accepts a NULL backup path; no backup file is created.
    $ok = [AniimoGrassNativeReplace20261223]::ReplaceFileW(
        $TargetPath,
        $ReplacementPath,
        [IntPtr]::Zero,
        0,
        [IntPtr]::Zero,
        [IntPtr]::Zero
    )
    if (!$ok) {
        $code = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        $nativeError = [System.ComponentModel.Win32Exception]::new($code)
        throw ("ReplaceFileW failed (Win32 {0}): {1}" -f $code,$nativeError.Message)
    }
}

try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Abra o Windows PowerShell 5.1 como Administrador e execute novamente."
    }

    New-Item -ItemType Directory -Force -Path $WorkDir,$StageDir,$ReportDir | Out-Null
    "ANIIMO PROCEDURAL GRASS DIRECT PATCH" | Set-Content -LiteralPath $ReportPath -Encoding UTF8
    Write-Report "DATE=$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    Write-Report "GAME_ROOT=$GameRoot"
    Write-Report "MODE=DIRECT_REPLACE_NO_AUTOMATIC_BACKUP"
    Write-Report "PATCHER_VERSION=2026-12-23-R2-NATIVE-REPLACEFILEW"

    if (!(Test-Path -LiteralPath $Python -PathType Leaf)) {
        throw "Python 3.11 not found at $Python"
    }
    if (!(Test-Path -LiteralPath $PackageDir -PathType Container)) {
        throw "Aniimo DefaultPackage folder not found: $PackageDir"
    }

    $Running = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match "Aniimo" })
    if ($Running.Count -gt 0) {
        throw "Aniimo is running. Close the game completely before replacing shader bundles."
    }

    foreach ($spec in $Specs) {
        $p = Join-Path $PackageDir $spec.Name
        if (!(Test-Path -LiteralPath $p -PathType Leaf)) { throw "Missing bundle: $p" }
        $item = Get-Item -LiteralPath $p
        if ($item.Length -ne $spec.Size) { throw "Bundle size mismatch for $($spec.Name); no files changed." }
        $hash = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($hash -ne $spec.Sha) { throw "Bundle hash mismatch for $($spec.Name); game build differs, no files changed." }
    }
    Write-Report "SOURCE_PREFLIGHT=PASS (3/3 exact size and SHA-256)"

    # Use the native Windows API. Its NULL backup argument means no backup is created.
    if (!("AniimoGrassNativeReplace20261223" -as [type])) {
        $NativeReplaceSource = @'
using System;
using System.Runtime.InteropServices;
public static class AniimoGrassNativeReplace20261223
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool ReplaceFileW(
        string replacedFileName,
        string replacementFileName,
        IntPtr backupFileName,
        uint replaceFlags,
        IntPtr exclude,
        IntPtr reserved
    );
}
'@
        Add-Type -TypeDefinition $NativeReplaceSource -ErrorAction Stop
    }

    # Confirm this E: volume supports direct replacement with no backup before touching game files.
    $probeSource = Join-Path $StageDir "__replace_source.tmp"
    $probeTarget = Join-Path $StageDir "__replace_target.tmp"
    $probeBackup = Join-Path $StageDir "__replace_backup.tmp"
    [System.IO.File]::WriteAllText($probeSource,"NEW")
    [System.IO.File]::WriteAllText($probeTarget,"OLD")
    Invoke-ReplaceNoBackup -ReplacementPath $probeSource -TargetPath $probeTarget
    if ([System.IO.File]::ReadAllText($probeTarget) -ne "NEW" -or
        (Test-Path -LiteralPath $probeSource) -or
        (Test-Path -LiteralPath $probeBackup)) {
        throw "Native replacement preflight failed; live game files were not changed."
    }
    Remove-Item -LiteralPath $probeTarget -Force
    Write-Report "DIRECT_REPLACE_PREFLIGHT=PASS (ReplaceFileW; backup=NULL; no backup created)"

    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri $ScriptUrl -OutFile $PatchScript -UseBasicParsing
    if (!(Test-Path -LiteralPath $PatchScript -PathType Leaf) -or (Get-Item $PatchScript).Length -lt 1000) {
        throw "Could not retrieve the validated patcher from the research repository."
    }

    $UnityPyVersion = & $PythonToUse -c "from importlib.metadata import version; print(version('UnityPy'))" 2>$null
    if ($LASTEXITCODE -ne 0 -or ($UnityPyVersion | Select-Object -First 1) -ne "1.25.4") {
        Write-Report "UNITYPY=Installing pinned UnityPy 1.25.4 in an isolated temporary environment"
        $Venv = Join-Path $WorkDir "venv"
        & $Python -m venv $Venv
        if ($LASTEXITCODE -ne 0) { throw "Could not create temporary Python environment." }
        $PythonToUse = Join-Path $Venv "Scripts\python.exe"
        & $PythonToUse -m pip install --disable-pip-version-check UnityPy==1.25.4
        if ($LASTEXITCODE -ne 0) { throw "UnityPy 1.25.4 installation failed." }
    } else {
        Write-Report "UNITYPY=1.25.4 (already installed)"
    }

    # Stage all three rewritten bundles and reload-validate each staged file.
    & $PythonToUse $PatchScript --prepare --game-root $GameRoot --stage $StageDir *> (Join-Path $WorkDir "python_prepare.log")
    $PyExit = $LASTEXITCODE
    Get-Content -LiteralPath (Join-Path $WorkDir "python_prepare.log") | ForEach-Object { Write-Report $_ }
    if ($PyExit -ne 0) { throw "Python patch preparation failed (exit $PyExit). No live bundle was replaced." }

    $PreparedReport = Join-Path $StageDir "PREPARE_REPORT.json"
    if (!(Test-Path -LiteralPath $PreparedReport -PathType Leaf)) { throw "Missing preparation report." }
    $Prepared = Get-Content -LiteralPath $PreparedReport -Raw | ConvertFrom-Json
    if ($Prepared.bundles.Count -ne 3 -or !$Prepared.all_reload_validations_pass) {
        throw "Not all three bundles passed reload verification. No live bundle was replaced."
    }

    # Verify all staged files and re-check all live originals BEFORE replacing any.
    foreach ($spec in $Specs) {
        $target = Join-Path $PackageDir $spec.Name
        $staged = Join-Path $StageDir $spec.Name
        if (!(Test-Path -LiteralPath $staged -PathType Leaf)) { throw "Staged file missing: $($spec.Name)" }
        if ((Get-Item -LiteralPath $staged).Length -gt 100000000) { throw "Staged file exceeds 100 MB." }
        $currentHash = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($currentHash -ne $spec.Sha) { throw "Live bundle changed after preflight: $($spec.Name)" }
        $expected = ($Prepared.bundles | Where-Object { $_.file -eq $spec.Name }).patched_sha256
        $stagedHash = (Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash.ToLowerInvariant()
        if (!$expected -or $stagedHash -ne $expected.ToLowerInvariant()) {
            throw "Staged output hash mismatch: $($spec.Name)"
        }
    }
    Write-Report "STAGED_OUTPUTS=PASS (3/3 rebuilt, reopened and hash-checked)"
    Write-Report "BEGIN_DIRECT_REPLACEMENT=TRUE"
    $InstallStarted = $true

    # Replace directly on the same volume with ReplaceFileW and a NULL backup path.
    foreach ($spec in $Specs) {
        $target = Join-Path $PackageDir $spec.Name
        $staged = Join-Path $StageDir $spec.Name
        Invoke-ReplaceNoBackup -ReplacementPath $staged -TargetPath $target
        $ReplacementCount++
        $newHash = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant()
        $expected = ($Prepared.bundles | Where-Object { $_.file -eq $spec.Name }).patched_sha256.ToLowerInvariant()
        if ($newHash -ne $expected) { throw "Post-replacement hash mismatch: $($spec.Name)" }
        Write-Report "REPLACED=$($spec.Name) SHA256=$newHash"
    }

    Write-Report "INSTALLATION=PASS"
    Write-Report "BUNDLES_REPLACED=3"
    Write-Report "AUTOMATIC_BACKUP_CREATED=FALSE"
    Write-Report "TEST_SCOPE=SegmentGrass + VegetationCull density + voxel grass particles"
    Write-Report "EXPECTED_VISUAL_EFFECT=Strong procedural grass/vegetation reduction; not guaranteed to remove static mesh/decorative grass."
    Write-Report "RUNTIME_EFFECT=Only confirmed by launching the game and inspecting the same area."
    Write-Report "ANTI_CHEAT_WARNING=Modified client bundles may be rejected by game integrity checks. Do not attempt to bypass anti-cheat; avoid competitive/online play with modified files."

    Remove-Item -LiteralPath $StageDir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
}
catch {
    $msg = "ERROR=$($_.Exception.Message)"
    try { Write-Report $msg; Write-Report ("ERROR_TYPE=" + $_.Exception.GetType().FullName); if ($_.InvocationInfo -and $_.InvocationInfo.PositionMessage) { Write-Report ("ERROR_LOCATION=" + $_.InvocationInfo.PositionMessage.Trim()) } } catch { Write-Host $msg }
    if ($ReplacementCount -gt 0) {
        try { Write-Report "WARNING=PARTIAL_REPLACEMENT_COUNT=$ReplacementCount of $($Specs.Count). Do not launch the game; verify/restore files before proceeding." } catch {}
        try { Write-Report "STAGING_RETAINED=$StageDir" } catch {}
    } else {
        try { Write-Report "LIVE_GAME_FILES_REPLACED=FALSE" } catch {}
        Remove-Item -LiteralPath $StageDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    try { Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction SilentlyContinue } catch {}
}

Write-Host ""
Write-Host "RESULT FILE: $ReportPath"
try {
    Get-Content -LiteralPath $ReportPath -Raw | & "$env:WINDIR\System32\clip.exe"
    Write-Host "RESULT_COPIED_TO_CLIPBOARD=True"
} catch {
    Write-Host "RESULT_COPIED_TO_CLIPBOARD=False"
}
Write-Host "Close this window only after reviewing the result."
