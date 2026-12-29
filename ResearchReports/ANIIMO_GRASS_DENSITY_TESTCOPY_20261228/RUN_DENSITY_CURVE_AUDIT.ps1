$ErrorActionPreference = 'Stop'
$GameRoot = 'E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$BundleRoot = Join-Path $GameRoot 'Aniimo_Data\StreamingAssets\cvs\res\uab\win\DefaultPackage'
$RepoUrl = 'https://github.com/voidboys322-debug/Aniimo-Research.git'
$SourceBranch = 'aniimo-grass-density-testcopy-20261228'
$RawBase = 'https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research/' + $SourceBranch
$FolderRel = 'ResearchReports/ANIIMO_GRASS_DENSITY_TESTCOPY_20261228'
$Work = Join-Path $env:TEMP 'ANIIMO_GRASS_DENSITY_TESTCOPY_20261228'
$RunTag = Get-Date -Format 'yyyyMMdd_HHmmss_fff'
$GitWork = Join-Path $env:TEMP ('ANIIMO_DENSITY_CURVE_AUDIT_REPO_' + $RunTag)
$Out = Join-Path $Work ('CURVE_AUDIT_' + $RunTag)
$RepoOut = Join-Path $GitWork ($FolderRel.Replace('/','\') + '\CURVE_AUDIT_' + $RunTag)
$RunLog = Join-Path $Work ('CURVE_AUDIT_RUN_' + $RunTag + '.txt')
$TargetBundle = 'ar_rexp_entlv_bw_countryoftime_ass_0_c1f9363ad9cab52fb3fbe32eb6ac1974.uab'

function Write-Result([string]$Message) {
    Add-Content -LiteralPath $RunLog -Value $Message -Encoding UTF8
    Write-Host $Message
}
function Invoke-Git([string[]]$GitArgs, [string]$Failure) {
    & git @GitArgs
    if ($LASTEXITCODE -ne 0) { throw $Failure }
}
function Normalize-Text([string]$Path) {
    $Text = [System.IO.File]::ReadAllText($Path)
    return $Text.Replace(([string][char]13+[string][char]10),[string][char]10).Replace([string][char]13,[string][char]10)
}

New-Item -ItemType Directory -Force -Path $Work,$Out | Out-Null
Write-Result ('DATE=' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Write-Result 'MODE=READ_ONLY_DENSITY_CURVE_AUDIT'
Write-Result 'GAME_PROCESS_ACCESSED=FALSE'
Write-Result 'GAME_FILES_MODIFIED=FALSE'
Write-Result 'INPUT_BUNDLES_MODIFIED=FALSE'
Write-Result 'NO_BUNDLE_REPLACEMENT=TRUE'
Write-Result 'NO_INJECTION_OR_MEMORY_ACCESS=TRUE'
Write-Result 'FULL_PACKAGE_SCAN=FALSE'
Write-Result ('BUNDLE_ROOT=' + $BundleRoot)
if (!(Test-Path -LiteralPath $BundleRoot -PathType Container)) { throw 'BUNDLE_ROOT_NOT_FOUND' }

$OutputDirs = @(Get-ChildItem -LiteralPath $Work -Directory -Filter 'OUTPUT_*' | Sort-Object Name -Descending)
$ChosenOutput = $null
foreach ($dir in $OutputDirs) {
    $copy025 = Join-Path $dir.FullName 'ANIIMO_BW_COUNTRY_GRASS_DENSITY_025_TESTCOPY.uab'
    $copy010 = Join-Path $dir.FullName 'ANIIMO_BW_COUNTRY_GRASS_DENSITY_010_TESTCOPY.uab'
    if ((Test-Path -LiteralPath $copy025 -PathType Leaf) -and (Test-Path -LiteralPath $copy010 -PathType Leaf)) {
        $ChosenOutput = $dir.FullName
        break
    }
}
if (!$ChosenOutput) { throw 'VALIDATED_TEST_COPY_PAIR_NOT_FOUND_IN_TEMP' }
$Source = Join-Path $BundleRoot $TargetBundle
$Copy025 = Join-Path $ChosenOutput 'ANIIMO_BW_COUNTRY_GRASS_DENSITY_025_TESTCOPY.uab'
$Copy010 = Join-Path $ChosenOutput 'ANIIMO_BW_COUNTRY_GRASS_DENSITY_010_TESTCOPY.uab'
foreach ($file in @($Source,$Copy025,$Copy010)) {
    if (!(Test-Path -LiteralPath $file -PathType Leaf)) { throw ('INPUT_FILE_NOT_FOUND=' + $file) }
    if ((Get-Item -LiteralPath $file).Length -gt 100000000) { throw ('INPUT_OVER_100MB=' + $file) }
}
Write-Result ('TEST_COPY_SOURCE_FOLDER=' + $ChosenOutput)
Write-Result ('SOURCE_BUNDLE=' + $Source)
Write-Result ('COPY_025=' + $Copy025)
Write-Result ('COPY_010=' + $Copy010)

$PythonCandidates = @(
    (Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'),
    'py.exe'
)
$Python = $null
foreach ($candidate in $PythonCandidates) {
    if ($candidate -eq 'py.exe') {
        & py -3.11 -c "import UnityPy; print(UnityPy.__version__)" 2>$null
        if ($LASTEXITCODE -eq 0) { $Python = 'py'; break }
    } elseif (Test-Path -LiteralPath $candidate -PathType Leaf) {
        & $candidate -c "import UnityPy; print(UnityPy.__version__)" 2>$null
        if ($LASTEXITCODE -eq 0) { $Python = $candidate; break }
    }
}
if (!$Python) { throw 'PYTHON311_WITH_UNITYPY_NOT_FOUND' }
Write-Result ('PYTHON=' + $Python)
if ($Python -eq 'py') {
    $Version = & py -3.11 -c "import UnityPy; print(UnityPy.__version__)"
} else {
    $Version = & $Python -c "import UnityPy; print(UnityPy.__version__)"
}
Write-Result ('UNITYPY_VERSION=' + ($Version -join ' '))

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$FilesToDownload = @(
    @{ Rel = "$FolderRel/inspect_density_curve_semantics.py"; Name = 'inspect_density_curve_semantics.py' },
    @{ Rel = "$FolderRel/patch_odin_grass_density_copy.py"; Name = 'patch_odin_grass_density_copy.py' },
    @{ Rel = 'ResearchReports/ANIIMO_ODIN_DENSITY_OFFSETS_20261228/trace_odin_density_offsets.py'; Name = 'trace_odin_density_offsets.py' },
    @{ Rel = 'ResearchReports/ANIIMO_ODIN_VEGETATION_PROTO_DECODE_20261228/decode_vegetation_prototypes.py'; Name = 'decode_vegetation_prototypes.py' }
)
foreach ($item in $FilesToDownload) {
    Invoke-WebRequest -UseBasicParsing -Uri ($RawBase + '/' + $item.Rel) -OutFile (Join-Path $Work $item.Name)
}
$AuditScript = Join-Path $Work 'inspect_density_curve_semantics.py'
if ($Python -eq 'py') {
    & py -3.11 $AuditScript --self-test
} else {
    & $Python $AuditScript --self-test
}
if ($LASTEXITCODE -ne 0) { throw 'DENSITY_CURVE_AUDIT_SELF_TEST_FAILED' }
Write-Result 'DENSITY_CURVE_AUDIT_SELF_TEST=PASS'

if ($Python -eq 'py') {
    & py -3.11 $AuditScript --source $Source --copy025 $Copy025 --copy010 $Copy010 --out-dir $Out
} else {
    & $Python $AuditScript --source $Source --copy025 $Copy025 --copy010 $Copy010 --out-dir $Out
}
$AuditExit = $LASTEXITCODE
Write-Result ('AUDIT_EXIT_CODE=' + $AuditExit)
if ($AuditExit -ne 0) { throw ('DENSITY_CURVE_AUDIT_FAILED=' + $AuditExit) }

$AllFiles = Get-ChildItem -LiteralPath $Out -File -Recurse
$TooLarge = $AllFiles | Where-Object { $_.Length -gt 100000000 }
if ($TooLarge) { throw 'OUTPUT_FILE_OVER_100MB' }
$PublishFiles = @($AllFiles | Where-Object { $_.Extension -in @('.txt','.json','.csv') })
if ($PublishFiles.Count -ne 3) { throw 'EXPECTED_THREE_CURVE_AUDIT_REPORTS' }
Write-Result ('REPORT_FILES=' + $PublishFiles.Count)
foreach ($file in $PublishFiles) { Write-Result ('REPORT=' + $file.FullName + ' BYTES=' + $file.Length) }

Invoke-Git @('clone','--depth','1','--filter=blob:none','--sparse','--single-branch','--branch',$SourceBranch,$RepoUrl,$GitWork) 'ISOLATED_SHALLOW_CLONE_FAILED'
Invoke-Git @('-C',$GitWork,'config','core.longpaths','true') 'GIT_LONGPATHS_CONFIG_FAILED'
Invoke-Git @('-C',$GitWork,'sparse-checkout','set','--cone',$FolderRel) 'GIT_SPARSE_CHECKOUT_FAILED'
Invoke-Git @('-C',$GitWork,'config','user.name','voidboys322-debug') 'GIT_USER_NAME_CONFIG_FAILED'
Invoke-Git @('-C',$GitWork,'config','user.email','voidboys322@gmail.com') 'GIT_USER_EMAIL_CONFIG_FAILED'
New-Item -ItemType Directory -Force -Path $RepoOut | Out-Null
foreach ($file in $PublishFiles) { Copy-Item -LiteralPath $file.FullName -Destination $RepoOut -Force }
Invoke-Git @('-C',$GitWork,'add',$FolderRel) 'GIT_ADD_FAILED'
& git -C $GitWork commit -m 'Publish offline grass density curve audit'
if ($LASTEXITCODE -ne 0) { throw 'GIT_COMMIT_FAILED' }
$LocalCommit = (& git -C $GitWork rev-parse HEAD).Trim()
$Dirty = @(& git -C $GitWork status --porcelain)
if ($Dirty.Count -ne 0) { throw 'WORKTREE_NOT_CLEAN_AFTER_COMMIT' }
& git -C $GitWork push origin ('HEAD:refs/heads/curve-audit-' + $RunTag)
if ($LASTEXITCODE -ne 0) { throw 'GIT_PUSH_FAILED' }
$RemoteLine = & git -C $GitWork ls-remote origin ('refs/heads/curve-audit-' + $RunTag)
if ($LASTEXITCODE -ne 0) { throw 'GIT_LS_REMOTE_FAILED' }
$RemoteCommit = ($RemoteLine -split '\s+')[0]
Write-Result ('PUBLISH_BRANCH=curve-audit-' + $RunTag)
Write-Result ('LOCAL_COMMIT=' + $LocalCommit)
Write-Result ('REMOTE_COMMIT=' + $RemoteCommit)
Write-Result ('HASH_MATCH=' + ($LocalCommit -eq $RemoteCommit))
if ($LocalCommit -ne $RemoteCommit) { throw 'REMOTE_COMMIT_MISMATCH' }

$ReadbackRoot = Join-Path $Work ('CURVE_READBACK_' + $RunTag)
New-Item -ItemType Directory -Force -Path $ReadbackRoot | Out-Null
$ReadbackMatches = 0
foreach ($file in $PublishFiles) {
    $readback = Join-Path $ReadbackRoot $file.Name
    $rawUrl = 'https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research/' + $LocalCommit + '/' + $FolderRel + '/CURVE_AUDIT_' + $RunTag + '/' + $file.Name
    Invoke-WebRequest -UseBasicParsing -Uri $rawUrl -OutFile $readback
    if ((Normalize-Text $file.FullName) -cne (Normalize-Text $readback)) {
        throw ('PUBLISHED_FILE_READBACK_MISMATCH=' + $file.Name)
    }
    $ReadbackMatches++
}
Write-Result ('READBACK_FILES_VERIFIED=' + $ReadbackMatches)
Write-Result ('READBACK_COMPLETE=' + ($ReadbackMatches -eq $PublishFiles.Count))
if ($ReadbackMatches -ne $PublishFiles.Count) { throw 'READBACK_COUNT_MISMATCH' }

$ReportUrl = 'https://github.com/voidboys322-debug/Aniimo-Research/tree/' + $LocalCommit + '/' + $FolderRel + '/CURVE_AUDIT_' + $RunTag
Write-Result ('REPORT_URL=' + $ReportUrl)
Write-Result 'CURVE_AUDIT=COMPLETE'
Write-Result 'GAME_FILES_MODIFIED=FALSE'
Write-Result 'INPUT_BUNDLES_MODIFIED=FALSE'
Write-Result 'PUBLISH_COMPLETE=TRUE'
try { Get-Content -LiteralPath $RunLog | Set-Clipboard } catch { try { Get-Content -LiteralPath $RunLog | & clip.exe } catch {} }
