$ErrorActionPreference = 'Stop'
$GameRoot = 'E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$BundleRoot = Join-Path $GameRoot 'Aniimo_Data\StreamingAssets\cvs\res\uab\win\DefaultPackage'
$RepoUrl = 'https://github.com/voidboys322-debug/Aniimo-Research.git'
$SourceBranch = 'aniimo-grass-density-testcopy-20261228'
$RawBase = 'https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research/' + $SourceBranch
$FolderRel = 'ResearchReports/ANIIMO_GRASS_DENSITY_TESTCOPY_20261228'
$PatcherRel = $FolderRel + '/patch_odin_grass_density_copy.py'
$TracerRel = 'ResearchReports/ANIIMO_ODIN_DENSITY_OFFSETS_20261228/trace_odin_density_offsets.py'
$DecoderRel = 'ResearchReports/ANIIMO_ODIN_VEGETATION_PROTO_DECODE_20261228/decode_vegetation_prototypes.py'
$Work = Join-Path $env:TEMP 'ANIIMO_GRASS_DENSITY_TESTCOPY_20261228'
$RunTag = Get-Date -Format 'yyyyMMdd_HHmmss_fff'
$Out = Join-Path $Work ('OUTPUT_' + $RunTag)
$GitWork = Join-Path $env:TEMP ('ANIIMO_GRASS_DENSITY_TESTCOPY_REPO_' + $RunTag)
$PublishBranch = 'aniimo-grass-density-testcopy-run-' + $RunTag
$RepoOut = Join-Path $GitWork ($FolderRel.Replace('/','\') + '\RESULTS_' + $RunTag)
$Report = Join-Path $Work ('RUN_RESULT_' + $RunTag + '.txt')

function Write-Result([string]$Message) {
    Add-Content -LiteralPath $Report -Value $Message -Encoding UTF8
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

New-Item -ItemType Directory -Force -Path $Work | Out-Null
New-Item -ItemType Directory -Force -Path $Out | Out-Null
Write-Result ('DATE=' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Write-Result 'MODE=PATCH_TEST_COPIES_ONLY'
Write-Result 'GAME_FILES_MODIFIED=FALSE'
Write-Result 'ORIGINAL_BUNDLE_MODIFIED=FALSE'
Write-Result 'AUTOMATIC_BACKUP_CREATED=FALSE'
Write-Result 'LEGACY_GITHUBUPLOAD_TOUCHED=FALSE'
Write-Result 'FULL_14336_BUNDLE_SCAN=FALSE'
Write-Result ('GAME_ROOT=' + $GameRoot)
Write-Result ('BUNDLE_ROOT=' + $BundleRoot)
Write-Result ('OUTPUT=' + $Out)
if (!(Test-Path -LiteralPath $BundleRoot -PathType Container)) { throw 'BUNDLE_ROOT_NOT_FOUND' }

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
Write-Result 'UNITYPY_EXPECTED=1.25.4'

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$Patcher = Join-Path $Work 'patch_odin_grass_density_copy.py'
$Tracer = Join-Path $Work 'trace_odin_density_offsets.py'
$Decoder = Join-Path $Work 'decode_vegetation_prototypes.py'
Invoke-WebRequest -UseBasicParsing -Uri ($RawBase + '/' + $PatcherRel) -OutFile $Patcher
Invoke-WebRequest -UseBasicParsing -Uri ($RawBase + '/' + $TracerRel) -OutFile $Tracer
Invoke-WebRequest -UseBasicParsing -Uri ($RawBase + '/' + $DecoderRel) -OutFile $Decoder
foreach ($required in @($Patcher,$Tracer,$Decoder)) {
    if (!(Test-Path -LiteralPath $required -PathType Leaf)) { throw ('REQUIRED_SCRIPT_DOWNLOAD_FAILED=' + $required) }
}
Write-Result ('PATCHER_BYTES=' + (Get-Item -LiteralPath $Patcher).Length)
Write-Result ('TRACER_BYTES=' + (Get-Item -LiteralPath $Tracer).Length)
Write-Result ('DECODER_BYTES=' + (Get-Item -LiteralPath $Decoder).Length)

if ($Python -eq 'py') {
    & py -3.11 $Patcher --self-test
} else {
    & $Python $Patcher --self-test
}
$selfExit = $LASTEXITCODE
Write-Result ('SELF_TEST_EXIT_CODE=' + $selfExit)
if ($selfExit -ne 0) { throw 'GRASS_DENSITY_PATCH_SELF_TEST_FAILED' }

if ($Python -eq 'py') {
    & py -3.11 $Patcher --root $BundleRoot --out-dir $Out
} else {
    & $Python $Patcher --root $BundleRoot --out-dir $Out
}
$patchExit = $LASTEXITCODE
Write-Result ('PATCH_COPY_EXIT_CODE=' + $patchExit)
if ($patchExit -ne 0) { throw ('GRASS_DENSITY_TEST_COPY_FAILED_EXIT=' + $patchExit) }

$AllFiles = Get-ChildItem -LiteralPath $Out -File -Recurse
$TooLarge = $AllFiles | Where-Object { $_.Length -gt 100000000 }
if ($TooLarge) { throw 'OUTPUT_FILE_OVER_100MB' }
$TestCopies = @($AllFiles | Where-Object { $_.Extension -eq '.uab' })
$PublishFiles = @($AllFiles | Where-Object { $_.Extension -in @('.txt','.csv','.json') })
Write-Result ('TEST_COPY_FILES=' + $TestCopies.Count)
Write-Result ('REPORT_FILES=' + $PublishFiles.Count)
Write-Result ('OUTPUT_TOTAL_MB=' + [math]::Round((($AllFiles | Measure-Object Length -Sum).Sum / 1MB),2))
if ($TestCopies.Count -ne 2 -or $PublishFiles.Count -ne 3) { throw 'EXPECTED_TWO_TEST_COPIES_AND_THREE_REPORTS' }
foreach ($copy in $TestCopies) {
    Write-Result ('TEST_COPY=' + $copy.FullName)
    Write-Result ('TEST_COPY_BYTES=' + $copy.Length)
}
$ReportSummary = Join-Path $Out '00_GRASS_DENSITY_TESTCOPY_REPORT.txt'
if (!(Test-Path -LiteralPath $ReportSummary -PathType Leaf)) { throw 'TEST_COPY_REPORT_MISSING' }
$SummaryText = Get-Content -LiteralPath $ReportSummary -Raw
if ($SummaryText -notmatch 'ORIGINAL_UNCHANGED=True' -or $SummaryText -notmatch 'DENSITY_CURVES_PRESERVED=True' -or $SummaryText -notmatch 'NON_TARGET_ODIN_FIELDS_UNCHANGED=True') {
    throw 'TEST_COPY_VALIDATION_MARKERS_MISSING'
}

Invoke-Git @('clone','--depth','1','--filter=blob:none','--sparse','--single-branch','--branch',$SourceBranch,$RepoUrl,$GitWork) 'ISOLATED_SHALLOW_CLONE_FAILED'
Invoke-Git @('-C',$GitWork,'config','core.longpaths','true') 'GIT_LONGPATHS_CONFIG_FAILED'
Invoke-Git @('-C',$GitWork,'sparse-checkout','set','--cone',$FolderRel) 'GIT_SPARSE_CHECKOUT_FAILED'
Invoke-Git @('-C',$GitWork,'config','user.name','voidboys322-debug') 'GIT_USER_NAME_CONFIG_FAILED'
Invoke-Git @('-C',$GitWork,'config','user.email','voidboys322@gmail.com') 'GIT_USER_EMAIL_CONFIG_FAILED'
New-Item -ItemType Directory -Force -Path $RepoOut | Out-Null
foreach ($file in $PublishFiles) {
    Copy-Item -LiteralPath $file.FullName -Destination $RepoOut -Force
}
$RepoFiles = Get-ChildItem -LiteralPath $RepoOut -File -Recurse
if ($RepoFiles.Count -ne $PublishFiles.Count) { throw 'PUBLISHED_REPORT_COUNT_MISMATCH' }
Invoke-Git @('-C',$GitWork,'add',$FolderRel) 'GIT_ADD_FAILED'
& git -C $GitWork commit -m 'Publish isolated grass density test-copy report'
if ($LASTEXITCODE -ne 0) { throw 'GIT_COMMIT_FAILED' }
$LocalCommit = (& git -C $GitWork rev-parse HEAD).Trim()
$Dirty = @(& git -C $GitWork status --porcelain)
if ($Dirty.Count -ne 0) { throw 'WORKTREE_NOT_CLEAN_AFTER_COMMIT' }
& git -C $GitWork push origin ('HEAD:refs/heads/' + $PublishBranch)
if ($LASTEXITCODE -ne 0) { throw 'GIT_PUSH_FAILED' }
$RemoteLine = & git -C $GitWork ls-remote origin ('refs/heads/' + $PublishBranch)
if ($LASTEXITCODE -ne 0) { throw 'GIT_LS_REMOTE_FAILED' }
$RemoteCommit = ($RemoteLine -split '\s+')[0]
Write-Result ('PUBLISH_BRANCH=' + $PublishBranch)
Write-Result ('LOCAL_COMMIT=' + $LocalCommit)
Write-Result ('REMOTE_COMMIT=' + $RemoteCommit)
Write-Result ('HASH_MATCH=' + ($LocalCommit -eq $RemoteCommit))
if ($LocalCommit -ne $RemoteCommit) { throw 'REMOTE_COMMIT_MISMATCH' }

$ReadbackRoot = Join-Path $Work ('READBACK_' + $RunTag)
New-Item -ItemType Directory -Force -Path $ReadbackRoot | Out-Null
$ReadbackMatches = 0
foreach ($file in $PublishFiles) {
    $readback = Join-Path $ReadbackRoot $file.Name
    $rawUrl = 'https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research/' + $LocalCommit + '/' + $FolderRel + '/RESULTS_' + $RunTag + '/' + $file.Name
    Invoke-WebRequest -UseBasicParsing -Uri $rawUrl -OutFile $readback
    if ((Normalize-Text $file.FullName) -cne (Normalize-Text $readback)) {
        throw ('PUBLISHED_FILE_READBACK_MISMATCH=' + $file.Name)
    }
    $ReadbackMatches++
}
Write-Result ('READBACK_FILES_VERIFIED=' + $ReadbackMatches)
Write-Result ('READBACK_COMPLETE=' + ($ReadbackMatches -eq $PublishFiles.Count))
if ($ReadbackMatches -ne $PublishFiles.Count) { throw 'READBACK_COUNT_MISMATCH' }

$ReportUrl = 'https://github.com/voidboys322-debug/Aniimo-Research/tree/' + $LocalCommit + '/' + $FolderRel + '/RESULTS_' + $RunTag
Write-Result ('REPORT_URL=' + $ReportUrl)
Write-Result 'TEST_COPY_BUILD=COMPLETE'
Write-Result 'GAME_FILES_MODIFIED=FALSE'
Write-Result 'ORIGINAL_BUNDLE_MODIFIED=FALSE'
Write-Result 'PUBLISH_COMPLETE=TRUE'
try { Get-Content -LiteralPath $Report | Set-Clipboard } catch { try { Get-Content -LiteralPath $Report | & clip.exe } catch {} }
