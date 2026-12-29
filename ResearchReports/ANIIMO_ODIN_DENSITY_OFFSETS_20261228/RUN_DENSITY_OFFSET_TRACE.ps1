$ErrorActionPreference = 'Stop'
$GameRoot = 'E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$BundleRoot = Join-Path $GameRoot 'Aniimo_Data\StreamingAssets\cvs\res\uab\win\DefaultPackage'
$RepoUrl = 'https://github.com/voidboys322-debug/Aniimo-Research.git'
$SourceBranch = 'aniimo-odin-density-offset-trace-20261228'
$RawBase = 'https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research/' + $SourceBranch
$FolderRel = 'ResearchReports/ANIIMO_ODIN_DENSITY_OFFSETS_20261228'
$TracerRel = $FolderRel + '/trace_odin_density_offsets.py'
$DecoderRel = 'ResearchReports/ANIIMO_ODIN_VEGETATION_PROTO_DECODE_20261228/decode_vegetation_prototypes.py'
$Work = Join-Path $env:TEMP 'ANIIMO_ODIN_DENSITY_OFFSETS_20261228'
$RunTag = Get-Date -Format 'yyyyMMdd_HHmmss_fff'
$Out = Join-Path $Work ('OUTPUT_' + $RunTag)
$GitWork = Join-Path $env:TEMP ('ANIIMO_DENSITY_OFFSET_REPO_' + $RunTag)
$PublishBranch = 'aniimo-density-offset-run-' + $RunTag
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
Write-Result 'MODE=READ_ONLY_ODIN_DENSITY_BYTE_OFFSET_TRACE'
Write-Result 'GAME_FILES_MODIFIED=FALSE'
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
$Tracer = Join-Path $Work 'trace_odin_density_offsets.py'
$Decoder = Join-Path $Work 'decode_vegetation_prototypes.py'
Invoke-WebRequest -UseBasicParsing -Uri ($RawBase + '/' + $TracerRel) -OutFile $Tracer
Invoke-WebRequest -UseBasicParsing -Uri ($RawBase + '/' + $DecoderRel) -OutFile $Decoder
if (!(Test-Path -LiteralPath $Tracer -PathType Leaf) -or !(Test-Path -LiteralPath $Decoder -PathType Leaf)) {
    throw 'REQUIRED_PYTHON_SCRIPT_DOWNLOAD_FAILED'
}
Write-Result ('TRACER_BYTES=' + (Get-Item -LiteralPath $Tracer).Length)
Write-Result ('DECODER_BYTES=' + (Get-Item -LiteralPath $Decoder).Length)

if ($Python -eq 'py') {
    & py -3.11 $Tracer --self-test
} else {
    & $Python $Tracer --self-test
}
$selfExit = $LASTEXITCODE
Write-Result ('SELF_TEST_EXIT_CODE=' + $selfExit)
if ($selfExit -ne 0) { throw 'ODIN_DENSITY_OFFSET_SELF_TEST_FAILED' }

if ($Python -eq 'py') {
    & py -3.11 $Tracer --root $BundleRoot --out $Out
} else {
    & $Python $Tracer --root $BundleRoot --out $Out
}
$scanExit = $LASTEXITCODE
Write-Result ('TRACE_EXIT_CODE=' + $scanExit)
if ($scanExit -ne 0) { throw ('ODIN_DENSITY_OFFSET_TRACE_FAILED_EXIT=' + $scanExit) }

$StorageRows = @(Import-Csv -LiteralPath (Join-Path $Out '04_STORAGE_OFFSET_SUMMARY.csv')).Count
$DensityRows = @(Import-Csv -LiteralPath (Join-Path $Out '01_DENSITY_FIELD_BYTE_OFFSETS.csv')).Count
$CurveRows = @(Import-Csv -LiteralPath (Join-Path $Out '02_DENSITY_CURVE_VALUE_BYTE_OFFSETS.csv')).Count
$ErrorRows = @(Import-Csv -LiteralPath (Join-Path $Out '05_OFFSET_TRACE_ERRORS.csv')).Count
Write-Result ('STORAGE_ROWS=' + $StorageRows)
Write-Result ('DENSITY_OFFSET_ROWS=' + $DensityRows)
Write-Result ('DENSITY_CURVE_VALUE_ROWS=' + $CurveRows)
Write-Result ('TRACE_ERROR_ROWS=' + $ErrorRows)
if ($StorageRows -lt 10 -or $DensityRows -lt 300 -or $ErrorRows -ne 0) { throw 'OFFSET_TRACE_OUTPUT_VALIDATION_FAILED' }

$Files = Get-ChildItem -LiteralPath $Out -File -Recurse
$TooLarge = $Files | Where-Object { $_.Length -gt 100000000 }
if ($TooLarge) { throw 'OUTPUT_FILE_OVER_100MB' }
Write-Result ('OUTPUT_FILES=' + $Files.Count)
Write-Result ('OUTPUT_TOTAL_MB=' + [math]::Round((($Files | Measure-Object Length -Sum).Sum / 1MB),2))

Invoke-Git @('clone','--depth','1','--filter=blob:none','--sparse','--single-branch','--branch',$SourceBranch,$RepoUrl,$GitWork) 'ISOLATED_SHALLOW_CLONE_FAILED'
Invoke-Git @('-C',$GitWork,'config','core.longpaths','true') 'GIT_LONGPATHS_CONFIG_FAILED'
Invoke-Git @('-C',$GitWork,'sparse-checkout','set','--cone',$FolderRel) 'GIT_SPARSE_CHECKOUT_FAILED'
Invoke-Git @('-C',$GitWork,'config','user.name','voidboys322-debug') 'GIT_USER_NAME_CONFIG_FAILED'
Invoke-Git @('-C',$GitWork,'config','user.email','voidboys322@gmail.com') 'GIT_USER_EMAIL_CONFIG_FAILED'
New-Item -ItemType Directory -Force -Path $RepoOut | Out-Null
Copy-Item -Path (Join-Path $Out '*') -Destination $RepoOut -Recurse -Force
$RepoFiles = Get-ChildItem -LiteralPath $RepoOut -File -Recurse
if ($RepoFiles.Count -ne $Files.Count) { throw 'PUBLISHED_FILE_COUNT_MISMATCH' }
Invoke-Git @('-C',$GitWork,'add',$FolderRel) 'GIT_ADD_FAILED'
& git -C $GitWork commit -m 'Publish vegetation density byte offsets'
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
foreach ($file in $Files) {
    $relative = $file.FullName.Substring($Out.Length).TrimStart('\')
    $remotePath = $relative.Replace('\','/')
    $readback = Join-Path $ReadbackRoot $relative
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $readback) | Out-Null
    $rawUrl = 'https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research/' + $LocalCommit + '/' + $FolderRel + '/RESULTS_' + $RunTag + '/' + $remotePath
    Invoke-WebRequest -UseBasicParsing -Uri $rawUrl -OutFile $readback
    if ((Normalize-Text $file.FullName) -cne (Normalize-Text $readback)) { throw ('PUBLISHED_FILE_READBACK_MISMATCH=' + $remotePath) }
    $ReadbackMatches++
}
Write-Result ('READBACK_FILES_VERIFIED=' + $ReadbackMatches)
Write-Result ('READBACK_COMPLETE=' + ($ReadbackMatches -eq $Files.Count))
if ($ReadbackMatches -ne $Files.Count) { throw 'READBACK_COUNT_MISMATCH' }
$ReportUrl = 'https://github.com/voidboys322-debug/Aniimo-Research/tree/' + $LocalCommit + '/' + $FolderRel + '/RESULTS_' + $RunTag
Write-Result ('REPORT_URL=' + $ReportUrl)
Write-Result 'OFFSET_TRACE=COMPLETE'
Write-Result 'GAME_FILES_MODIFIED=FALSE'
Write-Result 'PUBLISH_COMPLETE=TRUE'
try { Get-Content -LiteralPath $Report | Set-Clipboard } catch { try { Get-Content -LiteralPath $Report | & clip.exe } catch {} }
