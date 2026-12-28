$ErrorActionPreference = 'Stop'
$GameRoot = 'E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$BundleRoot = Join-Path $GameRoot 'Aniimo_Data\StreamingAssets\cvs\res\uab\win\DefaultPackage'
$RepoUrl = 'https://github.com/voidboys322-debug/Aniimo-Research.git'
$SourceBranch = 'aniimo-renderer-map-resilient-20261228'
$RawBase = 'https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research/' + $SourceBranch
$ScriptRel = 'ResearchReports/ANIIMO_TARGETED_VEGETATION_SCRIPT_RESOLVER_20261228/resolve_vegetation_controls.py'
$Work = Join-Path $env:TEMP 'ANIIMO_TARGETED_VEGETATION_SCRIPT_RESOLVER_20261228'
$RunTag = Get-Date -Format 'yyyyMMdd_HHmmss_fff'
$Out = Join-Path $Work ('OUTPUT_' + $RunTag)
$GitWork = Join-Path $env:TEMP ('ANIIMO_TARGETED_VEGETATION_REPO_' + $RunTag)
$PublishBranch = 'aniimo-targeted-vegetation-' + $RunTag
$RepoOut = Join-Path $GitWork ('ResearchReports\ANIIMO_TARGETED_VEGETATION_SCRIPT_RESOLVER_20261228\RESULTS_' + $RunTag)
$Report = Join-Path $Work ('RUN_RESULT_' + $RunTag + '.txt')
$Script = Join-Path $Work 'resolve_vegetation_controls.py'
$ReportRel = 'ResearchReports/ANIIMO_TARGETED_VEGETATION_SCRIPT_RESOLVER_20261228/RESULTS_' + $RunTag + '/00_REPORT.txt'

function Write-Result([string]$Message) {
    Add-Content -LiteralPath $Report -Value $Message -Encoding UTF8
    Write-Host $Message
}
function Invoke-Git([string[]]$GitArgs, [string]$Failure) {
    & git @GitArgs
    if ($LASTEXITCODE -ne 0) { throw $Failure }
}

New-Item -ItemType Directory -Force -Path $Work | Out-Null
Write-Result ('DATE=' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Write-Result 'MODE=READ_ONLY_TARGETED_VEGETATION_CONTROL_CLASS_RESOLUTION'
Write-Result 'GAME_FILES_MODIFIED=FALSE'
Write-Result 'AUTOMATIC_BACKUP_CREATED=FALSE'
Write-Result 'LOCAL_GITHUBUPLOAD_TOUCHED=FALSE'
Write-Result ('GAME_ROOT=' + $GameRoot)
Write-Result ('BUNDLE_ROOT=' + $BundleRoot)
Write-Result ('OUTPUT=' + $Out)

if (!(Test-Path -LiteralPath $BundleRoot -PathType Container)) { throw 'BUNDLE_ROOT_NOT_FOUND' }
if (Get-Process -Name Aniimo -ErrorAction SilentlyContinue) { throw 'CLOSE_ANIIMO_BEFORE_TARGETED_READ_ONLY_SCAN' }

$PythonCandidates = @(
    (Join-Path $Work 'venv\Scripts\python.exe'),
    (Join-Path $env:TEMP 'ANIIMO_RENDERER_MAP_RESILIENT_20261228\venv\Scripts\python.exe'),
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

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Invoke-WebRequest -UseBasicParsing -Uri ($RawBase + '/' + $ScriptRel) -OutFile $Script
if (!(Test-Path -LiteralPath $Script -PathType Leaf)) { throw 'TARGETED_PYTHON_SCRIPT_DOWNLOAD_FAILED' }
New-Item -ItemType Directory -Force -Path $Out | Out-Null

Write-Result ('PYTHON=' + $Python)
Write-Result 'UNITYPY_EXPECTED=1.25.4'
if ($Python -eq 'py') {
    & py -3.11 $Script --root $BundleRoot --out $Out
} else {
    & $Python $Script --root $BundleRoot --out $Out
}
$scanExit = $LASTEXITCODE
Write-Result ('SCANNER_EXIT_CODE=' + $scanExit)
if ($scanExit -ne 0) { throw ('TARGETED_SCAN_FAILED_EXIT=' + $scanExit) }

$Files = Get-ChildItem -LiteralPath $Out -File -Recurse
$TooLarge = $Files | Where-Object { $_.Length -gt 100000000 }
if ($TooLarge) { throw 'TARGETED_OUTPUT_FILE_OVER_100MB' }
Write-Result ('OUTPUT_FILES=' + $Files.Count)
Write-Result ('OUTPUT_MB=' + [math]::Round((($Files | Measure-Object Length -Sum).Sum / 1MB),2))

# Isolated sparse clone; avoids touching the existing GitHubUpload clone and
# does not check out legacy long-path directories.
Invoke-Git @('clone','--sparse','--single-branch','--branch',$SourceBranch,$RepoUrl,$GitWork) 'ISOLATED_SPARSE_CLONE_FAILED'
Invoke-Git @('-C',$GitWork,'config','core.longpaths','true') 'GIT_LONGPATHS_CONFIG_FAILED'
Invoke-Git @('-C',$GitWork,'sparse-checkout','set','--cone','ResearchReports/ANIIMO_TARGETED_VEGETATION_SCRIPT_RESOLVER_20261228') 'GIT_SPARSE_CHECKOUT_FAILED'
Invoke-Git @('-C',$GitWork,'config','user.name','voidboys322-debug') 'GIT_USER_NAME_CONFIG_FAILED'
Invoke-Git @('-C',$GitWork,'config','user.email','voidboys322@gmail.com') 'GIT_USER_EMAIL_CONFIG_FAILED'

New-Item -ItemType Directory -Force -Path $RepoOut | Out-Null
Copy-Item -Path (Join-Path $Out '*') -Destination $RepoOut -Recurse -Force
$RepoFiles = Get-ChildItem -LiteralPath $RepoOut -File -Recurse
if ($RepoFiles.Count -ne $Files.Count) { throw 'PUBLISHED_FILE_COUNT_MISMATCH' }
Invoke-Git @('-C',$GitWork,'add','ResearchReports/ANIIMO_TARGETED_VEGETATION_SCRIPT_RESOLVER_20261228') 'GIT_ADD_FAILED'
& git -C $GitWork commit -m 'Publish targeted vegetation control class resolution'
if ($LASTEXITCODE -ne 0) { throw 'GIT_COMMIT_FAILED' }
$LocalCommit = (& git -C $GitWork rev-parse HEAD).Trim()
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

$PublishedReport = Join-Path $Work 'PUBLISHED_REPORT.txt'
$ReportUrl = 'https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research/' + $LocalCommit + '/' + $ReportRel
Invoke-WebRequest -UseBasicParsing -Uri $ReportUrl -OutFile $PublishedReport
$LocalText = [System.IO.File]::ReadAllText((Join-Path $Out '00_REPORT.txt'),[System.Text.Encoding]::UTF8)
$RemoteText = [System.IO.File]::ReadAllText($PublishedReport,[System.Text.Encoding]::UTF8)
$LocalNorm = $LocalText.Replace(([string][char]13+[string][char]10),[string][char]10).Replace([string][char]13,[string][char]10)
$RemoteNorm = $RemoteText.Replace(([string][char]13+[string][char]10),[string][char]10).Replace([string][char]13,[string][char]10)
$Match = ($LocalNorm -ceq $RemoteNorm)
Write-Result ('REPORT_READBACK_MATCH=' + $Match)
if (!$Match) { throw 'PUBLISHED_REPORT_READBACK_MISMATCH' }

Write-Result 'TARGETED_SCAN=COMPLETE'
Write-Result 'GAME_FILES_MODIFIED=FALSE'
Write-Result 'PUBLISH_COMPLETE=TRUE'
Get-Content -LiteralPath $Report | & clip.exe
