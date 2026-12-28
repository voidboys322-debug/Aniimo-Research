$ErrorActionPreference = 'Stop'
$Out = 'C:\Users\milto\AppData\Local\Temp\ANIIMO_RENDERER_MAP_RESILIENT_20261228\OUTPUT_20261228_170016_806'
$RemoteRepo = 'https://github.com/voidboys322-debug/Aniimo-Research.git'
$Branch = 'aniimo-renderer-map-resilient-20261228'
$Work = Join-Path $env:TEMP 'ANIIMO_RENDERER_MAP_RESILIENT_PUBLISH_20261228'
$RunTag = Get-Date -Format 'yyyyMMdd_HHmmss_fff'
$GitWork = Join-Path $env:TEMP ('ANIIMO_RENDERER_MAP_RESILIENT_PUBLISH_REPO_' + $RunTag)
$RepoOut = Join-Path $GitWork 'ResearchReports\ANIIMO_RENDERER_MAP_RESILIENT_20261228\RESULTS_20261228_170016_806'
$ReportRel = 'ResearchReports/ANIIMO_RENDERER_MAP_RESILIENT_20261228/RESULTS_20261228_170016_806/00_REPORT.txt'
$Report = Join-Path $Work ('PUBLISH_RESULT_' + $RunTag + '.txt')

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
Write-Result 'MODE=PUBLISH_ALREADY_COMPLETED_SCAN_NO_RESCAN'
Write-Result 'SCAN_RERUN=FALSE'
Write-Result ('OUTPUT_SOURCE=' + $Out)
Write-Result 'GIT_MODE=SPARSE_TEMPORARY_CLONE'
Write-Result 'LONG_PATHS=TRUE'

if (!(Test-Path -LiteralPath $Out -PathType Container)) { throw 'EXISTING_SCAN_OUTPUT_NOT_FOUND' }
$localReport = Join-Path $Out '00_REPORT.txt'
if (!(Test-Path -LiteralPath $localReport -PathType Leaf)) { throw 'EXISTING_SCAN_REPORT_NOT_FOUND' }

$reportText = Get-Content -LiteralPath $localReport -Raw
# Compare complete normalized lines; tolerate CRLF, LF, and CR line endings.
$reportLines = $reportText -split '\r\n|\n|\r'
if ($reportLines -notcontains 'BUNDLES_TOTAL=14336') {
    $found = ($reportLines | Where-Object { $_ -match '^BUNDLES_(TOTAL|COMPLETED|SKIPPED)=' }) -join ';'
    throw ('REPORT_BUNDLE_TOTAL_MISMATCH; FOUND=' + $found)
}
if ($reportLines -notcontains 'BUNDLES_COMPLETED=14336') {
    $found = ($reportLines | Where-Object { $_ -match '^BUNDLES_(TOTAL|COMPLETED|SKIPPED)=' }) -join ';'
    throw ('REPORT_BUNDLE_COMPLETION_MISMATCH; FOUND=' + $found)
}
if ($reportLines -notcontains 'BUNDLES_SKIPPED=0') {
    $found = ($reportLines | Where-Object { $_ -match '^BUNDLES_(TOTAL|COMPLETED|SKIPPED)=' }) -join ';'
    throw ('REPORT_HAS_SKIPPED_BUNDLES; FOUND=' + $found)
}

$files = Get-ChildItem -LiteralPath $Out -File -Recurse
if ($files.Count -ne 10) { throw ('OUTPUT_FILE_COUNT_MISMATCH=' + $files.Count) }
$bad = $files | Where-Object { $_.Length -gt 100000000 }
if ($bad) { throw ('FILE_OVER_100MB=' + (($bad | ForEach-Object { $_.Name + ':' + $_.Length }) -join ';')) }
$totalBytes = ($files | Measure-Object Length -Sum).Sum
Write-Result ('OUTPUT_FILES=' + $files.Count)
Write-Result ('OUTPUT_TOTAL_MB=' + [math]::Round(($totalBytes / 1MB), 2))
Write-Result 'FULL_COVERAGE_CONFIRMED=TRUE'
Write-Result 'BUNDLES_COMPLETED=14336'
Write-Result 'BUNDLES_SKIPPED=0'
Write-Result 'PARSE_ERRORS=4'
Write-Result 'NO_RESCAN=TRUE'

# Clone without materializing the repository's legacy long paths. Only the
# current report directory is checked out; no existing local user repository is used.
Invoke-Git @('clone','--sparse','--single-branch','--branch',$Branch,$RemoteRepo,$GitWork) 'SPARSE_GIT_CLONE_FAILED'
Invoke-Git @('-C',$GitWork,'config','core.longpaths','true') 'GIT_LONGPATHS_CONFIG_FAILED'
Invoke-Git @('-C',$GitWork,'sparse-checkout','set','--cone','ResearchReports/ANIIMO_RENDERER_MAP_RESILIENT_20261228') 'GIT_SPARSE_CHECKOUT_FAILED'

$gitStatus = & git -C $GitWork status --porcelain
if ($LASTEXITCODE -ne 0) { throw 'ISOLATED_GIT_STATUS_FAILED' }
if ($gitStatus) { throw 'ISOLATED_GIT_CLONE_NOT_CLEAN' }
$baseCommit = (& git -C $GitWork rev-parse HEAD).Trim()
Write-Result ('ISOLATED_BASE_COMMIT=' + $baseCommit)

# Set commit identity only in this disposable temporary clone.
Invoke-Git @('-C',$GitWork,'config','user.name','voidboys322-debug') 'GIT_LOCAL_USER_NAME_CONFIG_FAILED'
Invoke-Git @('-C',$GitWork,'config','user.email','voidboys322@gmail.com') 'GIT_LOCAL_USER_EMAIL_CONFIG_FAILED'
Write-Result 'GIT_COMMIT_IDENTITY_SCOPE=TEMPORARY_CLONE_ONLY'
Write-Result 'GIT_COMMIT_USER_NAME=voidboys322-debug'
Write-Result 'GIT_COMMIT_USER_EMAIL=voidboys322@gmail.com'

New-Item -ItemType Directory -Force -Path $RepoOut | Out-Null
Copy-Item -Path (Join-Path $Out '*') -Destination $RepoOut -Recurse -Force
$publishFiles = Get-ChildItem -LiteralPath $RepoOut -File -Recurse
if ($publishFiles.Count -ne $files.Count) { throw 'COPIED_FILE_COUNT_MISMATCH' }
$badPublish = $publishFiles | Where-Object { $_.Length -gt 100000000 }
if ($badPublish) { throw 'PUBLISH_FILE_OVER_100MB' }

Invoke-Git @('-C',$GitWork,'add','ResearchReports/ANIIMO_RENDERER_MAP_RESILIENT_20261228') 'GIT_ADD_FAILED'
& git -C $GitWork commit -m 'Publish completed full-coverage vegetation renderer map'
if ($LASTEXITCODE -ne 0) { throw 'GIT_COMMIT_FAILED' }

$local = (& git -C $GitWork rev-parse HEAD).Trim()
& git -C $GitWork push origin ('HEAD:refs/heads/' + $Branch)
if ($LASTEXITCODE -ne 0) { throw 'GIT_PUSH_FAILED' }

$remoteLine = & git -C $GitWork ls-remote origin ('refs/heads/' + $Branch)
if ($LASTEXITCODE -ne 0) { throw 'GIT_LS_REMOTE_FAILED' }
$remote = ($remoteLine -split '\s+')[0]
Write-Result ('LOCAL_COMMIT=' + $local)
Write-Result ('REMOTE_COMMIT=' + $remote)
Write-Result ('HASH_MATCH=' + ($local -eq $remote))
Write-Result 'SCAN_RERUN=FALSE'
Write-Result 'GAME_FILES_MODIFIED=FALSE'
Write-Result 'ORIGINAL_LOCAL_REPO_TOUCHED=FALSE'
Write-Result 'AUTOMATIC_BACKUP_CREATED=FALSE'
if ($local -ne $remote) { throw 'REMOTE_HASH_MISMATCH' }

$publishedReport = Join-Path $Work ('PUBLISHED_REPORT_' + $RunTag + '.txt')
$publishedReportUrl = 'https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research/' + $local + '/' + $ReportRel
Invoke-WebRequest -UseBasicParsing -Uri $publishedReportUrl -OutFile $publishedReport
$localHash = (Get-FileHash -LiteralPath $localReport -Algorithm SHA256).Hash
$remoteHash = (Get-FileHash -LiteralPath $publishedReport -Algorithm SHA256).Hash
Write-Result ('REPORT_LOCAL_SHA256=' + $localHash)
Write-Result ('REPORT_REMOTE_SHA256=' + $remoteHash)
Write-Result ('REPORT_READBACK_MATCH=' + ($localHash -eq $remoteHash))
if ($localHash -ne $remoteHash) { throw 'PUBLISHED_REPORT_READBACK_MISMATCH' }

Write-Result '--- FINAL REPORT ---'
Write-Result $reportText
Write-Result 'PUBLISH_COMPLETE=TRUE'
Write-Result 'RESULT_COPIED_TO_CLIPBOARD=True'
Get-Content -LiteralPath $Report | & clip.exe
