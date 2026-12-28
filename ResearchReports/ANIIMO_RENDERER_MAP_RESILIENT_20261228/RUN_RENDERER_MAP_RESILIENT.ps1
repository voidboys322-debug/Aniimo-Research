$ErrorActionPreference = 'Stop'
$GameRoot = 'E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$BundleRoot = Join-Path $GameRoot 'Aniimo_Data\StreamingAssets\cvs\res\uab\win\DefaultPackage'
$RemoteRepo = 'https://github.com/voidboys322-debug/Aniimo-Research.git'
$Branch = 'aniimo-renderer-map-resilient-20261228'
$RawBase = 'https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research/' + $Branch
$ScriptRel = 'ResearchReports/ANIIMO_RENDERER_MAP_RESILIENT_20261228/aniimo_renderer_map_resilient.py'
$PyUrl = $RawBase + '/' + $ScriptRel
$ReportRel = 'ResearchReports/ANIIMO_RENDERER_MAP_RESILIENT_20261228/RESULTS_' + $RunTag + '/00_REPORT.txt'
$Py311 = Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
$Work = Join-Path $env:TEMP 'ANIIMO_RENDERER_MAP_RESILIENT_20261228'
$RunTag = Get-Date -Format 'yyyyMMdd_HHmmss_fff'
$Out = Join-Path $Work ('OUTPUT_' + $RunTag)
$GitWork = Join-Path $env:TEMP ('ANIIMO_RENDERER_MAP_RESILIENT_REPO_' + $RunTag)
$RepoOut = Join-Path $GitWork ('ResearchReports\ANIIMO_RENDERER_MAP_RESILIENT_20261228\RESULTS_' + $RunTag)
$Report = Join-Path $Work ('RUN_RESULT_' + $RunTag + '.txt')
$BatchSize = 100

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
Write-Result 'MODE=READ_ONLY_RESILIENT_FULL_DEFAULTPACKAGE_RENDERER_REFERENCE_SCAN'
Write-Result 'CRASH_ISOLATION=SUBPROCESS_CHUNKS_WITH_BINARY_SPLIT'
Write-Result 'INCREMENTAL_OUTPUT=TRUE'
Write-Result 'GIT_MODE=ISOLATED_TEMPORARY_CLONE'
Write-Result ('GAME_ROOT=' + $GameRoot)
Write-Result ('BUNDLE_ROOT=' + $BundleRoot)
Write-Result ('BATCH_SIZE=' + $BatchSize)

if (!(Test-Path -LiteralPath $BundleRoot -PathType Container)) { throw 'BUNDLE_ROOT_NOT_FOUND' }
if (!(Test-Path -LiteralPath $Py311 -PathType Leaf)) { throw ('PYTHON311_NOT_FOUND=' + $Py311) }
$running = Get-Process -Name Aniimo -ErrorAction SilentlyContinue
if ($running) { throw 'CLOSE_ANIIMO_BEFORE_READ_ONLY_BUNDLE_SCAN' }

$scriptPath = Join-Path $Work 'aniimo_renderer_map_resilient.py'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Invoke-WebRequest -UseBasicParsing -Uri $PyUrl -OutFile $scriptPath
if (!(Test-Path -LiteralPath $scriptPath)) { throw 'PYTHON_SCRIPT_DOWNLOAD_FAILED' }

$venvPython = Join-Path $Work 'venv\Scripts\python.exe'
$Python = $null

if (Test-Path -LiteralPath $venvPython) {
    & $venvPython -c "import UnityPy; print(UnityPy.__version__)" 2>$null
    if ($LASTEXITCODE -eq 0) { $Python = $venvPython }
}
if (!$Python) {
    & $Py311 -c "import UnityPy; print(UnityPy.__version__)" 2>$null
    if ($LASTEXITCODE -eq 0) {
        $Python = $Py311
    } else {
        if (!(Test-Path (Join-Path $Work 'venv'))) {
            & $Py311 -m venv (Join-Path $Work 'venv')
            if ($LASTEXITCODE -ne 0) { throw 'VENV_CREATE_FAILED' }
        }
        & $venvPython -m pip install --disable-pip-version-check 'UnityPy==1.25.4'
        if ($LASTEXITCODE -ne 0) { throw 'UNITYPY_INSTALL_FAILED' }
        $Python = $venvPython
    }
}

$unityVersion = & $Python -c "import UnityPy; print(UnityPy.__version__)"
if ($LASTEXITCODE -ne 0 -or $unityVersion.Trim() -ne '1.25.4') { throw ('UNITYPY_VERSION_MISMATCH=' + $unityVersion) }
Write-Result ('UNITYPY=' + $unityVersion.Trim())
Write-Result ('PYTHON=' + $Python)

New-Item -ItemType Directory -Force -Path $Out | Out-Null
Write-Result 'SCAN_STARTED=TRUE'
& $Python $scriptPath --root $BundleRoot --out $Out --batch-size $BatchSize
$scanExit = $LASTEXITCODE
Write-Result ('SCANNER_EXIT_CODE=' + $scanExit)
if ($scanExit -ne 0) { throw ('SCAN_FAILED_EXIT=' + $scanExit) }

$localReportPath = Join-Path $Out '00_REPORT.txt'
if (!(Test-Path -LiteralPath $localReportPath -PathType Leaf)) { throw 'SCAN_REPORT_MISSING' }
$scanFiles = Get-ChildItem -LiteralPath $Out -File -Recurse
$tooLarge = $scanFiles | Where-Object { $_.Length -gt 100000000 }
if ($tooLarge) { throw ('FILE_OVER_100MB=' + (($tooLarge | ForEach-Object { $_.Name + ':' + $_.Length }) -join ';')) }
Write-Result ('SCAN_OUTPUT_FILES=' + $scanFiles.Count)
Write-Result ('SCAN_OUTPUT_TOTAL_MB=' + [math]::Round((($scanFiles | Measure-Object Length -Sum).Sum / 1MB), 2))
Write-Result ('SCAN_REPORT=' + $localReportPath)

# Use a disposable clone under TEMP. Never inspect, switch, reset, clean, or write
# to E:\Aniimo_Lab\GitHubUpload, which may contain unrelated user changes.
# Sparse checkout avoids materializing legacy overlong paths from other research folders.
Invoke-Git @('clone','--sparse','--single-branch','--branch',$Branch,$RemoteRepo,$GitWork) 'ISOLATED_GIT_CLONE_FAILED'
Invoke-Git @('-C',$GitWork,'config','core.longpaths','true') 'GIT_LONGPATHS_CONFIG_FAILED'
Invoke-Git @('-C',$GitWork,'sparse-checkout','set','--cone','ResearchReports/ANIIMO_RENDERER_MAP_RESILIENT_20261228') 'GIT_SPARSE_CHECKOUT_FAILED'
$gitStatus = & git -C $GitWork status --porcelain
if ($LASTEXITCODE -ne 0) { throw 'ISOLATED_GIT_STATUS_FAILED' }
if ($gitStatus) { throw 'ISOLATED_GIT_CLONE_NOT_CLEAN' }
$baseCommit = (& git -C $GitWork rev-parse HEAD).Trim()
Write-Result ('ISOLATED_BASE_COMMIT=' + $baseCommit)

New-Item -ItemType Directory -Force -Path $RepoOut | Out-Null
Copy-Item -Path (Join-Path $Out '*') -Destination $RepoOut -Recurse -Force
$allFiles = Get-ChildItem -LiteralPath $RepoOut -File -Recurse
$bad = $allFiles | Where-Object { $_.Length -gt 100000000 }
if ($bad) { throw 'REPO_OUTPUT_FILE_OVER_100MB' }

Invoke-Git @('-C',$GitWork,'add','ResearchReports/ANIIMO_RENDERER_MAP_RESILIENT_20261228') 'GIT_ADD_FAILED'
& git -C $GitWork commit -m 'Publish resilient incremental vegetation renderer map'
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
Write-Result ('FILES_PUBLISHED=' + $allFiles.Count)
Write-Result 'GAME_FILES_MODIFIED=FALSE'
Write-Result 'ORIGINAL_LOCAL_REPO_TOUCHED=FALSE'
Write-Result 'AUTOMATIC_BACKUP_CREATED=FALSE'
if ($local -ne $remote) { throw 'REMOTE_HASH_MISMATCH' }

$publishedReport = Join-Path $Work ('PUBLISHED_REPORT_' + $RunTag + '.txt')
$publishedReportUrl = 'https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research/' + $local + '/' + $ReportRel
Invoke-WebRequest -UseBasicParsing -Uri $publishedReportUrl -OutFile $publishedReport
$localReportHash = (Get-FileHash -LiteralPath $localReportPath -Algorithm SHA256).Hash
$publishedReportHash = (Get-FileHash -LiteralPath $publishedReport -Algorithm SHA256).Hash
Write-Result ('REPORT_LOCAL_SHA256=' + $localReportHash)
Write-Result ('REPORT_PUBLISHED_SHA256=' + $publishedReportHash)
Write-Result ('REPORT_READBACK_MATCH=' + ($localReportHash -eq $publishedReportHash))
if ($localReportHash -ne $publishedReportHash) { throw 'PUBLISHED_REPORT_READBACK_MISMATCH' }

$summary = Get-Content -LiteralPath $localReportPath -Raw
Write-Result '--- SCAN SUMMARY ---'
Write-Result $summary
Write-Result 'RESULT_COPIED_TO_CLIPBOARD=True'
Get-Content -LiteralPath $Report | & clip.exe
