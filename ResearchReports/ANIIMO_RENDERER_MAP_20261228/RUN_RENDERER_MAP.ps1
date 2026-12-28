$ErrorActionPreference = 'Stop'
$GameRoot = 'E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$BundleRoot = Join-Path $GameRoot 'Aniimo_Data\StreamingAssets\cvs\res\uab\win\DefaultPackage'
$Repo = 'E:\Aniimo_Lab\GitHubUpload'
$Branch = 'aniimo-renderer-map-20261228'
$RawBase = 'https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research/' + $Branch
$PyUrl = $RawBase + '/ResearchReports/ANIIMO_RENDERER_MAP_20261228/aniimo_renderer_map.py'
$Py311 = Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
$Work = Join-Path $env:TEMP 'ANIIMO_RENDERER_MAP_20261228'
$Out = Join-Path $Work 'OUTPUT'
$RepoOut = Join-Path $Repo 'ResearchReports\ANIIMO_RENDERER_MAP_20261228'
$Report = Join-Path $Work 'RUN_RESULT.txt'

function Write-Result([string]$Message) {
    Add-Content -LiteralPath $Report -Value $Message -Encoding UTF8
    Write-Host $Message
}
New-Item -ItemType Directory -Force -Path $Work | Out-Null
if (Test-Path $Report) { Remove-Item -LiteralPath $Report -Force }
Write-Result ('DATE=' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Write-Result 'MODE=READ_ONLY_FULL_DEFAULTPACKAGE_RENDERER_REFERENCE_SCAN'
Write-Result ('GAME_ROOT=' + $GameRoot)
Write-Result ('BUNDLE_ROOT=' + $BundleRoot)
if (!(Test-Path -LiteralPath $BundleRoot -PathType Container)) { throw 'BUNDLE_ROOT_NOT_FOUND' }
if (!(Test-Path -LiteralPath $Py311 -PathType Leaf)) { throw ('PYTHON311_NOT_FOUND=' + $Py311) }
if (!(Test-Path -LiteralPath $Repo)) { throw ('LOCAL_REPO_NOT_FOUND=' + $Repo) }
if (!(Test-Path -LiteralPath (Join-Path $Repo '.git'))) { throw 'LOCAL_REPO_INVALID' }
$running = Get-Process -Name Aniimo -ErrorAction SilentlyContinue
if ($running) { throw 'CLOSE_ANIIMO_BEFORE_READ_ONLY_BUNDLE_SCAN' }
$gitStatus = & git -C $Repo status --porcelain
if ($LASTEXITCODE -ne 0) { throw 'GIT_STATUS_FAILED' }
if ($gitStatus) { throw 'LOCAL_REPO_NOT_CLEAN; commit or stash existing changes before running' }
& git -C $Repo fetch origin $Branch
if ($LASTEXITCODE -ne 0) { throw 'GIT_FETCH_FAILED' }
& git -C $Repo checkout -B $Branch ('origin/' + $Branch)
if ($LASTEXITCODE -ne 0) { throw 'GIT_CHECKOUT_FAILED' }
$scriptPath = Join-Path $Work 'aniimo_renderer_map.py'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Invoke-WebRequest -UseBasicParsing -Uri $PyUrl -OutFile $scriptPath
if (!(Test-Path -LiteralPath $scriptPath)) { throw 'PYTHON_SCRIPT_DOWNLOAD_FAILED' }
$venvPython = Join-Path $Work 'venv\Scripts\python.exe'
if (Test-Path $venvPython) {
    $Python = $venvPython
} else {
    & $Py311 -c "import UnityPy; print(UnityPy.__version__)" 2>$null
    if ($LASTEXITCODE -eq 0) {
        $Python = $Py311
    } else {
        & $Py311 -m venv (Join-Path $Work 'venv')
        if ($LASTEXITCODE -ne 0) { throw 'VENV_CREATE_FAILED' }
        & $venvPython -m pip install --disable-pip-version-check 'UnityPy==1.25.4'
        if ($LASTEXITCODE -ne 0) { throw 'UNITYPY_INSTALL_FAILED' }
        $Python = $venvPython
    }
}
$unityVersion = & $Python -c "import UnityPy; print(UnityPy.__version__)"
if ($LASTEXITCODE -ne 0 -or $unityVersion.Trim() -ne '1.25.4') { throw ('UNITYPY_VERSION_MISMATCH=' + $unityVersion) }
Write-Result ('UNITYPY=' + $unityVersion.Trim())
if (Test-Path $Out) { Remove-Item -LiteralPath $Out -Recurse -Force }
New-Item -ItemType Directory -Force -Path $Out | Out-Null
& $Python $scriptPath --root $BundleRoot --out $Out 2>&1 | Tee-Object -FilePath (Join-Path $Work 'SCAN_LOG.txt')
if ($LASTEXITCODE -ne 0) { throw ('SCAN_FAILED_EXIT=' + $LASTEXITCODE) }
$files = Get-ChildItem -LiteralPath $Out -File -Recurse
$tooLarge = $files | Where-Object { $_.Length -gt 100000000 }
if ($tooLarge) { throw ('FILE_OVER_100MB=' + (($tooLarge | ForEach-Object { $_.Name + ':' + $_.Length }) -join ';')) }
if (Test-Path $RepoOut) { Remove-Item -LiteralPath $RepoOut -Recurse -Force }
New-Item -ItemType Directory -Force -Path $RepoOut | Out-Null
Copy-Item -Path (Join-Path $Out '*') -Destination $RepoOut -Recurse -Force
$logPath = Join-Path $RepoOut 'SCAN_LOG.txt'
Copy-Item -LiteralPath (Join-Path $Work 'SCAN_LOG.txt') -Destination $logPath -Force
$allFiles = Get-ChildItem -LiteralPath $RepoOut -File -Recurse
$bad = $allFiles | Where-Object { $_.Length -gt 100000000 }
if ($bad) { throw 'REPO_OUTPUT_FILE_OVER_100MB' }
& git -C $Repo add 'ResearchReports/ANIIMO_RENDERER_MAP_20261228'
if ($LASTEXITCODE -ne 0) { throw 'GIT_ADD_FAILED' }
& git -C $Repo commit -m 'Add read-only vegetation renderer and asset reference map'
if ($LASTEXITCODE -ne 0) { throw 'GIT_COMMIT_FAILED' }
$local = (& git -C $Repo rev-parse HEAD).Trim()
& git -C $Repo push origin $Branch
if ($LASTEXITCODE -ne 0) { throw 'GIT_PUSH_FAILED' }
$remoteLine = & git -C $Repo ls-remote origin ('refs/heads/' + $Branch)
if ($LASTEXITCODE -ne 0) { throw 'GIT_LS_REMOTE_FAILED' }
$remote = ($remoteLine -split '\s+')[0]
Write-Result ('LOCAL_COMMIT=' + $local)
Write-Result ('REMOTE_COMMIT=' + $remote)
Write-Result ('HASH_MATCH=' + ($local -eq $remote))
Write-Result ('FILES_PUBLISHED=' + $allFiles.Count)
Write-Result 'GAME_FILES_MODIFIED=FALSE'
Write-Result 'AUTOMATIC_BACKUP_CREATED=FALSE'
if ($local -ne $remote) { throw 'REMOTE_HASH_MISMATCH' }
$summary = Get-Content -LiteralPath (Join-Path $RepoOut '00_REPORT.txt') -Raw
Write-Result '--- SCAN SUMMARY ---'
Write-Result $summary
$Report | ForEach-Object { $_ }
Get-Content -LiteralPath $Report | & clip.exe
Write-Result 'RESULT_COPIED_TO_CLIPBOARD=True'
