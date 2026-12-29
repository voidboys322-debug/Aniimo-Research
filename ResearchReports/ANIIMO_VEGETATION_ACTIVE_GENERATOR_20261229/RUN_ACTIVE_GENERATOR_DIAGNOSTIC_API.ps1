$ErrorActionPreference = 'Stop'
$GameRoot = 'E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$BundleRoot = Join-Path $GameRoot 'Aniimo_Data\StreamingAssets\cvs\res\uab\win\DefaultPackage'
$RepoUrl = 'https://github.com/voidboys322-debug/Aniimo-Research.git'
$SourceBranch = 'aniimo-vegetation-generator-diagnostic-20261229'
$SourceRef = '3f72d39b706414b08da3d5ae4a083bfcc6a7d2c7'
$FolderRel = 'ResearchReports/ANIIMO_VEGETATION_ACTIVE_GENERATOR_20261229'
$ScriptRel = $FolderRel + '/inspect_active_vegetation_generators.py'
$ApiBase = 'https://api.github.com/repos/voidboys322-debug/Aniimo-Research/contents/'
$Work = Join-Path $env:TEMP 'ANIIMO_VEGETATION_ACTIVE_GENERATOR_20261229'
$RunTag = Get-Date -Format 'yyyyMMdd_HHmmss_fff'
$Out = Join-Path $Work ('OUTPUT_' + $RunTag)
$GitWork = Join-Path $env:TEMP ('ANIIMO_VEGETATION_ACTIVE_GENERATOR_REPO_' + $RunTag)
$PublishBranch = 'aniimo-vegetation-generator-run-' + $RunTag
$RepoOut = Join-Path $GitWork ($FolderRel.Replace('/','\') + '\RESULTS_' + $RunTag)
$RunLog = Join-Path $Work ('RUN_RESULT_' + $RunTag + '.txt')
$Script = Join-Path $Work 'inspect_active_vegetation_generators.py'

function Write-Result([string]$Message) {
    Add-Content -LiteralPath $RunLog -Value $Message -Encoding UTF8
    Write-Host $Message
}
function Invoke-Git([string[]]$GitArgs, [string]$Failure) {
    & git @GitArgs
    if ($LASTEXITCODE -ne 0) { throw $Failure }
}
function Download-GitHubContents([string]$RelativePath, [string]$Destination) {
    $encodedPath = ($RelativePath -split '/') | ForEach-Object { [uri]::EscapeDataString($_) }
    $uri = $ApiBase + ($encodedPath -join '/') + '?ref=' + $SourceRef
    $response = Invoke-RestMethod -Method Get -Uri $uri -Headers @{
        Accept = 'application/vnd.github+json'
        'X-GitHub-Api-Version' = '2022-11-28'
        'User-Agent' = 'Aniimo-Research-Diagnostic'
    }
    if ($response.encoding -eq 'base64' -and $response.content) {
        $bytes = [Convert]::FromBase64String(($response.content -replace '\s',''))
        [System.IO.File]::WriteAllBytes($Destination,$bytes)
    } else {
        Invoke-WebRequest -UseBasicParsing -Method Get -Uri $uri -Headers @{
            Accept = 'application/vnd.github.raw'
            'X-GitHub-Api-Version' = '2022-11-28'
            'User-Agent' = 'Aniimo-Research-Diagnostic'
        } -OutFile $Destination
    }
    if (!(Test-Path -LiteralPath $Destination -PathType Leaf)) { throw ('GITHUB_API_DOWNLOAD_FAILED=' + $RelativePath) }
}
function Normalize-Text([string]$Path) {
    $Text = [System.IO.File]::ReadAllText($Path)
    return $Text.Replace(([string][char]13+[string][char]10),[string][char]10).Replace([string][char]13,[string][char]10)
}

New-Item -ItemType Directory -Force -Path $Work,$Out | Out-Null
Write-Result ('DATE=' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Write-Result 'MODE=READ_ONLY_FIXED_BUNDLE_COMPONENT_DIAGNOSTIC'
Write-Result 'DOWNLOAD_METHOD=GITHUB_CONTENTS_API_BASE64'
Write-Result 'GAME_FILES_MODIFIED=FALSE'
Write-Result 'GAME_PROCESS_ACCESSED=FALSE'
Write-Result 'FULL_14336_BUNDLE_SCAN=FALSE'
Write-Result 'LEGACY_GITHUBUPLOAD_TOUCHED=FALSE'
Write-Result ('GAME_ROOT=' + $GameRoot)
Write-Result ('BUNDLE_ROOT=' + $BundleRoot)
Write-Result ('OUTPUT=' + $Out)
if (!(Test-Path -LiteralPath $BundleRoot -PathType Container)) { throw 'BUNDLE_ROOT_NOT_FOUND' }
if (Get-Process -Name Aniimo -ErrorAction SilentlyContinue) { throw 'CLOSE_ANIIMO_BEFORE_READ_ONLY_DIAGNOSTIC' }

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

Download-GitHubContents -RelativePath $ScriptRel -Destination $Script
Write-Result ('PYTHON_SCRIPT_BYTES=' + (Get-Item -LiteralPath $Script).Length)
if ($Python -eq 'py') {
    & py -3.11 $Script --root $BundleRoot --out $Out
} else {
    & $Python $Script --root $BundleRoot --out $Out
}
$ScanExit = $LASTEXITCODE
Write-Result ('SCANNER_EXIT_CODE=' + $ScanExit)
if ($ScanExit -ne 0) { throw ('ACTIVE_GENERATOR_DIAGNOSTIC_FAILED=' + $ScanExit) }

$Files = @(Get-ChildItem -LiteralPath $Out -File -Recurse)
$TooLarge = @($Files | Where-Object { $_.Length -gt 100000000 })
if ($TooLarge.Count -gt 0) { throw 'OUTPUT_FILE_OVER_100MB' }
if ($Files.Count -lt 5) { throw 'EXPECTED_DIAGNOSTIC_OUTPUT_FILES_MISSING' }
$Components = Import-Csv -LiteralPath (Join-Path $Out '01_ACTIVE_GENERATOR_COMPONENTS.csv')
$SpawnRows = Import-Csv -LiteralPath (Join-Path $Out '02_SPAWN_PARAMS_ITEMS.csv')
$Scripts = Import-Csv -LiteralPath (Join-Path $Out '03_MONOSCRIPT_CLASS_MAP.csv')
Write-Result ('OUTPUT_FILES=' + $Files.Count)
Write-Result ('OUTPUT_TOTAL_MB=' + [math]::Round((($Files | Measure-Object Length -Sum).Sum / 1MB),2))
Write-Result ('COMPONENT_ROWS=' + $Components.Count)
Write-Result ('SPAWN_PARAM_ROWS=' + $SpawnRows.Count)
Write-Result ('MONOSCRIPT_ROWS=' + $Scripts.Count)
Write-Result ('ERROR_ROWS=' + (Import-Csv -LiteralPath (Join-Path $Out '05_SCAN_ERRORS.csv')).Count)

Invoke-Git @('clone','--depth','1','--filter=blob:none','--sparse','--single-branch','--branch',$SourceBranch,$RepoUrl,$GitWork) 'ISOLATED_SHALLOW_CLONE_FAILED'
Invoke-Git @('-C',$GitWork,'config','core.longpaths','true') 'GIT_LONGPATHS_CONFIG_FAILED'
Invoke-Git @('-C',$GitWork,'sparse-checkout','set','--cone',$FolderRel) 'GIT_SPARSE_CHECKOUT_FAILED'
Invoke-Git @('-C',$GitWork,'config','user.name','voidboys322-debug') 'GIT_USER_NAME_CONFIG_FAILED'
Invoke-Git @('-C',$GitWork,'config','user.email','voidboys322@gmail.com') 'GIT_USER_EMAIL_CONFIG_FAILED'
New-Item -ItemType Directory -Force -Path $RepoOut | Out-Null
foreach ($file in $Files) { Copy-Item -LiteralPath $file.FullName -Destination $RepoOut -Force }
$RepoFiles = @(Get-ChildItem -LiteralPath $RepoOut -File -Recurse)
if ($RepoFiles.Count -ne $Files.Count) { throw 'PUBLISHED_FILE_COUNT_MISMATCH' }
Invoke-Git @('-C',$GitWork,'add',$FolderRel) 'GIT_ADD_FAILED'
& git -C $GitWork commit -m 'Publish active vegetation generator diagnostic'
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
$SourceRef = $LocalCommit

$ReadbackRoot = Join-Path $Work ('READBACK_' + $RunTag)
New-Item -ItemType Directory -Force -Path $ReadbackRoot | Out-Null
$ReadbackMatches = 0
foreach ($file in $Files) {
    $readback = Join-Path $ReadbackRoot $file.Name
    $relative = $FolderRel + '/RESULTS_' + $RunTag + '/' + $file.Name
    $dest = Join-Path $ReadbackRoot ('REMOTE_' + $file.Name)
    Download-GitHubContents -RelativePath $relative -Destination $dest
    if ((Normalize-Text $file.FullName) -cne (Normalize-Text $dest)) { throw ('READBACK_MISMATCH=' + $file.Name) }
    $ReadbackMatches++
}
Write-Result ('READBACK_FILES_VERIFIED=' + $ReadbackMatches)
Write-Result ('READBACK_COMPLETE=' + ($ReadbackMatches -eq $Files.Count))
if ($ReadbackMatches -ne $Files.Count) { throw 'READBACK_COUNT_MISMATCH' }
$ReportUrl = 'https://github.com/voidboys322-debug/Aniimo-Research/tree/' + $LocalCommit + '/' + $FolderRel + '/RESULTS_' + $RunTag
Write-Result ('REPORT_URL=' + $ReportUrl)
Write-Result 'ACTIVE_GENERATOR_DIAGNOSTIC=COMPLETE'
Write-Result 'GAME_FILES_MODIFIED=FALSE'
Write-Result 'PUBLISH_COMPLETE=TRUE'
try { Get-Content -LiteralPath $RunLog | Set-Clipboard } catch { try { Get-Content -LiteralPath $RunLog | & clip.exe } catch {} }
