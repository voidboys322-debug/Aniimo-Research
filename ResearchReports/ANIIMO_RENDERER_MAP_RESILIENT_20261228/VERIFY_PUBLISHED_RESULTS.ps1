$ErrorActionPreference = 'Stop'
$Commit = '1c075c0e924800be710343343a423872536ca067'
$Branch = 'aniimo-renderer-map-resilient-20261228'
$Out = 'C:\Users\milto\AppData\Local\Temp\ANIIMO_RENDERER_MAP_RESILIENT_20261228\OUTPUT_20261228_170016_806'
$Base = 'ResearchReports/ANIIMO_RENDERER_MAP_RESILIENT_20261228/RESULTS_20261228_170016_806/'
$RemoteReportUrl = 'https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research/' + $Commit + '/' + $Base + '00_REPORT.txt'
$TreeUrl = 'https://api.github.com/repos/voidboys322-debug/Aniimo-Research/git/trees/' + $Commit + '?recursive=1'
$Work = Join-Path $env:TEMP 'ANIIMO_RENDERER_MAP_RESILIENT_VERIFY_20261228'
$RemoteReport = Join-Path $Work 'REMOTE_00_REPORT.txt'
$Expected = @(
    '00_REPORT.txt',
    '01_RENDERER_MAP_0001.jsonl.gz',
    '01_RENDERER_MAP_0002.jsonl.gz',
    '01_RENDERER_MAP_0003.jsonl.gz',
    '02_NAMED_MATCHES_0001.jsonl.gz',
    '02_NAMED_MATCHES_0002.jsonl.gz',
    '03_BUNDLE_SUMMARY.csv',
    '04_TYPE_COUNTS.csv',
    '05_FAILED_BUNDLES.csv',
    'SCAN_LOG.txt'
)

function Get-NormalizedText([string]$Path) {
    $value = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
    $crlf = [string][char]13 + [string][char]10
    $lf = [string][char]10
    $cr = [string][char]13
    return $value.Replace($crlf,$lf).Replace($cr,$lf)
}
function Get-Sha256Text([string]$Value) {
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Value)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','')
    } finally {
        $sha.Dispose()
    }
}

New-Item -ItemType Directory -Force -Path $Work | Out-Null
Write-Host 'MODE=VERIFY_ALREADY_PUBLISHED_RESULTS_ONLY'
Write-Host ('EXPECTED_COMMIT=' + $Commit)
Write-Host ('LOCAL_OUTPUT=' + $Out)
if (!(Test-Path -LiteralPath $Out -PathType Container)) { throw 'LOCAL_OUTPUT_NOT_FOUND' }

$localReport = Join-Path $Out '00_REPORT.txt'
if (!(Test-Path -LiteralPath $localReport -PathType Leaf)) { throw 'LOCAL_REPORT_NOT_FOUND' }

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Invoke-WebRequest -UseBasicParsing -Uri $RemoteReportUrl -OutFile $RemoteReport
$localRawHash = (Get-FileHash -LiteralPath $localReport -Algorithm SHA256).Hash
$remoteRawHash = (Get-FileHash -LiteralPath $RemoteReport -Algorithm SHA256).Hash
$localText = Get-NormalizedText $localReport
$remoteText = Get-NormalizedText $RemoteReport
$localNormalizedHash = Get-Sha256Text $localText
$remoteNormalizedHash = Get-Sha256Text $remoteText
Write-Host ('REPORT_LOCAL_RAW_SHA256=' + $localRawHash)
Write-Host ('REPORT_REMOTE_RAW_SHA256=' + $remoteRawHash)
Write-Host ('REPORT_LOCAL_NORMALIZED_SHA256=' + $localNormalizedHash)
Write-Host ('REPORT_REMOTE_NORMALIZED_SHA256=' + $remoteNormalizedHash)
$normalizedMatch = ($localText -ceq $remoteText)
Write-Host ('REPORT_NORMALIZED_MATCH=' + $normalizedMatch)
if (!$normalizedMatch) { throw 'REPORT_CONTENT_MISMATCH_AFTER_LINE_ENDING_NORMALIZATION' }

$requiredLines = @(
    'BUNDLES_TOTAL=14336',
    'BUNDLES_COMPLETED=14336',
    'BUNDLES_SKIPPED=0',
    'OBJECTS_PARSED=4427530',
    'PARSE_ERRORS=4',
    'RENDERER_REFERENCE_RECORDS=3502496',
    'NAMED_OR_FIELD_MATCH_RECORDS=1223354'
)
$lf = [string][char]10
$reportLines = $localText -split ([string][char]10)
foreach ($line in $requiredLines) {
    if ($reportLines -cnotcontains $line) { throw ('REPORT_REQUIRED_LINE_MISSING=' + $line) }
}
Write-Host 'REPORT_TOTALS_VALIDATED=TRUE'

$tree = Invoke-RestMethod -UseBasicParsing -Uri $TreeUrl
$remoteFiles = @($tree.tree | Where-Object { $_.type -eq 'blob' -and $_.path.StartsWith($Base) })
Write-Host ('REMOTE_RESULT_BLOB_COUNT=' + $remoteFiles.Count)
if ($tree.truncated) { throw 'REMOTE_TREE_TRUNCATED' }
if ($remoteFiles.Count -ne $Expected.Count) { throw ('REMOTE_RESULT_FILE_COUNT_MISMATCH=' + $remoteFiles.Count) }

foreach ($name in $Expected) {
    $entry = $remoteFiles | Where-Object { $_.path -eq ($Base + $name) } | Select-Object -First 1
    if (!$entry) { throw ('REMOTE_RESULT_FILE_MISSING=' + $name) }
    if ([int64]$entry.size -gt 100000000) { throw ('REMOTE_FILE_OVER_100MB=' + $name + ':' + $entry.size) }
    Write-Host ('REMOTE_FILE=' + $name + ' SIZE=' + $entry.size + ' BLOB=' + $entry.sha)
}

$compareUrl = 'https://api.github.com/repos/voidboys322-debug/Aniimo-Research/compare/' + $Commit + '...' + $Branch
$compare = Invoke-RestMethod -UseBasicParsing -Uri $compareUrl
Write-Host ('REMOTE_BRANCH_HEAD=' + $compare.commit.sha)
Write-Host ('COMMIT_RELATION_TO_BRANCH=' + $compare.status)
$commitInBranch = ($compare.status -eq 'ahead' -or $compare.status -eq 'identical')
Write-Host ('PUBLISHED_COMMIT_REMAINS_IN_BRANCH_HISTORY=' + $commitInBranch)
if (!$commitInBranch) { throw 'PUBLISHED_COMMIT_NOT_IN_BRANCH_HISTORY' }

Write-Host 'PUBLISH_VERIFICATION=PASS'
Write-Host 'SCAN_RERUN=FALSE'
Write-Host 'GAME_FILES_MODIFIED=FALSE'
