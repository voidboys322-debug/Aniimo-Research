$ErrorActionPreference = 'Stop'
$GameRoot = 'E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$BundleRoot = Join-Path $GameRoot 'Aniimo_Data\StreamingAssets\cvs\res\uab\win\DefaultPackage'
$RepoUrl = 'https://github.com/voidboys322-debug/Aniimo-Research.git'
$SourceBranch = 'aniimo-odin-vegetation-proto-decode-20261228'
$RawBase = 'https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research/' + $SourceBranch
$FolderRel = 'ResearchReports/ANIIMO_ODIN_VEGETATION_PROTO_DECODE_20261228'
$DecoderRel = $FolderRel + '/decode_vegetation_prototypes.py'
$PrefabScriptRel = $FolderRel + '/extract_referenced_prefab_components.py'
$ReferenceCommit = '7be13b395f0b2bb23b5842cc03d1255ee1234058'
$ReferenceFolder = 'ResearchReports/ANIIMO_VEGETATION_STORAGE_DEEP_DIVE_20261228/RESULTS_20261228_224547_407'
$ReferenceRawBase = 'https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research/' + $ReferenceCommit + '/' + $ReferenceFolder + '/'
$Work = Join-Path $env:TEMP 'ANIIMO_ODIN_VEGETATION_PROTO_DECODE_20261228'
$RunTag = Get-Date -Format 'yyyyMMdd_HHmmss_fff'
$Out = Join-Path $Work ('OUTPUT_' + $RunTag)
$GitWork = Join-Path $env:TEMP ('ANIIMO_ODIN_PROTO_REPO_' + $RunTag)
$PublishBranch = 'aniimo-odin-proto-run-' + $RunTag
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
Write-Result 'MODE=READ_ONLY_ODIN_VEGETATION_PROTO_DECODE'
Write-Result 'GAME_FILES_MODIFIED=FALSE'
Write-Result 'AUTOMATIC_BACKUP_CREATED=FALSE'
Write-Result 'LEGACY_GITHUBUPLOAD_TOUCHED=FALSE'
Write-Result 'FULL_14336_BUNDLE_SCAN=FALSE'
Write-Result ('GAME_ROOT=' + $GameRoot)
Write-Result ('BUNDLE_ROOT=' + $BundleRoot)
Write-Result ('OUTPUT=' + $Out)
Write-Result ('REFERENCE_COMMIT=' + $ReferenceCommit)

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
$Decoder = Join-Path $Work 'decode_vegetation_prototypes.py'
$ReferenceCsv = Join-Path $Work '04_STORAGE_PPTR_REFERENCES.csv'
$ExternalObjects = Join-Path $Work '09_EXTERNAL_OBJECTS.jsonl'
Invoke-WebRequest -UseBasicParsing -Uri ($RawBase + '/' + $DecoderRel) -OutFile $Decoder
Invoke-WebRequest -UseBasicParsing -Uri ($ReferenceRawBase + '04_STORAGE_PPTR_REFERENCES.csv') -OutFile $ReferenceCsv
Invoke-WebRequest -UseBasicParsing -Uri ($ReferenceRawBase + '09_EXTERNAL_OBJECTS.jsonl') -OutFile $ExternalObjects
foreach ($required in @($Decoder,$ReferenceCsv,$ExternalObjects)) {
    if (!(Test-Path -LiteralPath $required -PathType Leaf)) { throw ('REQUIRED_INPUT_DOWNLOAD_FAILED=' + $required) }
}
Write-Result ('DECODER_BYTES=' + (Get-Item -LiteralPath $Decoder).Length)
Write-Result ('REFERENCE_CSV_BYTES=' + (Get-Item -LiteralPath $ReferenceCsv).Length)
Write-Result ('EXTERNAL_OBJECTS_BYTES=' + (Get-Item -LiteralPath $ExternalObjects).Length)
Write-Result 'ODIN_FORMAT=Sirenix.Serialization.DataFormat.Binary'
Write-Result 'SCOPE=19 storage bundles + prior CAB owner map; read only referenced prefab component hierarchies'

if ($Python -eq 'py') {
    & py -3.11 $Decoder --root $BundleRoot --out $Out --reference-csv $ReferenceCsv --external-objects-jsonl $ExternalObjects
} else {
    & $Python $Decoder --root $BundleRoot --out $Out --reference-csv $ReferenceCsv --external-objects-jsonl $ExternalObjects
}
$scanExit = $LASTEXITCODE
Write-Result ('DECODER_EXIT_CODE=' + $scanExit)
if ($scanExit -ne 0) { throw ('ODIN_VEGETATION_PROTO_DECODE_FAILED_EXIT=' + $scanExit) }

$ProtoRows = @(Import-Csv -LiteralPath (Join-Path $Out '02_VEGETATION_PROTO_TYPES.csv')).Count
Write-Result ('PROTO_TYPE_ROWS=' + $ProtoRows)
if ($ProtoRows -eq 0) { throw 'NO_VEGETATION_PROTO_TYPES_DECODED' }

$PrefabScript = Join-Path $Work 'extract_referenced_prefab_components.py'
Invoke-WebRequest -UseBasicParsing -Uri ($RawBase + '/' + $PrefabScriptRel) -OutFile $PrefabScript
if (!(Test-Path -LiteralPath $PrefabScript -PathType Leaf)) { throw 'PREFAB_COMPONENT_SCRIPT_DOWNLOAD_FAILED' }
Write-Result 'THIRD_PASS=TARGETED_REFERENCED_PREFAB_COMPONENT_EXPANSION'
if ($Python -eq 'py') {
    & py -3.11 $PrefabScript --root $BundleRoot --out $Out --external-objects-jsonl $ExternalObjects
} else {
    & $Python $PrefabScript --root $BundleRoot --out $Out --external-objects-jsonl $ExternalObjects
}
$prefabExit = $LASTEXITCODE
Write-Result ('PREFAB_COMPONENT_EXIT_CODE=' + $prefabExit)
if ($prefabExit -ne 0) { throw ('REFERENCED_PREFAB_COMPONENT_EXPANSION_FAILED_EXIT=' + $prefabExit) }

$PrefabRows = @(Import-Csv -LiteralPath (Join-Path $Out '08_REFERENCED_PREFAB_GAMEOBJECTS.csv')).Count
$ComponentRows = @(Import-Csv -LiteralPath (Join-Path $Out '09_REFERENCED_PREFAB_COMPONENTS.csv')).Count
$PrefabCandidateRows = @(Import-Csv -LiteralPath (Join-Path $Out '11_REFERENCED_PREFAB_CANDIDATE_FIELDS.csv')).Count
Write-Result ('PREFAB_GAMEOBJECT_ROWS=' + $PrefabRows)
Write-Result ('PREFAB_COMPONENT_ROWS=' + $ComponentRows)
Write-Result ('PREFAB_CANDIDATE_FIELD_ROWS=' + $PrefabCandidateRows)
if ($PrefabRows -eq 0 -or $ComponentRows -eq 0) { throw 'NO_PREFAB_COMPONENT_DATA_EXTRACTED' }

$Files = Get-ChildItem -LiteralPath $Out -File -Recurse
$TooLarge = $Files | Where-Object { $_.Length -gt 100000000 }
if ($TooLarge) { throw 'OUTPUT_FILE_OVER_100MB' }
Write-Result ('OUTPUT_FILES=' + $Files.Count)
Write-Result ('OUTPUT_TOTAL_MB=' + [math]::Round((($Files | Measure-Object Length -Sum).Sum / 1MB),2))
$ProtoCsv = Join-Path $Out '02_VEGETATION_PROTO_TYPES.csv'
$StorageCsv = Join-Path $Out '01_ODIN_STORAGE_SUMMARY.csv'
if (!(Test-Path -LiteralPath $ProtoCsv) -or !(Test-Path -LiteralPath $StorageCsv)) { throw 'EXPECTED_ODIN_REPORTS_MISSING' }
$StorageRows = @(Import-Csv -LiteralPath $StorageCsv).Count
$ProtoRows = @(Import-Csv -LiteralPath $ProtoCsv).Count
Write-Result ('STORAGE_ROWS=' + $StorageRows)
Write-Result ('PROTO_TYPE_ROWS=' + $ProtoRows)
if ($StorageRows -lt 10) { throw ('EXPECTED_STORAGE_ROWS_NOT_FOUND=' + $StorageRows) }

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
& git -C $GitWork commit -m 'Publish decoded vegetation prototype data'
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
    $readbackDir = Split-Path -Parent $readback
    New-Item -ItemType Directory -Force -Path $readbackDir | Out-Null
    $rawUrl = 'https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research/' + $LocalCommit + '/' + $FolderRel + '/RESULTS_' + $RunTag + '/' + $remotePath
    Invoke-WebRequest -UseBasicParsing -Uri $rawUrl -OutFile $readback
    if ((Normalize-Text $file.FullName) -cne (Normalize-Text $readback)) {
        throw ('PUBLISHED_FILE_READBACK_MISMATCH=' + $remotePath)
    }
    $ReadbackMatches++
}
Write-Result ('READBACK_FILES_VERIFIED=' + $ReadbackMatches)
Write-Result ('READBACK_COMPLETE=' + ($ReadbackMatches -eq $Files.Count))
if ($ReadbackMatches -ne $Files.Count) { throw 'READBACK_COUNT_MISMATCH' }

$ReportUrl = 'https://github.com/voidboys322-debug/Aniimo-Research/tree/' + $LocalCommit + '/' + $FolderRel + '/RESULTS_' + $RunTag
Write-Result ('REPORT_URL=' + $ReportUrl)
Write-Result 'ODIN_VEGETATION_PROTO_DECODE=COMPLETE'
Write-Result 'GAME_FILES_MODIFIED=FALSE'
Write-Result 'PUBLISH_COMPLETE=TRUE'
try {
    Get-Content -LiteralPath $Report | Set-Clipboard
} catch {
    try { Get-Content -LiteralPath $Report | & clip.exe } catch {}
}
