$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$GameRoot='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$SearchRoot=Join-Path $GameRoot 'Aniimo_Data\StreamingAssets\cvs\res\uab\win'
$Folder='ResearchReports/ANIIMO_COUNTRY_VEGETATION_LINK_AUDIT_20261229'
$CodeCommit='90ff571f24193a31d3226881bdb5963ef79ca82a'
$InputCommit='534f8d4c918d2ba5a9ebb77ce7aca14275098c52'
$InputFolder=$Folder+'/RESULTS_PLATFORMDATA_OBJECTS_V6_20261229_100215_341'
$Raw='https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research'
$Repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$Work=Join-Path $env:TEMP 'ANIIMO_PLATFORMDATA_FULLSCAN_V7'
$Tag=Get-Date -Format 'yyyyMMdd_HHmmss_fff'
$Out=Join-Path $Work ('OUTPUT_'+$Tag)
$Scanner=Join-Path $Work 'inspect_platformdata_fullfile_objects_v7.py'
$TargetCsv=Join-Path $Work '01_TARGET_REFERENCE_INDEX.csv'
$HeaderCsv=Join-Path $Work '03_CAB_HEADER_MATCHES.csv'
$GitWork=Join-Path $env:TEMP ('ANIIMO_PLATFORMDATA_V7_REPO_'+$Tag)
$RepoOut=Join-Path $GitWork ($Folder.Replace('/','\')+'\RESULTS_PLATFORMDATA_FULLSCAN_V7_'+$Tag)
$Git=(Get-Command git.exe -ErrorAction Stop).Source
$Python=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
New-Item -ItemType Directory -Force -Path $Work | Out-Null
if(!(Test-Path $SearchRoot -PathType Container)){throw 'UAB_WIN_SEARCH_ROOT_NOT_FOUND'}
if(Get-Process -Name Aniimo -ErrorAction SilentlyContinue){throw 'CLOSE_ANIIMO_BEFORE_AUDIT'}
if(!(Test-Path $Python)){throw 'PYTHON311_NOT_FOUND'}
& $Python -c "import UnityPy; print('UNITYPY='+UnityPy.__version__)"
if($LASTEXITCODE -ne 0){throw 'UNITYPY_IMPORT_FAILED'}
Invoke-WebRequest -UseBasicParsing -Uri ($Raw+'/'+$CodeCommit+'/'+$Folder+'/inspect_platformdata_fullfile_objects_v7.py') -OutFile $Scanner
Invoke-WebRequest -UseBasicParsing -Uri ($Raw+'/'+$InputCommit+'/'+$InputFolder+'/01_TARGET_REFERENCE_INDEX.csv') -OutFile $TargetCsv
Invoke-WebRequest -UseBasicParsing -Uri ($Raw+'/'+$InputCommit+'/'+$InputFolder+'/03_CAB_HEADER_MATCHES.csv') -OutFile $HeaderCsv
if((Get-Item $Scanner).Length -lt 10000){throw 'SCANNER_DOWNLOAD_INVALID'}
if((Get-Item $TargetCsv).Length -lt 10000){throw 'TARGET_INPUT_DOWNLOAD_INVALID'}
if((Get-Item $HeaderCsv).Length -lt 500){throw 'HEADER_INPUT_DOWNLOAD_INVALID'}
& $Python -m py_compile $Scanner
if($LASTEXITCODE -ne 0){throw 'SCANNER_SYNTAX_FAILED'}
New-Item -ItemType Directory -Force -Path $Out | Out-Null
Write-Host ('DATE='+(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Write-Host 'MODE=READ_ONLY_PLATFORMDATA_FULLFILE_AND_OBJECT_PROBE_V7'
Write-Host 'GAME_FILES_MODIFIED=FALSE'
Write-Host 'GAME_PROCESS_ACCESSED=FALSE'
& $Python $Scanner --search-root $SearchRoot --target-csv $TargetCsv --header-csv $HeaderCsv --out $Out --workers 8
$Exit=$LASTEXITCODE
Write-Host ('SCANNER_EXIT_CODE='+$Exit)
if($Exit -ne 0){throw 'PLATFORMDATA_FULLFILE_PROBE_FAILED'}
$Files=@(Get-ChildItem -LiteralPath $Out -File | Sort-Object Name)
if($Files.Count -lt 7){throw 'EXPECTED_OUTPUTS_MISSING'}
if(@($Files|Where-Object {$_.Length -gt 100000000}).Count){throw 'OUTPUT_OVER_100MB'}
$ReportText=Get-Content -LiteralPath (Join-Path $Out '00_REPORT.txt') -Raw
if($ReportText -notmatch 'TARGET_PATHIDS=112'){throw 'EXPECTED_TARGET_COUNT_MISMATCH'}
& $Git clone --depth 1 --filter=blob:none --sparse --single-branch --branch 'aniimo-platformdata-fullscan-v7-20261229' $Repo $GitWork
if($LASTEXITCODE -ne 0){throw 'GIT_CLONE_FAILED'}
& $Git -C $GitWork config core.longpaths true
& $Git -C $GitWork sparse-checkout set --cone $Folder
& $Git -C $GitWork config user.name 'voidboys322-debug'
& $Git -C $GitWork config user.email 'voidboys322@gmail.com'
New-Item -ItemType Directory -Force -Path $RepoOut | Out-Null
foreach($f in $Files){Copy-Item -LiteralPath $f.FullName -Destination $RepoOut -Force}
& $Git -C $GitWork add -- $Folder
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
& $Git -C $GitWork commit -m 'Publish full-file PlatformData object diagnostics V7'
if($LASTEXITCODE -ne 0){throw 'GIT_COMMIT_FAILED'}
$Local=(& $Git -C $GitWork rev-parse HEAD).Trim()
if(@(& $Git -C $GitWork status --porcelain).Count){throw 'GIT_WORKTREE_NOT_CLEAN'}
$Publish='aniimo-platformdata-fullscan-v7-'+$Tag
& $Git -C $GitWork push origin ('HEAD:refs/heads/'+$Publish)
if($LASTEXITCODE -ne 0){throw 'GIT_PUSH_FAILED'}
$RemoteLines=@(& $Git -C $GitWork ls-remote origin ('refs/heads/'+$Publish))
if(!$RemoteLines.Count){throw 'GIT_LS_REMOTE_FAILED'}
$Remote=($RemoteLines[0] -split '\s+')[0]
if($Local -ne $Remote){throw 'REMOTE_HASH_MISMATCH'}
$Readback=Join-Path $Work ('READBACK_'+$Tag)
New-Item -ItemType Directory -Force -Path $Readback | Out-Null
$Verified=0
foreach($f in $Files){
 $dst=Join-Path $Readback $f.Name
 Invoke-WebRequest -UseBasicParsing -Uri ($Raw+'/'+$Local+'/'+$Folder+'/RESULTS_PLATFORMDATA_FULLSCAN_V7_'+$Tag+'/'+$f.Name) -OutFile $dst
 $a=[IO.File]::ReadAllText($f.FullName).Replace(([string][char]13+[string][char]10),[string][char]10).Replace([string][char]13,[string][char]10)
 $b=[IO.File]::ReadAllText($dst).Replace(([string][char]13+[string][char]10),[string][char]10).Replace([string][char]13,[string][char]10)
 if($a -cne $b){throw ('READBACK_TEXT_MISMATCH='+$f.Name)}
 $Verified++
}
Write-Host ('PUBLISH_BRANCH='+$Publish)
Write-Host ('LOCAL_COMMIT='+$Local)
Write-Host ('REMOTE_COMMIT='+$Remote)
Write-Host ('HASH_MATCH='+($Local -eq $Remote))
Write-Host ('FILES_PUBLISHED='+$Files.Count)
Write-Host ('READBACK_FILES_VERIFIED='+$Verified)
Write-Host ('REPORT_URL=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$Local+'/'+$Folder+'/RESULTS_PLATFORMDATA_FULLSCAN_V7_'+$Tag)
Write-Host 'PLATFORMDATA_FULLFILE_OBJECT_PROBE_V7_COMPLETE=TRUE'
Write-Host 'GAME_FILES_MODIFIED=FALSE'
try{Get-Content -LiteralPath (Join-Path $Out '00_REPORT.txt') | Set-Clipboard}catch{}
