$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$GameRoot='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$SearchRoot=Join-Path $GameRoot 'Aniimo_Data\StreamingAssets\cvs\res\uab\win'
$Folder='ResearchReports/ANIIMO_COUNTRY_VEGETATION_LINK_AUDIT_20261229'
$CodeCommit='211ee2ba93a02229e385f90aa5f9606be27bc56f'
$InputCommit='2cc2f89a1f5dc6448fc7aadb74330cf16804b1f7'
$InputFolder=$Folder+'/RESULTS_PLATFORMDATA_PATH_INDEX_V8_20261229_101717_034'
$Raw='https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research'
$Repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$Work=Join-Path $env:TEMP 'ANIIMO_PLATFORMDATA_CONTAINER_POINTERS_V9'
$Tag=Get-Date -Format 'yyyyMMdd_HHmmss_fff'
$Out=Join-Path $Work ('OUTPUT_'+$Tag)
$Scanner=Join-Path $Work 'inspect_assetbundle_container_pointers_v9.py'
$ResourceCsv=Join-Path $Work '01_RESOURCE_PATH_INDEX.csv'
$ContainerCsv=Join-Path $Work '03_ASSETBUNDLE_CONTAINER_PATH_MATCHES.csv'
$GitWork=Join-Path $env:TEMP ('ANIIMO_PLATFORMDATA_V9_REPO_'+$Tag)
$RepoOut=Join-Path $GitWork ($Folder.Replace('/','\')+'\RESULTS_PLATFORMDATA_CONTAINER_POINTERS_V9_'+$Tag)
$Git=(Get-Command git.exe -ErrorAction Stop).Source
$Python=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
New-Item -ItemType Directory -Force -Path $Work | Out-Null
if(!(Test-Path $SearchRoot -PathType Container)){throw 'UAB_WIN_SEARCH_ROOT_NOT_FOUND'}
if(Get-Process -Name Aniimo -ErrorAction SilentlyContinue){throw 'CLOSE_ANIIMO_BEFORE_AUDIT'}
if(!(Test-Path $Python)){throw 'PYTHON311_NOT_FOUND'}
& $Python -c "import UnityPy; print('UNITYPY='+UnityPy.__version__)"
if($LASTEXITCODE -ne 0){throw 'UNITYPY_IMPORT_FAILED'}
Invoke-WebRequest -UseBasicParsing -Uri ($Raw+'/'+$CodeCommit+'/'+$Folder+'/inspect_assetbundle_container_pointers_v9.py') -OutFile $Scanner
Invoke-WebRequest -UseBasicParsing -Uri ($Raw+'/'+$InputCommit+'/'+$InputFolder+'/01_RESOURCE_PATH_INDEX.csv') -OutFile $ResourceCsv
Invoke-WebRequest -UseBasicParsing -Uri ($Raw+'/'+$InputCommit+'/'+$InputFolder+'/03_ASSETBUNDLE_CONTAINER_PATH_MATCHES.csv') -OutFile $ContainerCsv
if((Get-Item $Scanner).Length -lt 12000){throw 'SCANNER_DOWNLOAD_INVALID'}
if((Get-Item $ResourceCsv).Length -lt 100000){throw 'RESOURCE_INDEX_INPUT_DOWNLOAD_INVALID'}
if((Get-Item $ContainerCsv).Length -lt 50000){throw 'CONTAINER_HITS_INPUT_DOWNLOAD_INVALID'}
& $Python -m py_compile $Scanner
if($LASTEXITCODE -ne 0){throw 'SCANNER_SYNTAX_FAILED'}
New-Item -ItemType Directory -Force -Path $Out | Out-Null
Write-Host ('DATE='+(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Write-Host 'MODE=READ_ONLY_ASSETBUNDLE_CONTAINER_PPTR_RESOLUTION_V9'
Write-Host 'GAME_FILES_MODIFIED=FALSE'
Write-Host 'GAME_PROCESS_ACCESSED=FALSE'
& $Python $Scanner --search-root $SearchRoot --resource-index $ResourceCsv --container-hits $ContainerCsv --out $Out --workers 10
$Exit=$LASTEXITCODE
Write-Host ('SCANNER_EXIT_CODE='+$Exit)
if($Exit -ne 0){throw 'ASSETBUNDLE_CONTAINER_POINTER_RESOLUTION_FAILED'}
$Files=@(Get-ChildItem -LiteralPath $Out -File | Sort-Object Name)
if($Files.Count -lt 8){throw 'EXPECTED_OUTPUTS_MISSING'}
if(@($Files|Where-Object {$_.Length -gt 100000000}).Count){throw 'OUTPUT_OVER_100MB'}
$ReportText=Get-Content -LiteralPath (Join-Path $Out '00_REPORT.txt') -Raw
if($ReportText -notmatch 'RESOURCE_PATHS=990'){throw 'RESOURCE_PATH_INPUT_COUNT_MISMATCH'}
& $Git clone --depth 1 --filter=blob:none --sparse --single-branch --branch 'aniimo-platformdata-container-pointers-v9-20261229' $Repo $GitWork
if($LASTEXITCODE -ne 0){throw 'GIT_CLONE_FAILED'}
& $Git -C $GitWork config core.longpaths true
& $Git -C $GitWork sparse-checkout set --cone $Folder
& $Git -C $GitWork config user.name 'voidboys322-debug'
& $Git -C $GitWork config user.email 'voidboys322@gmail.com'
New-Item -ItemType Directory -Force -Path $RepoOut | Out-Null
foreach($f in $Files){Copy-Item -LiteralPath $f.FullName -Destination $RepoOut -Force}
& $Git -C $GitWork add -- $Folder
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
& $Git -C $GitWork commit -m 'Publish AssetBundle container pointer resolution V9'
if($LASTEXITCODE -ne 0){throw 'GIT_COMMIT_FAILED'}
$Local=(& $Git -C $GitWork rev-parse HEAD).Trim()
if(@(& $Git -C $GitWork status --porcelain).Count){throw 'GIT_WORKTREE_NOT_CLEAN'}
$Publish='aniimo-platformdata-container-pointers-v9-'+$Tag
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
 Invoke-WebRequest -UseBasicParsing -Uri ($Raw+'/'+$Local+'/'+$Folder+'/RESULTS_PLATFORMDATA_CONTAINER_POINTERS_V9_'+$Tag+'/'+$f.Name) -OutFile $dst
 $a=[regex]::Replace([IO.File]::ReadAllText($f.FullName),'\r\n?',[string][char]10)
 $b=[regex]::Replace([IO.File]::ReadAllText($dst),'\r\n?',[string][char]10)
 if($a -cne $b){throw ('READBACK_TEXT_MISMATCH='+$f.Name)}
 $Verified++
}
Write-Host ('PUBLISH_BRANCH='+$Publish)
Write-Host ('LOCAL_COMMIT='+$Local)
Write-Host ('REMOTE_COMMIT='+$Remote)
Write-Host ('HASH_MATCH='+($Local -eq $Remote))
Write-Host ('FILES_PUBLISHED='+$Files.Count)
Write-Host ('READBACK_FILES_VERIFIED='+$Verified)
Write-Host ('REPORT_URL=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$Local+'/'+$Folder+'/RESULTS_PLATFORMDATA_CONTAINER_POINTERS_V9_'+$Tag)
Write-Host 'ASSETBUNDLE_CONTAINER_POINTER_RESOLUTION_V9_COMPLETE=TRUE'
Write-Host 'GAME_FILES_MODIFIED=FALSE'
try{Get-Content -LiteralPath (Join-Path $Out '00_REPORT.txt') | Set-Clipboard}catch{}
