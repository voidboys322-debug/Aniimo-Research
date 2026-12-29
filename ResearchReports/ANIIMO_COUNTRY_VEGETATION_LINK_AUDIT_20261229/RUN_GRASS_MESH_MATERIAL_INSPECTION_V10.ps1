$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$GameRoot='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$SearchRoot=Join-Path $GameRoot 'Aniimo_Data\StreamingAssets\cvs\res\uab\win'
$Folder='ResearchReports/ANIIMO_COUNTRY_VEGETATION_LINK_AUDIT_20261229'
$CodeCommit='e7f9feb09d51edb19d20465acedccc68930aa5fe'
$InputCommit='e7da902b6d401916dbb6242634ccb12a1d0eb877'
$InputFolder=$Folder+'/RESULTS_PLATFORMDATA_CONTAINER_POINTERS_V9_20261229_102743_118'
$Raw='https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research'
$Repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$Work=Join-Path $env:TEMP 'ANIIMO_GRASS_MESH_MATERIAL_V10'
$Tag=Get-Date -Format 'yyyyMMdd_HHmmss_fff'
$Out=Join-Path $Work ('OUTPUT_'+$Tag)
$Scanner=Join-Path $Work 'inspect_grass_mesh_materials_v10.py'
$PointerCsv=Join-Path $Work '01_CONTAINER_RESOURCE_POINTERS.csv'
$GitWork=Join-Path $env:TEMP ('ANIIMO_GRASS_MESH_MATERIAL_V10_REPO_'+$Tag)
$RepoOut=Join-Path $GitWork ($Folder.Replace('/','\\')+'\RESULTS_GRASS_MESH_MATERIAL_V10_'+$Tag)
$Git=(Get-Command git.exe -ErrorAction Stop).Source
$Python=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
New-Item -ItemType Directory -Force -Path $Work | Out-Null
if(!(Test-Path $SearchRoot -PathType Container)){throw 'UAB_WIN_SEARCH_ROOT_NOT_FOUND'}
if(Get-Process -Name Aniimo -ErrorAction SilentlyContinue){throw 'CLOSE_ANIIMO_BEFORE_AUDIT'}
if(!(Test-Path $Python)){throw 'PYTHON311_NOT_FOUND'}
& $Python -c "import UnityPy; print('UNITYPY='+UnityPy.__version__)"
if($LASTEXITCODE -ne 0){throw 'UNITYPY_IMPORT_FAILED'}
Invoke-WebRequest -UseBasicParsing -Uri ($Raw+'/'+$CodeCommit+'/'+$Folder+'/inspect_grass_mesh_materials_v10.py') -OutFile $Scanner
Invoke-WebRequest -UseBasicParsing -Uri ($Raw+'/'+$InputCommit+'/'+$InputFolder+'/01_CONTAINER_RESOURCE_POINTERS.csv') -OutFile $PointerCsv
if((Get-Item $Scanner).Length -lt 5000){throw 'SCANNER_DOWNLOAD_INVALID'}
if((Get-Item $PointerCsv).Length -lt 100000){throw 'POINTER_INPUT_DOWNLOAD_INVALID'}
& $Python -m py_compile $Scanner
if($LASTEXITCODE -ne 0){throw 'SCANNER_SYNTAX_FAILED'}
New-Item -ItemType Directory -Force -Path $Out | Out-Null
Write-Host ('DATE='+(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Write-Host 'MODE=READ_ONLY_GRASS_MESH_MATERIAL_INSPECTION_V10'
Write-Host 'GAME_FILES_MODIFIED=FALSE'
Write-Host 'GAME_PROCESS_ACCESSED=FALSE'
& $Python $Scanner --pointer-csv $PointerCsv --out $Out
if($LASTEXITCODE -ne 0){throw 'GRASS_OBJECT_INSPECTION_FAILED'}
$Files=@(Get-ChildItem -LiteralPath $Out -File | Sort-Object Name)
if($Files.Count -ne 3){throw 'EXPECTED_OUTPUTS_MISSING'}
if(@($Files|Where-Object {$_.Length -gt 100000000}).Count){throw 'OUTPUT_OVER_100MB'}
$ReportText=Get-Content -LiteralPath (Join-Path $Out '00_REPORT.txt') -Raw
if($ReportText -notmatch 'GRASS_POINTER_ROWS=76'){throw 'GRASS_POINTER_INPUT_COUNT_MISMATCH'}
& $Git clone --depth 1 --filter=blob:none --sparse --single-branch --branch 'aniimo-grass-mesh-material-inspection-v10-20261229' $Repo $GitWork
if($LASTEXITCODE -ne 0){throw 'GIT_CLONE_FAILED'}
& $Git -C $GitWork config core.longpaths true
& $Git -C $GitWork sparse-checkout set --cone $Folder
& $Git -C $GitWork config user.name 'voidboys322-debug'
& $Git -C $GitWork config user.email 'voidboys322@gmail.com'
New-Item -ItemType Directory -Force -Path $RepoOut | Out-Null
foreach($f in $Files){Copy-Item -LiteralPath $f.FullName -Destination $RepoOut -Force}
& $Git -C $GitWork add -- $Folder
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
& $Git -C $GitWork commit -m 'Publish grass mesh and material inspection V10'
if($LASTEXITCODE -ne 0){throw 'GIT_COMMIT_FAILED'}
$Local=(& $Git -C $GitWork rev-parse HEAD).Trim()
if(@(& $Git -C $GitWork status --porcelain).Count){throw 'GIT_WORKTREE_NOT_CLEAN'}
$Publish='aniimo-grass-mesh-material-inspection-v10-'+$Tag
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
 Invoke-WebRequest -UseBasicParsing -Uri ($Raw+'/'+$Local+'/'+$Folder+'/RESULTS_GRASS_MESH_MATERIAL_V10_'+$Tag+'/'+$f.Name) -OutFile $dst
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
Write-Host ('REPORT_URL=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$Local+'/'+$Folder+'/RESULTS_GRASS_MESH_MATERIAL_V10_'+$Tag)
Write-Host 'GRASS_MESH_MATERIAL_INSPECTION_V10_COMPLETE=TRUE'
Write-Host 'GAME_FILES_MODIFIED=FALSE'
try{Get-Content -LiteralPath (Join-Path $Out '00_REPORT.txt') | Set-Clipboard}catch{}
