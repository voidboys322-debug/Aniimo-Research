$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$GameRoot='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$SearchRoot=Join-Path $GameRoot 'Aniimo_Data\StreamingAssets\cvs\res\uab\win'
$Folder='ResearchReports/ANIIMO_COUNTRY_VEGETATION_LINK_AUDIT_20261229'
$CodeCommit='9f649a9d769e0cffddb052b47ebd76026a702a31'
$V11Commit='397552f8dac2d52239266c97f0aa64dc06de74f1'
$V10Commit='6423b3ebf9df9f0f19ad9e9183a6ac009f26d6e9'
$V11Folder=$Folder+'/RESULTS_GRASS_SHADER_TEXTURE_GEOMETRY_V11_20261229_104611_638'
$V10Folder=$Folder+'/RESULTS_GRASS_MESH_MATERIAL_V10_20261229_103531_960'
$Raw='https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research'
$Repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$Work=Join-Path $env:TEMP 'ANIIMO_GRASS_STREAMED_MESH_TEXTURE_V12'
$Tag=Get-Date -Format 'yyyyMMdd_HHmmss_fff'
$Out=Join-Path $Work ('OUTPUT_'+$Tag)
$Scanner=Join-Path $Work 'inspect_grass_streamed_mesh_texture_v12.py'
$MeshCsv=Join-Path $Work '05_MESH_VERTEX_BUFFER_SUMMARY.csv'
$ChannelCsv=Join-Path $Work '06_MESH_VERTEX_CHANNELS.csv'
$ResolvedCsv=Join-Path $Work '04_RESOLVED_SHADER_TEXTURE_OBJECTS.csv'
$MaterialCsv=Join-Path $Work '01_GRASS_OBJECT_DETAILS.csv'
$GitWork=Join-Path $env:TEMP ('ANIIMO_GRASS_STREAMED_MESH_TEXTURE_V12_REPO_'+$Tag)
$RepoOut=Join-Path $GitWork ($Folder.Replace('/','\')+'\RESULTS_GRASS_STREAMED_MESH_TEXTURE_V12_'+$Tag)
$Git=(Get-Command git.exe -ErrorAction Stop).Source
$Python=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
New-Item -ItemType Directory -Force -Path $Work | Out-Null
if(!(Test-Path $SearchRoot -PathType Container)){throw 'UAB_WIN_SEARCH_ROOT_NOT_FOUND'}
if(Get-Process -Name Aniimo -ErrorAction SilentlyContinue){throw 'CLOSE_ANIIMO_BEFORE_AUDIT'}
if(!(Test-Path $Python)){throw 'PYTHON311_NOT_FOUND'}
& $Python -c "import UnityPy; print('UNITYPY='+UnityPy.__version__)"
if($LASTEXITCODE -ne 0){throw 'UNITYPY_IMPORT_FAILED'}
Invoke-WebRequest -UseBasicParsing -Uri ($Raw+'/'+$CodeCommit+'/'+$Folder+'/inspect_grass_streamed_mesh_texture_v12.py') -OutFile $Scanner
Invoke-WebRequest -UseBasicParsing -Uri ($Raw+'/'+$V11Commit+'/'+$V11Folder+'/05_MESH_VERTEX_BUFFER_SUMMARY.csv') -OutFile $MeshCsv
Invoke-WebRequest -UseBasicParsing -Uri ($Raw+'/'+$V11Commit+'/'+$V11Folder+'/06_MESH_VERTEX_CHANNELS.csv') -OutFile $ChannelCsv
Invoke-WebRequest -UseBasicParsing -Uri ($Raw+'/'+$V11Commit+'/'+$V11Folder+'/04_RESOLVED_SHADER_TEXTURE_OBJECTS.csv') -OutFile $ResolvedCsv
Invoke-WebRequest -UseBasicParsing -Uri ($Raw+'/'+$V10Commit+'/'+$V10Folder+'/01_GRASS_OBJECT_DETAILS.csv') -OutFile $MaterialCsv
if((Get-Item $Scanner).Length -lt 15000){throw 'SCANNER_DOWNLOAD_INVALID'}
if((Get-Item $MeshCsv).Length -lt 30000){throw 'MESH_INPUT_DOWNLOAD_INVALID'}
if((Get-Item $ChannelCsv).Length -lt 50000){throw 'CHANNEL_INPUT_DOWNLOAD_INVALID'}
if((Get-Item $ResolvedCsv).Length -lt 100000){throw 'RESOLVED_INPUT_DOWNLOAD_INVALID'}
if((Get-Item $MaterialCsv).Length -lt 5000){throw 'MATERIAL_INPUT_DOWNLOAD_INVALID'}
& $Python -m py_compile $Scanner
if($LASTEXITCODE -ne 0){throw 'SCANNER_SYNTAX_FAILED'}
New-Item -ItemType Directory -Force -Path $Out | Out-Null
Write-Host ('DATE='+(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Write-Host 'MODE=READ_ONLY_STREAMED_GRASS_MESH_AND_TEXTURE_ANALYSIS_V12'
Write-Host 'GAME_FILES_MODIFIED=FALSE'
Write-Host 'GAME_PROCESS_ACCESSED=FALSE'
& $Python $Scanner --search-root $SearchRoot --mesh-csv $MeshCsv --channel-csv $ChannelCsv --resolved-csv $ResolvedCsv --material-csv $MaterialCsv --out $Out
if($LASTEXITCODE -ne 0){throw 'STREAMED_GRASS_MESH_TEXTURE_ANALYSIS_FAILED'}
$Files=@(Get-ChildItem -LiteralPath $Out -File | Sort-Object Name)
if($Files.Count -ne 9){throw ('EXPECTED_9_OUTPUT_FILES_FOUND='+$Files.Count)}
if(@($Files|Where-Object {$_.Length -gt 100000000}).Count){throw 'OUTPUT_OVER_100MB'}
$ReportText=Get-Content -LiteralPath (Join-Path $Out '00_REPORT.txt') -Raw
if($ReportText -notmatch 'ANIIMO STREAMED GRASS MESH \+ TEXTURE ANALYSIS V12'){throw 'REPORT_HEADER_INVALID'}
& $Git clone --depth 1 --filter=blob:none --sparse --single-branch --branch 'aniimo-grass-streamed-mesh-texture-analysis-v12-20261229' $Repo $GitWork
if($LASTEXITCODE -ne 0){throw 'GIT_CLONE_FAILED'}
& $Git -C $GitWork config core.longpaths true
& $Git -C $GitWork sparse-checkout set --cone $Folder
& $Git -C $GitWork config user.name 'voidboys322-debug'
& $Git -C $GitWork config user.email 'voidboys322@gmail.com'
New-Item -ItemType Directory -Force -Path $RepoOut | Out-Null
foreach($f in $Files){Copy-Item -LiteralPath $f.FullName -Destination $RepoOut -Force}
& $Git -C $GitWork add -- $Folder
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
& $Git -C $GitWork commit -m 'Publish streamed grass mesh and texture analysis V12'
if($LASTEXITCODE -ne 0){throw 'GIT_COMMIT_FAILED'}
$Local=(& $Git -C $GitWork rev-parse HEAD).Trim()
if(@(& $Git -C $GitWork status --porcelain).Count){throw 'GIT_WORKTREE_NOT_CLEAN'}
$Publish='aniimo-grass-streamed-mesh-texture-v12-'+$Tag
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
 Invoke-WebRequest -UseBasicParsing -Uri ($Raw+'/'+$Local+'/'+$Folder+'/RESULTS_GRASS_STREAMED_MESH_TEXTURE_V12_'+$Tag+'/'+$f.Name) -OutFile $dst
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
Write-Host ('REPORT_URL=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$Local+'/'+$Folder+'/RESULTS_GRASS_STREAMED_MESH_TEXTURE_V12_'+$Tag)
Write-Host 'STREAMED_GRASS_MESH_TEXTURE_V12_COMPLETE=TRUE'
Write-Host 'GAME_FILES_MODIFIED=FALSE'
try{Get-Content -LiteralPath (Join-Path $Out '00_REPORT.txt') | Set-Clipboard}catch{}
