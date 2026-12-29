$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$GameRoot='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$GameAssembly=Join-Path $GameRoot 'GameAssembly.dll'
$Folder='ResearchReports/ANIIMO_COUNTRY_VEGETATION_LINK_AUDIT_20261229'
$CodeCommit='a556a4da1ed6c6ee9a3cc6469bf46592e9736b03'
$ExpectedSha='74504bbf1935d68c1d534387350cfc8a162c9d94451f5fad2aaafda8b54cd242'
$Raw='https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research'
$Repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$Work=Join-Path $env:TEMP 'ANIIMO_VEGETATION_CULL_DENSITY_RUNTIME_V14'
$Tag=Get-Date -Format 'yyyyMMdd_HHmmss_fff'
$Out=Join-Path $Work ('OUTPUT_'+$Tag)
$Scanner=Join-Path $Work 'inspect_vegetation_cull_density_runtime_v14.py'
$GitWork=Join-Path $env:TEMP ('ANIIMO_VEGETATION_CULL_DENSITY_RUNTIME_V14_REPO_'+$Tag)
$RepoOut=Join-Path $GitWork ($Folder.Replace('/','\')+'\RESULTS_VEGETATION_CULL_DENSITY_RUNTIME_V14_'+$Tag)
$Git=(Get-Command git.exe -ErrorAction Stop).Source
$Python=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
New-Item -ItemType Directory -Force -Path $Work | Out-Null
if(!(Test-Path $GameAssembly -PathType Leaf)){throw 'GAMEASSEMBLY_NOT_FOUND='+$GameAssembly}
if(Get-Process -Name Aniimo -ErrorAction SilentlyContinue){throw 'CLOSE_ANIIMO_BEFORE_NATIVE_SCAN'}
if(!(Test-Path $Python)){throw 'PYTHON311_NOT_FOUND'}
& $Python -c "import capstone; print('CAPSTONE='+capstone.__version__)"
if($LASTEXITCODE -ne 0){throw 'CAPSTONE_IMPORT_FAILED'}
$Hash=(Get-FileHash -LiteralPath $GameAssembly -Algorithm SHA256).Hash.ToLowerInvariant()
if($Hash -ne $ExpectedSha){throw ('GAMEASSEMBLY_SHA256_MISMATCH='+$Hash)}
Invoke-WebRequest -UseBasicParsing -Uri ($Raw+'/'+$CodeCommit+'/'+$Folder+'/inspect_vegetation_cull_density_runtime_v14.py') -OutFile $Scanner
if((Get-Item $Scanner).Length -lt 9000){throw 'SCANNER_DOWNLOAD_INVALID'}
& $Python -m py_compile $Scanner
if($LASTEXITCODE -ne 0){throw 'SCANNER_SYNTAX_FAILED'}
New-Item -ItemType Directory -Force -Path $Out | Out-Null
Write-Host ('DATE='+(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Write-Host 'MODE=READ_ONLY_VEGETATION_CULL_DENSITY_RUNTIME_V14'
Write-Host ('GAMEASSEMBLY_SHA256='+$Hash)
Write-Host 'GAME_FILES_MODIFIED=FALSE'
Write-Host 'GAME_PROCESS_ACCESSED=FALSE'
& $Python $Scanner --dll $GameAssembly --out $Out
if($LASTEXITCODE -ne 0){throw 'VEGETATION_DENSITY_NATIVE_DISASSEMBLY_FAILED'}
$Files=@(Get-ChildItem -LiteralPath $Out -File | Sort-Object Name)
if($Files.Count -ne 6){throw ('EXPECTED_6_REPORT_FILES_FOUND='+$Files.Count)}
if(@($Files|Where-Object {$_.Length -gt 100000000}).Count){throw 'OUTPUT_OVER_100MB'}
$Report=Get-Content -LiteralPath (Join-Path $Out '00_REPORT.txt') -Raw
if($Report -notmatch [regex]::Escape($ExpectedSha)){throw 'REPORT_GAMEASSEMBLY_HASH_MISMATCH'}
if($Report -notmatch 'GAME_FILES_MODIFIED=FALSE'){throw 'READ_ONLY_FLAG_MISSING'}
& $Git clone --depth 1 --filter=blob:none --sparse --single-branch --branch 'aniimo-vegetation-cull-density-runtime-v14-20261229' $Repo $GitWork
if($LASTEXITCODE -ne 0){throw 'GIT_CLONE_FAILED'}
& $Git -C $GitWork config core.longpaths true
& $Git -C $GitWork sparse-checkout set --cone $Folder
& $Git -C $GitWork config user.name 'voidboys322-debug'
& $Git -C $GitWork config user.email 'voidboys322@gmail.com'
New-Item -ItemType Directory -Force -Path $RepoOut | Out-Null
foreach($f in $Files){Copy-Item -LiteralPath $f.FullName -Destination $RepoOut -Force}
& $Git -C $GitWork add -- $Folder
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
& $Git -C $GitWork commit -m 'Publish vegetation cull density runtime crosswalk V14'
if($LASTEXITCODE -ne 0){throw 'GIT_COMMIT_FAILED'}
$Local=(& $Git -C $GitWork rev-parse HEAD).Trim()
if(@(& $Git -C $GitWork status --porcelain).Count){throw 'GIT_WORKTREE_NOT_CLEAN'}
$Publish='aniimo-vegetation-cull-density-runtime-v14-'+$Tag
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
 Invoke-WebRequest -UseBasicParsing -Uri ($Raw+'/'+$Local+'/'+$Folder+'/RESULTS_VEGETATION_CULL_DENSITY_RUNTIME_V14_'+$Tag+'/'+$f.Name) -OutFile $dst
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
Write-Host ('REPORT_URL=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$Local+'/'+$Folder+'/RESULTS_VEGETATION_CULL_DENSITY_RUNTIME_V14_'+$Tag)
Write-Host 'VEGETATION_CULL_DENSITY_RUNTIME_V14_COMPLETE=TRUE'
Write-Host 'GAME_FILES_MODIFIED=FALSE'
try{Get-Content -LiteralPath (Join-Path $Out '00_REPORT.txt') | Set-Clipboard}catch{}
