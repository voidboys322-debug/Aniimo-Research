$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$sha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$code='35383f5b9f10bd0f1eec558cc5152340a1875cb1'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$raw='https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G22_'+$tag)
$out=Join-Path $work 'OUT'
$repoDir=Join-Path $work 'R'
$scan=Join-Path $work 'GA22.py'
$git=(Get-Command git.exe -ErrorAction Stop).Source
$py=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
if(!(Test-Path $dll -PathType Leaf)){throw 'GAMEASSEMBLY_MISSING'}
if(!(Test-Path $meta -PathType Leaf)){throw 'METADATA_MISSING'}
$proc=Get-Process -Name Aniimo -ErrorAction SilentlyContinue | Select-Object -First 1
if(!$proc){throw 'OPEN_ANIIMO_AND_LOAD_A_SCENE'}
if(!(Test-Path $py)){throw 'PYTHON311_MISSING'}
$actual=(Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()
if($actual -ne $sha){throw ('GAMEASSEMBLY_HASH_CHANGED='+$actual)}
& $py -c "import capstone;print('CAPSTONE='+capstone.__version__)"
if($LASTEXITCODE -ne 0){throw 'CAPSTONE_MISSING'}
New-Item -ItemType Directory -Force -Path $work,$out | Out-Null
Invoke-WebRequest -UseBasicParsing -Uri ($raw+'/'+$code+'/R/GA22.py') -OutFile $scan
if((Get-Item $scan).Length -lt 10000){throw 'SCANNER_BAD'}
& $py -m py_compile $scan
if($LASTEXITCODE -ne 0){throw 'SCANNER_SYNTAX'}
& $py $scan --dll $dll --out $out --pid $proc.Id --workers 7
if($LASTEXITCODE -ne 0){throw 'SCAN_FAILED'}
$files=@(Get-ChildItem -LiteralPath $out -File | Sort-Object Name)
if($files.Count -ne 7){throw ('REPORT_COUNT='+$files.Count)}
if(@($files | Where-Object {$_.Length -gt 100000000}).Count){throw 'FILE_OVER_100MB'}
$report=Get-Content -LiteralPath (Join-Path $out '00.txt') -Raw
if($report -notmatch [regex]::Escape($sha)){throw 'REPORT_HASH_BAD'}
& $git clone --depth 1 --filter=blob:none --sparse --single-branch --branch 'ga22' $repo $repoDir
if($LASTEXITCODE -ne 0){throw 'CLONE_FAILED'}
& $git -C $repoDir config core.longpaths true
& $git -C $repoDir sparse-checkout set --cone R
& $git -C $repoDir config user.name 'voidboys322-debug'
& $git -C $repoDir config user.email 'voidboys322@gmail.com'
$dest=Join-Path $repoDir ('R\O22_'+$tag)
New-Item -ItemType Directory -Force -Path $dest | Out-Null
foreach($f in $files){Copy-Item -LiteralPath $f.FullName -Destination $dest}
& $git -C $repoDir add -- R
if($LASTEXITCODE -ne 0){throw 'ADD_FAILED'}
& $git -C $repoDir commit -m 'Publish dynamic GameAssembly map GA22'
if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $repoDir rev-parse HEAD).Trim()
if(@(& $git -C $repoDir status --porcelain).Count){throw 'WORKTREE_DIRTY'}
$branch='ga22-'+$tag
& $git -C $repoDir push origin ('HEAD:refs/heads/'+$branch)
if($LASTEXITCODE -ne 0){throw 'PUSH_FAILED'}
$lines=@(& $git -C $repoDir ls-remote origin ('refs/heads/'+$branch))
if(!$lines.Count){throw 'REMOTE_MISSING'}
$remote=($lines[0] -split '\s+')[0]
if($local -ne $remote){throw 'COMMIT_HASH_MISMATCH'}
$back=Join-Path $work 'BACK'
New-Item -ItemType Directory -Force -Path $back | Out-Null
$verified=0
foreach($f in $files){
 $dst=Join-Path $back $f.Name
 Invoke-WebRequest -UseBasicParsing -Uri ($raw+'/'+$local+'/R/O22_'+$tag+'/'+$f.Name) -OutFile $dst
 $a=[IO.File]::ReadAllText($f.FullName)
 $b=[IO.File]::ReadAllText($dst)
 $a=[regex]::Replace($a,'\r\n?',([string][char]10))
 $b=[regex]::Replace($b,'\r\n?',([string][char]10))
 if($a -cne $b){throw ('READBACK_DIFF='+$f.Name)}
 $verified++
}
Write-Host ('BRANCH='+$branch)
Write-Host ('LOCAL='+$local)
Write-Host ('REMOTE='+$remote)
Write-Host 'HASH_MATCH=True'
Write-Host ('FILES='+$files.Count)
Write-Host ('READBACK='+$verified)
Write-Host ('REPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/R/O22_'+$tag)
Write-Host 'GA22_COMPLETE=True'
try{$report | Set-Clipboard}catch{}
