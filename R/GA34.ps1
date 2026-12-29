$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$sha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$metaSha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$code='8410995cb2f975fb5bc573ccbad8ef61cf6a71c8'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$raw='https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G34_'+$tag)
$out=Join-Path $work 'OUT'
$repoDir=Join-Path $work 'R'
$scan=Join-Path $work 'GA34.py'
$git=(Get-Command git.exe -ErrorAction Stop).Source
$py=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
if(!(Test-Path $dll -PathType Leaf)){throw 'GAMEASSEMBLY_MISSING'}
if(!(Test-Path $meta -PathType Leaf)){throw 'GLOBAL_METADATA_MISSING'}
if(!(Test-Path $py)){throw 'PYTHON311_MISSING'}
$proc=Get-Process -Name 'Aniimo' -ErrorAction SilentlyContinue | Sort-Object Id | Select-Object -First 1
if(!$proc){throw 'START_ANIIMO_AND_RETRY'}
$actual=(Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()
if($actual -ne $sha){throw ('GAMEASSEMBLY_HASH_CHANGED='+$actual)}
$metaActual=(Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant()
if($metaActual -ne $metaSha){throw ('GLOBAL_METADATA_HASH_CHANGED='+$metaActual)}
& $py -c "import capstone;print('CAPSTONE='+capstone.__version__)"
if($LASTEXITCODE -ne 0){throw 'CAPSTONE_MISSING'}
New-Item -ItemType Directory -Force -Path $work,$out | Out-Null
Invoke-WebRequest -UseBasicParsing -Uri ($raw+'/'+$code+'/R/GA34.py') -OutFile $scan
if((Get-Item $scan).Length -lt 11000){throw 'SCANNER_BAD'}
& $py -m py_compile $scan
if($LASTEXITCODE -ne 0){throw 'SCANNER_SYNTAX'}
Write-Host ('ANIIMO_PID='+$proc.Id)
& $py $scan --dll $dll --meta $meta --pid $proc.Id --out $out
if($LASTEXITCODE -ne 0){throw 'SCAN_FAILED'}
$names=@('00.txt','01_cells.csv','02_api.csv','03_kernel.csv','04_setters.csv','05_disasm.txt')
$files=@(Get-ChildItem -LiteralPath $out -File | Sort-Object Name)
if($files.Count -ne 6){throw ('REPORT_COUNT='+$files.Count)}
foreach($n in $names){if(!(Test-Path (Join-Path $out $n) -PathType Leaf)){throw ('REPORT_MISSING='+$n)}}
if(@($files | Where-Object {$_.Length -gt 100000000}).Count){throw 'FILE_OVER_100MB'}
$report=Get-Content -LiteralPath (Join-Path $out '00.txt') -Raw
if($report -notmatch [regex]::Escape($sha)){throw 'REPORT_HASH_BAD'}
if($report -notmatch [regex]::Escape($metaSha)){throw 'METADATA_HASH_BAD'}
if($report -notmatch 'READ_ONLY=True'){throw 'READ_ONLY_FLAG_MISSING'}
if($report -notmatch 'GAME_FILES_MODIFIED=FALSE'){throw 'GAME_WRITE_FLAG_MISSING'}
if($report -notmatch 'PROCESS_MEMORY_WRITTEN=FALSE'){throw 'PROCESS_WRITE_FLAG_MISSING'}
if($report -notmatch 'PROCESS_MEMORY_ACCESSED=True'){throw 'PROCESS_READ_FLAG_MISSING'}
& $git clone --depth 1 --filter=blob:none --sparse --single-branch --branch 'ga34' $repo $repoDir
if($LASTEXITCODE -ne 0){throw 'CLONE_FAILED'}
& $git -C $repoDir config core.longpaths true
& $git -C $repoDir sparse-checkout set --cone R
& $git -C $repoDir config user.name 'voidboys322-debug'
& $git -C $repoDir config user.email 'voidboys322@gmail.com'
$dest=Join-Path $repoDir ('R\O34_'+$tag)
New-Item -ItemType Directory -Force -Path $dest | Out-Null
foreach($f in $files){Copy-Item -LiteralPath $f.FullName -Destination $dest}
& $git -C $repoDir add -- R
if($LASTEXITCODE -ne 0){throw 'ADD_FAILED'}
& $git -C $repoDir commit -m 'Publish compute API argument correlation GA34'
if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $repoDir rev-parse HEAD).Trim()
if(@(& $git -C $repoDir status --porcelain).Count){throw 'WORKTREE_DIRTY'}
$branch='ga34-'+$tag
for($i=1;$i -le 3;$i++){
 & $git -C $repoDir -c http.version=HTTP/1.1 -c http.postBuffer=524288000 -c core.compression=0 push origin ('HEAD:refs/heads/'+$branch)
 if($LASTEXITCODE -eq 0){break}
 if($i -eq 3){throw 'PUSH_FAILED'}
}
$lines=@(& $git -C $repoDir ls-remote origin ('refs/heads/'+$branch))
if(!$lines.Count){throw 'REMOTE_MISSING'}
$remote=($lines[0] -split '\s+')[0]
if($local -ne $remote){throw 'COMMIT_HASH_MISMATCH'}
$back=Join-Path $work 'BACK'
New-Item -ItemType Directory -Force -Path $back | Out-Null
$verified=0
foreach($f in $files){
 $dst=Join-Path $back $f.Name
 Invoke-WebRequest -UseBasicParsing -Uri ($raw+'/'+$local+'/R/O34_'+$tag+'/'+$f.Name) -OutFile $dst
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
Write-Host 'GAME_FILES_MODIFIED=FALSE'
Write-Host 'PROCESS_MEMORY_ACCESSED=True'
Write-Host 'PROCESS_MEMORY_WRITTEN=FALSE'
Write-Host 'READ_ONLY=True'
Write-Host ('READBACK='+$verified)
Write-Host ('REPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/R/O34_'+$tag)
Write-Host 'GA34_COMPLETE=True'
try{$report|Set-Clipboard}catch{}
