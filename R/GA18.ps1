$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$sha='782c614f72c31148143074911a177c7afa56ea326f204163bd2aabb73a0b0140'
$code='c0c994505841bcd84c557ba3a427a2964bc4a67c'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$raw='https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G18_'+$tag)
$out=Join-Path $work 'OUT'
$repoDir=Join-Path $work 'R'
$scan=Join-Path $work 'GA18.py'
$git=(Get-Command git.exe -ErrorAction Stop).Source
$py=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
if(!(Test-Path $dll -PathType Leaf)){throw 'GAMEASSEMBLY_MISSING'}
if(Get-Process Aniimo -ErrorAction SilentlyContinue){throw 'CLOSE_GAME'}
if(!(Test-Path $py)){throw 'PYTHON311_MISSING'}
if((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $sha){throw 'GAMEASSEMBLY_HASH_CHANGED'}
& $py -c "import capstone;print('CAPSTONE='+capstone.__version__)"
if($LASTEXITCODE -ne 0){throw 'CAPSTONE_MISSING'}
New-Item -ItemType Directory -Force -Path $work,$out | Out-Null
Invoke-WebRequest -UseBasicParsing -Uri ($raw+'/'+$code+'/R/GA18.py') -OutFile $scan
if((Get-Item $scan).Length -lt 8000){throw 'SCANNER_BAD'}
& $py -m py_compile $scan
if($LASTEXITCODE -ne 0){throw 'SCANNER_SYNTAX'}
& $py $scan --dll $dll --out $out --workers 7
if($LASTEXITCODE -ne 0){throw 'SCAN_FAILED'}
$files=@(Get-ChildItem -LiteralPath $out -File | Sort-Object Name)
if($files.Count -ne 6){throw ('REPORT_COUNT='+$files.Count)}
if(@($files | Where-Object {$_.Length -gt 100000000}).Count){throw 'FILE_OVER_100MB'}
$report=Get-Content -LiteralPath (Join-Path $out '00.txt') -Raw
if($report -notmatch [regex]::Escape($sha)){throw 'REPORT_HASH_BAD'}
& $git clone --depth 1 --filter=blob:none --sparse --single-branch --branch 'ga18' $repo $repoDir
if($LASTEXITCODE -ne 0){throw 'CLONE_FAILED'}
& $git -C $repoDir config core.longpaths true
& $git -C $repoDir sparse-checkout set --cone R
& $git -C $repoDir config user.name 'voidboys322-debug'
& $git -C $repoDir config user.email 'voidboys322@gmail.com'
$dest=Join-Path $repoDir ('R\O18_'+$tag)
New-Item -ItemType Directory -Force -Path $dest | Out-Null
foreach($f in $files){Copy-Item -LiteralPath $f.FullName -Destination $dest}
& $git -C $repoDir add -- R
if($LASTEXITCODE -ne 0){throw 'ADD_FAILED'}
& $git -C $repoDir commit -m 'Publish global vegetation pointer crossrefs GA18'
if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $repoDir rev-parse HEAD).Trim()
if(@(& $git -C $repoDir status --porcelain).Count){throw 'WORKTREE_DIRTY'}
$branch='ga18-'+$tag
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
 Invoke-WebRequest -UseBasicParsing -Uri ($raw+'/'+$local+'/R/O18_'+$tag+'/'+$f.Name) -OutFile $dst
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
Write-Host ('REPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/R/O18_'+$tag)
Write-Host 'GA18_COMPLETE=True'
try{$report|Set-Clipboard}catch{}
