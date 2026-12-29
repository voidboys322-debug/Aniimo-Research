$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('GA14_'+$tag)
$out=Join-Path $work 'OUT'
$repoDir=Join-Path $work 'R'
$repoUrl='https://github.com/voidboys322-debug/Aniimo-Research.git'
$raw='https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research'
$baseBranch='aniimo-ga14-audit'
$git=(Get-Command git.exe -ErrorAction Stop).Source
New-Item -ItemType Directory -Force -Path $out | Out-Null
if(!(Test-Path $root -PathType Container)){throw 'GAME_ROOT_MISSING'}
$lines=New-Object 'System.Collections.Generic.List[string]'
$null=$lines.Add('ANIIMO GA14 AUDIT')
$null=$lines.Add('DATE_UTC='+[DateTime]::UtcNow.ToString('o'))
$null=$lines.Add('READ_ONLY=True')
$null=$lines.Add('GAME_FILES_MODIFIED=FALSE')
$null=$lines.Add('PROCESS_MEMORY_ACCESSED=FALSE')
$running=[bool](Get-Process -Name Aniimo -ErrorAction SilentlyContinue)
$null=$lines.Add('GAME_RUNNING='+$running)
$files=@('GameAssembly.dll','UnityPlayer.dll','Aniimo.exe')
foreach($name in $files){
 $path=Join-Path $root $name
 if(!(Test-Path $path -PathType Leaf)){$null=$lines.Add('FILE_'+$name+'=MISSING');continue}
 $fi=Get-Item -LiteralPath $path
 $vi=[Diagnostics.FileVersionInfo]::GetVersionInfo($path)
 $sha=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
 $sig='UNKNOWN'
 try{$sig=(Get-AuthenticodeSignature -LiteralPath $path).Status.ToString()}catch{$sig='ERROR'}
 $null=$lines.Add('')
 $null=$lines.Add('FILE='+$name)
 $null=$lines.Add('SIZE='+$fi.Length)
 $null=$lines.Add('LAST_WRITE_UTC='+$fi.LastWriteTimeUtc.ToString('o'))
 $null=$lines.Add('SHA256='+$sha)
 $null=$lines.Add('FILE_VERSION='+$vi.FileVersion)
 $null=$lines.Add('PRODUCT_VERSION='+$vi.ProductVersion)
 $null=$lines.Add('SIGNATURE='+$sig)
}
$dll=Join-Path $root 'GameAssembly.dll'
if(Test-Path $dll -PathType Leaf){
 $fs=[IO.File]::Open($dll,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
 try{
  $br=New-Object IO.BinaryReader($fs)
  if($br.ReadUInt16() -ne 0x5A4D){throw 'PE_BAD_MZ'}
  $fs.Position=0x3c;$pe=$br.ReadInt32()
  $fs.Position=$pe
  if($br.ReadUInt32() -ne 0x00004550){throw 'PE_BAD_SIGNATURE'}
  $machine=$br.ReadUInt16();$nsec=$br.ReadUInt16();$ts=$br.ReadUInt32()
  $fs.Position=$pe+20;$optsz=$br.ReadUInt16()
  $opt=$pe+24;$fs.Position=$opt;$magic=$br.ReadUInt16()
  $imageBase=0
  if($magic -eq 0x20b){$fs.Position=$opt+24;$imageBase=$br.ReadUInt64()}
  elseif($magic -eq 0x10b){$fs.Position=$opt+28;$imageBase=$br.ReadUInt32()}
  else{throw 'PE_BAD_OPTIONAL_HEADER'}
  $null=$lines.Add('')
  $null=$lines.Add('PE_MACHINE=0x{0:X4}' -f $machine)
  $null=$lines.Add('PE_SECTIONS='+$nsec)
  $null=$lines.Add('PE_TIMESTAMP_UTC='+[DateTimeOffset]::FromUnixTimeSeconds([long]$ts).UtcDateTime.ToString('o'))
  $null=$lines.Add('PE_MAGIC=0x{0:X}' -f $magic)
  $null=$lines.Add('PE_IMAGE_BASE=0x{0:X}' -f $imageBase)
  $sections=@()
  for($i=0;$i -lt $nsec;$i++){
   $so=$opt+$optsz+($i*40);$fs.Position=$so
   $nm=[Text.Encoding]::ASCII.GetString($br.ReadBytes(8)).Trim([char]0)
   $vs=$br.ReadUInt32();$va=$br.ReadUInt32();$rs=$br.ReadUInt32();$rp=$br.ReadUInt32()
   $fs.Position=$so+36;$ch=$br.ReadUInt32()
   $sec=[pscustomobject]@{Name=$nm;VA=$va;VSize=$vs;Raw=$rs;RawPtr=$rp;Flags=$ch}
   $sections+=$sec
   $null=$lines.Add(('SEC={0};VA=0x{1:X};VS=0x{2:X};RAW=0x{3:X};FLAGS=0x{4:X}' -f $nm,$va,$vs,$rs,$ch))
  }
  $rvas=@(0x1F3E7E0,0x1F40190,0x1F40AF0,0x1F41080,0x1F41520,0x1F41724,0x1EC1FDA,0x1EC27A5,0x1EE4BD0,0x1F45740,0x1F47BDF,0x1EAA070,0x1EAB420,0x1EAE664,0x1EBD940,0x1ECA6C0,0x1ECAA56,0x45075C0,0x4507960,0x8799C0,0x17A4490)
  foreach($rva in $rvas){
   $s=$sections|Where-Object {$rva -ge $_.VA -and $rva -lt ($_.VA+[Math]::Max($_.VSize,$_.Raw))}
   if($s){$exec=(($s.Flags -band 0x20000000) -ne 0);$null=$lines.Add(('RVA=0x{0:X};SECTION={1};EXEC={2}' -f $rva,$s.Name,$exec))}
   else{$null=$lines.Add(('RVA=0x{0:X};SECTION=UNMAPPED' -f $rva))}
  }
 }finally{$fs.Dispose()}
}
$steamApps=Split-Path (Split-Path $root -Parent) -Parent
$manifest=Get-ChildItem -LiteralPath $steamApps -Filter 'appmanifest_*.acf' -File -ErrorAction SilentlyContinue
foreach($m in $manifest){
 $rawText=Get-Content -LiteralPath $m.FullName -Raw
 if($rawText -match '"installdir"\s+"Aniimo"'){
  $appid=[IO.Path]::GetFileNameWithoutExtension($m.Name).Replace('appmanifest_','')
  $build='';$updated=''
  if($rawText -match '"buildid"\s+"([^"]+)"'){$build=$Matches[1]}
  if($rawText -match '"LastUpdated"\s+"([^"]+)"'){$updated=$Matches[1]}
  $null=$lines.Add('')
  $null=$lines.Add('STEAM_APPID='+$appid)
  $null=$lines.Add('STEAM_BUILDID='+$build)
  $null=$lines.Add('STEAM_LASTUPDATED='+$updated)
 }
}
$report=Join-Path $out 'GA14.txt'
$txt=$lines -join [Environment]::NewLine
[IO.File]::WriteAllText($report,$txt,[Text.UTF8Encoding]::new($false))
if((Get-Item $report).Length -gt 100000000){throw 'REPORT_OVER_100MB'}
& $git clone --depth 1 --filter=blob:none --sparse --single-branch --branch $baseBranch $repoUrl $repoDir
if($LASTEXITCODE -ne 0){throw 'CLONE_FAILED'}
& $git -C $repoDir config core.longpaths true
& $git -C $repoDir sparse-checkout set --cone R
& $git -C $repoDir config user.name 'voidboys322-debug'
& $git -C $repoDir config user.email 'voidboys322@gmail.com'
$dest=Join-Path $repoDir ('R\GA14_'+$tag)
New-Item -ItemType Directory -Force -Path $dest | Out-Null
Copy-Item -LiteralPath $report -Destination (Join-Path $dest 'GA14.txt')
& $git -C $repoDir add -- R
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
& $git -C $repoDir commit -m 'Publish short Aniimo binary audit'
if($LASTEXITCODE -ne 0){throw 'GIT_COMMIT_FAILED'}
$local=(& $git -C $repoDir rev-parse HEAD).Trim()
if(@(& $git -C $repoDir status --porcelain).Count){throw 'WORKTREE_NOT_CLEAN'}
$branch='aniimo-ga14-'+$tag
& $git -C $repoDir push origin ('HEAD:refs/heads/'+$branch)
if($LASTEXITCODE -ne 0){throw 'PUSH_FAILED'}
$remoteLines=@(& $git -C $repoDir ls-remote origin ('refs/heads/'+$branch))
if(!$remoteLines.Count){throw 'REMOTE_CHECK_FAILED'}
$remote=($remoteLines[0] -split '\s+')[0]
if($local -ne $remote){throw 'REMOTE_HASH_MISMATCH'}
$back=Join-Path $work 'BACK.txt'
Invoke-WebRequest -UseBasicParsing -Uri ($raw+'/'+$local+'/R/GA14_'+$tag+'/GA14.txt') -OutFile $back
$a=[IO.File]::ReadAllText($report);$b=[IO.File]::ReadAllText($back)
if($a -cne $b){throw 'READBACK_MISMATCH'}
Write-Host ('PUBLISH_BRANCH='+$branch)
Write-Host ('LOCAL_COMMIT='+$local)
Write-Host ('REMOTE_COMMIT='+$remote)
Write-Host 'HASH_MATCH=True'
Write-Host 'READBACK=True'
Write-Host ('REPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/R/GA14_'+$tag)
Write-Host 'GA14_COMPLETE=True'
try{$txt|Set-Clipboard}catch{}
