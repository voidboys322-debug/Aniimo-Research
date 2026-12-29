$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12

$Root=Join-Path $env:TEMP 'ANIIMO_FOCUSED_PREFAB_PATTERN_20261229'
if(!(Test-Path -LiteralPath $Root -PathType Container)){throw 'FOCUSED_WORK_DIRECTORY_NOT_FOUND'}
$Out=Get-ChildItem -LiteralPath $Root -Directory |
    Where-Object {$_.Name -like 'OUTPUT_*'} |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1
if(!$Out){throw 'FOCUSED_OUTPUT_DIRECTORY_NOT_FOUND'}
$Files=@(Get-ChildItem -LiteralPath $Out.FullName -File | Sort-Object Name)
if(!$Files.Count){throw 'NO_PARTIAL_OUTPUT_FILES_FOUND'}

$RunLog=Get-ChildItem -LiteralPath $Root -File -Filter 'RUN_*.txt' |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1

$Repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$Raw='https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research'
$Folder='ResearchReports/ANIIMO_COUNTRY_VEGETATION_LINK_AUDIT_20261229'
$BaseBranch='aniimo-focused-pattern-diagnostic-base-20261229'
$Tag=Get-Date -Format 'yyyyMMdd_HHmmss_fff'
$Work=Join-Path $env:TEMP ('ANIIMO_PATTERN_DIAGNOSTIC_UPLOAD_'+$Tag)
$Package=Join-Path $Work 'PACKAGE'
$GitWork=Join-Path $Work 'REPO'
$Dest=Join-Path $GitWork ($Folder.Replace('/','\')+'\RESULTS_FOCUSED_PATTERN_DIAGNOSTIC_'+$Tag)
$Git=(Get-Command git.exe -ErrorAction Stop).Source

New-Item -ItemType Directory -Force -Path $Package | Out-Null
foreach($f in $Files){
    if($f.Length -gt 100000000){throw ('SOURCE_FILE_OVER_100MB='+$f.Name)}
    Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $Package $f.Name)
}
if($RunLog){
    Copy-Item -LiteralPath $RunLog.FullName -Destination (Join-Path $Package 'RUN_LOG.txt')
}

$lines=New-Object System.Collections.Generic.List[string]
$lines.Add('ANIIMO FOCUSED PREFAB/PATTERN PARTIAL RUN DIAGNOSTICS')
$lines.Add('DATE='+ (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
$lines.Add('SOURCE_OUTPUT_DIRECTORY='+$Out.FullName)
$lines.Add('SOURCE_OUTPUT_LAST_WRITE='+$Out.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))
$lines.Add('SOURCE_FILE_COUNT='+$Files.Count)
$lines.Add('SCANNER_PROCESS_MATCHES:')
$proc=@(Get-CimInstance Win32_Process | Where-Object {$_.Name -match '^python(w|3)?\.exe$' -and $_.CommandLine -match 'inspect_prefab_and_placement_patterns\.py'})
if($proc.Count){
    foreach($p in $proc){$lines.Add(('PID='+$p.ProcessId+' NAME='+$p.Name+' COMMAND='+$p.CommandLine))}
}else{$lines.Add('NONE')}
$lines.Add('OUTPUT_FILES:')
foreach($f in $Files){$lines.Add(($f.Name+' | bytes='+$f.Length+' | last_write='+$f.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')))}
if($RunLog){
    $lines.Add('RUN_LOG_PATH='+$RunLog.FullName)
    $lines.Add('RUN_LOG_CONTENT_BEGIN')
    foreach($line in Get-Content -LiteralPath $RunLog.FullName){$lines.Add([string]$line)}
    $lines.Add('RUN_LOG_CONTENT_END')
}else{$lines.Add('RUN_LOG_NOT_FOUND')}
$summaryPath=Join-Path $Package 'DIAGNOSTIC_SUMMARY.txt'
[IO.File]::WriteAllLines($summaryPath,$lines,[Text.UTF8Encoding]::new($false))

$All=@(Get-ChildItem -LiteralPath $Package -File | Sort-Object Name)
$TooLarge=@($All | Where-Object {$_.Length -gt 100000000})
if($TooLarge.Count){throw ('PACKAGE_FILE_OVER_100MB='+($TooLarge.Name -join ';'))}
$Total=($All | Measure-Object Length -Sum).Sum
if($Total -gt 100000000){throw 'PACKAGE_TOTAL_OVER_100MB'}
New-Item -ItemType Directory -Force -Path $Work | Out-Null

& $Git clone --depth 1 --filter=blob:none --sparse --single-branch --branch $BaseBranch $Repo $GitWork
if($LASTEXITCODE -ne 0){throw 'GIT_CLONE_FAILED'}
& $Git -C $GitWork config core.longpaths true
& $Git -C $GitWork sparse-checkout set --cone $Folder
& $Git -C $GitWork config user.name 'voidboys322-debug'
& $Git -C $GitWork config user.email 'voidboys322@gmail.com'
New-Item -ItemType Directory -Force -Path $Dest | Out-Null
foreach($f in $All){Copy-Item -LiteralPath $f.FullName -Destination $Dest}
& $Git -C $GitWork add -- $Folder
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
& $Git -C $GitWork commit -m 'Publish partial focused pattern diagnostics'
if($LASTEXITCODE -ne 0){throw 'GIT_COMMIT_FAILED'}
$Local=(& $Git -C $GitWork rev-parse HEAD).Trim()
$Dirty=@(& $Git -C $GitWork status --porcelain)
if($LASTEXITCODE -ne 0 -or $Dirty.Count){throw 'GIT_WORKTREE_NOT_CLEAN'}
$Publish='aniimo-focused-pattern-diagnostic-'+$Tag
& $Git -C $GitWork push origin ('HEAD:refs/heads/'+$Publish)
if($LASTEXITCODE -ne 0){throw 'GIT_PUSH_FAILED'}
$RemoteLines=@(& $Git -C $GitWork ls-remote origin ('refs/heads/'+$Publish))
if($LASTEXITCODE -ne 0 -or !$RemoteLines.Count){throw 'GIT_LS_REMOTE_FAILED'}
$Remote=($RemoteLines[0] -split '\s+')[0]
if($Local -ne $Remote){throw 'REMOTE_HASH_MISMATCH'}

$Verified=0
foreach($f in $All){
    $url=$Raw+'/'+$Local+'/'+$Folder+'/RESULTS_FOCUSED_PATTERN_DIAGNOSTIC_'+$Tag+'/'+$f.Name
    $back=Join-Path $Work ('READBACK_'+$f.Name)
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $back
    $h1=(Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
    $h2=(Get-FileHash -LiteralPath $back -Algorithm SHA256).Hash
    if($h1 -ne $h2){throw ('READBACK_HASH_MISMATCH='+$f.Name)}
    $Verified++
}

Write-Host ('PUBLISH_BRANCH='+$Publish)
Write-Host ('LOCAL_COMMIT='+$Local)
Write-Host ('REMOTE_COMMIT='+$Remote)
Write-Host ('HASH_MATCH='+($Local -eq $Remote))
Write-Host ('FILES_PUBLISHED='+$All.Count)
Write-Host ('READBACK_FILES_VERIFIED='+$Verified)
Write-Host ('TOTAL_MB='+[math]::Round($Total/1MB,2))
Write-Host ('REPORT_URL=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$Local+'/'+$Folder+'/RESULTS_FOCUSED_PATTERN_DIAGNOSTIC_'+$Tag)
Write-Host 'DIAGNOSTIC_UPLOAD_COMPLETE=TRUE'
