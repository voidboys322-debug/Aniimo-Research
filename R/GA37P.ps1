$ErrorActionPreference='Stop'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$repoName='voidboys322-debug/Aniimo-Research'
$names=@('00.txt','01_live_cells.csv','02_calls.csv','03_type5_refs.csv','04_focus.txt','05_name_hits.csv','06_funcptr_refs.csv','07_field_access.csv')
$sha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$metaSha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$candidates=Get-ChildItem -LiteralPath $env:TEMP -Directory -Filter 'G37_*' | Sort-Object LastWriteTime -Descending
$pick=$null
foreach($c in $candidates){
 $o=Join-Path $c.FullName 'OUT'
 $ok=$true
 foreach($n in $names){if(!(Test-Path (Join-Path $o $n) -PathType Leaf)){$ok=$false;break}}
 if($ok){$pick=$c;break}
}
if(!$pick){throw 'GA37_OUTPUT_FOLDER_WITH_8_FILES_NOT_FOUND'}
$out=Join-Path $pick.FullName 'OUT'
$files=@(Get-ChildItem -LiteralPath $out -File | Sort-Object Name)
if($files.Count -ne 8){throw ('REPORT_COUNT='+$files.Count)}
if(@($files | Where-Object {$_.Length -gt 100000000}).Count){throw 'FILE_OVER_100MB'}
$report=Get-Content -LiteralPath (Join-Path $out '00.txt') -Raw
if($report -notmatch [regex]::Escape($sha)){throw 'GAMEASSEMBLY_HASH_BAD'}
if($report -notmatch [regex]::Escape($metaSha)){throw 'METADATA_HASH_BAD'}
if($report -notmatch 'READ_ONLY=True' -or $report -notmatch 'GAME_FILES_MODIFIED=FALSE' -or $report -notmatch 'PROCESS_MEMORY_WRITTEN=FALSE'){throw 'READ_ONLY_VALIDATION_FAILED'}
if($report -notmatch 'NAME_HITS=356' -or $report -notmatch 'FUNC_PTR_REFS=21' -or $report -notmatch 'FIELD_ACCESSES=1240'){throw 'GA37_STATS_MISMATCH'}
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G37P_'+$tag)
$rd=Join-Path $work 'R'
$git=(Get-Command git.exe -ErrorAction Stop).Source
New-Item -ItemType Directory -Force -Path $work | Out-Null
& $git clone --depth 1 --filter=blob:none --sparse --single-branch --branch 'ga37' $repo $rd
if($LASTEXITCODE -ne 0){throw 'CLONE_FAILED'}
& $git -C $rd config core.longpaths true
& $git -C $rd sparse-checkout set --cone R
& $git -C $rd config user.name 'voidboys322-debug'
& $git -C $rd config user.email 'voidboys322@gmail.com'
$dest=Join-Path $rd ('R\O37_'+$tag)
New-Item -ItemType Directory -Force -Path $dest | Out-Null
foreach($f in $files){Copy-Item -LiteralPath $f.FullName -Destination $dest}
& $git -C $rd add -- R
if($LASTEXITCODE -ne 0){throw 'ADD_FAILED'}
& $git -C $rd commit -m 'Publish complete GA37 foliage source trace'
if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $rd rev-parse HEAD).Trim()
if(@(& $git -C $rd status --porcelain).Count){throw 'WORKTREE_DIRTY'}
$branch='ga37-'+$tag
for($i=1;$i -le 3;$i++){
 & $git -C $rd -c http.version=HTTP/1.1 -c http.postBuffer=524288000 -c core.compression=0 push origin ('HEAD:refs/heads/'+$branch)
 if($LASTEXITCODE -eq 0){break}
 if($i -eq 3){throw 'PUSH_FAILED'}
}
& $git -C $rd fetch --depth=1 origin $branch
if($LASTEXITCODE -ne 0){throw 'REMOTE_FETCH_FAILED'}
$remote=(& $git -C $rd rev-parse FETCH_HEAD).Trim()
if($local -ne $remote){throw 'COMMIT_HASH_MISMATCH'}
$verified=0
foreach($f in $files){
 $path='R/O37_'+$tag+'/'+$f.Name
 $lh=(& $git -C $rd rev-parse ('HEAD:'+($path -replace '\\','/'))).Trim()
 $rh=(& $git -C $rd rev-parse ('FETCH_HEAD:'+($path -replace '\\','/'))).Trim()
 if(!$lh -or !$rh -or $lh -ne $rh){throw ('REMOTE_BLOB_MISMATCH='+$f.Name)}
 $verified++
}
Write-Host ('SOURCE_OUT='+$out)
Write-Host ('BRANCH='+$branch)
Write-Host ('LOCAL='+$local)
Write-Host ('REMOTE='+$remote)
Write-Host 'HASH_MATCH=True'
Write-Host ('FILES='+$files.Count)
Write-Host 'GAME_FILES_MODIFIED=FALSE'
Write-Host 'PROCESS_MEMORY_WRITTEN=FALSE'
Write-Host 'READ_ONLY=True'
Write-Host ('READBACK='+$verified)
Write-Host ('REPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/R/O37_'+$tag)
Write-Host 'GA37_PUBLISH_COMPLETE=True'
try{$report|Set-Clipboard}catch{}
