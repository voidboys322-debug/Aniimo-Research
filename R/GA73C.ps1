$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$sha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$metaSha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$srcBranch='ga73-chunk-pipeline'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G73_'+$tag)
$out=Join-Path $work 'OUT'
$repoDir=Join-Path $work 'R'
$py=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
$git=(Get-Command git.exe -ErrorAction Stop).Source
if(!(Test-Path $dll -PathType Leaf)){throw 'GAMEASSEMBLY_MISSING'}
if(!(Test-Path $meta -PathType Leaf)){throw 'GLOBAL_METADATA_MISSING'}
if(!(Test-Path $py)){throw 'PYTHON311_MISSING'}
$actual=(Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()
if($actual -ne $sha){throw ('GAMEASSEMBLY_HASH_CHANGED='+$actual)}
$metaActual=(Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant()
if($metaActual -ne $metaSha){throw ('GLOBAL_METADATA_HASH_CHANGED='+$metaActual)}
& $py -c "import capstone;print('CAPSTONE='+capstone.__version__)"
if($LASTEXITCODE -ne 0){throw 'CAPSTONE_MISSING'}
New-Item -ItemType Directory -Force -Path $work,$out | Out-Null
$scan=Join-Path $PSScriptRoot 'GA73.py'
if(!(Test-Path $scan -PathType Leaf)){throw 'GA73_PY_MISSING'}
& $py -m py_compile $scan
if($LASTEXITCODE -ne 0){throw 'SCANNER_SYNTAX'}
& $py $scan --dll $dll --meta $meta --out $out
if($LASTEXITCODE -ne 0){throw 'SCAN_FAILED'}
$names=@('00.txt','01_pipeline_functions.csv','02_pipeline_callers.csv','03_root_calls.csv','04_object_fields.csv','05_static_cells.csv','06_xrender_codegen.csv','07_indirect_calls.csv','08_pipeline_disasm.txt','09_notes.txt')
$files=@(Get-ChildItem -LiteralPath $out -File | Sort-Object Name)
if($files.Count -ne 10){throw ('REPORT_COUNT='+$files.Count)}
foreach($n in $names){if(!(Test-Path (Join-Path $out $n) -PathType Leaf)){throw ('REPORT_MISSING='+$n)}}
if(@($files | Where-Object {$_.Length -gt 100000000}).Count){throw 'FILE_OVER_100MB'}
$summary=Get-Content -LiteralPath (Join-Path $out '00.txt') -Raw
foreach($v in @($sha,$metaSha,'CHUNK_GRID_PRODUCER_FOUND=TRUE','READ_ONLY=True','GAME_FILES_MODIFIED=FALSE')){
 if($summary -notmatch [regex]::Escape($v)){throw ('SUMMARY_VALIDATION_FAILED='+$v)}
}
& $git clone --depth 1 --filter=blob:none --sparse --single-branch --branch $srcBranch $repo $repoDir
if($LASTEXITCODE -ne 0){throw 'CLONE_FAILED'}
& $git -C $repoDir config core.longpaths true
& $git -C $repoDir sparse-checkout set --no-cone /R/GA73C.ps1 /R/GA73.py
if($LASTEXITCODE -ne 0){throw 'SPARSE_FAILED'}
& $git -C $repoDir config user.name 'voidboys322-debug'
& $git -C $repoDir config user.email 'voidboys322@gmail.com'
$folder='R/O73C_'+$tag
$dest=Join-Path $repoDir ($folder -replace '/','\')
New-Item -ItemType Directory -Force -Path $dest | Out-Null
foreach($f in $files){Copy-Item -LiteralPath $f.FullName -Destination $dest}
& $git -C $repoDir add --sparse -f -- $folder
if($LASTEXITCODE -ne 0){throw 'ADD_FAILED'}
& $git -C $repoDir commit -m 'Publish GA73 chunk grid count trace'
if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $repoDir rev-parse HEAD).Trim()
if(@(& $git -C $repoDir status --porcelain).Count){throw 'WORKTREE_DIRTY'}
$publish='ga73c-'+$tag
for($i=1;$i -le 3;$i++){
 & $git -C $repoDir -c http.version=HTTP/1.1 -c http.postBuffer=524288000 -c core.compression=0 push origin ('HEAD:refs/heads/'+$publish)
 if($LASTEXITCODE -eq 0){break}
 if($i -eq 3){throw 'PUSH_FAILED_REPORTS_RETAINED'}
}
& $git -C $repoDir fetch --depth=1 origin $publish
if($LASTEXITCODE -ne 0){throw 'REMOTE_FETCH_FAILED'}
$remote=(& $git -C $repoDir rev-parse FETCH_HEAD).Trim()
if($local -ne $remote){throw 'COMMIT_HASH_MISMATCH'}
$verified=0
foreach($f in $files){
 $p=$folder+'/'+$f.Name
 $lh=(& $git -C $repoDir rev-parse ('HEAD:'+$p)).Trim()
 $rh=(& $git -C $repoDir rev-parse ('FETCH_HEAD:'+$p)).Trim()
 if(!$lh -or !$rh -or $lh -ne $rh){throw ('REMOTE_BLOB_MISMATCH='+$f.Name)}
 $verified++
}
$report='https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder
$clip=@('ANIIMO GA73C - RECORTE PARA ANALISE','BRANCH='+$publish,'COMMIT='+$local,'HASH_MATCH=True','READBACK='+$verified,'REPORT='+$report,'',"===== SUMMARY =====",$summary.Trim(),"===== PIPELINE CALLERS =====")
$callers=@(Import-Csv -LiteralPath (Join-Path $out '02_pipeline_callers.csv'))
if($callers.Count){$clip+=($callers | Select-Object -First 50 | Format-Table target_label,caller_function,call_site,caller_size -AutoSize | Out-String -Width 220).Trim()}
$clipText=$clip -join [Environment]::NewLine
if($clipText.Length -gt 18000){$clipText=$clipText.Substring(0,18000)+[Environment]::NewLine+'[RECORTE; RELATORIOS COMPLETOS NO GITHUB]'}
$clipOK=$false
try{Set-Clipboard -Value $clipText -ErrorAction Stop;$check=Get-Clipboard -Raw -ErrorAction Stop;if($null -ne $check -and $check.TrimEnd([char]13,[char]10) -eq $clipText.TrimEnd([char]13,[char]10)){$clipOK=$true}}catch{}
if(!$clipOK){try{$clipText | & "$env:SystemRoot\System32\clip.exe";$check=Get-Clipboard -Raw -ErrorAction Stop;if($null -ne $check -and $check.TrimEnd([char]13,[char]10) -eq $clipText.TrimEnd([char]13,[char]10)){$clipOK=$true}}catch{}}
Write-Host ('BRANCH='+$publish)
Write-Host ('COMMIT='+$local)
Write-Host 'HASH_MATCH=True'
Write-Host ('READBACK='+$verified)
Write-Host ('REPORT='+$report)
Write-Host 'GAME_FILES_MODIFIED=FALSE'
Write-Host 'UAB_FILES_MODIFIED=FALSE'
Write-Host 'PROCESS_MEMORY_ACCESSED=FALSE'
Write-Host 'PROCESS_MEMORY_WRITTEN=FALSE'
Write-Host 'READ_ONLY=True'
Write-Host ('CLIPBOARD_CHARS='+$clipText.Length)
Write-Host ('CLIPBOARD_READY='+$clipOK.ToString().ToUpperInvariant())
Write-Host 'GA73C_COMPLETE=True'
if(!$clipOK){Write-Warning 'Clipboard copy failed; result remains in report files.'}
