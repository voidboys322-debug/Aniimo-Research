$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$sha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$metaSha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$sourceBranch='ga77-static-string-args'
$repoDir=Split-Path $PSScriptRoot -Parent
$git=(Get-Command git.exe -ErrorAction Stop).Source
$py=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
$scan=Join-Path $PSScriptRoot 'GA77.py'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G77_'+$tag)
$out=Join-Path $work 'OUT'
if(!(Test-Path $dll -PathType Leaf)){throw 'GAMEASSEMBLY_MISSING'}
if(!(Test-Path $meta -PathType Leaf)){throw 'GLOBAL_METADATA_MISSING'}
if(!(Test-Path $py)){throw 'PYTHON311_MISSING'}
if(!(Test-Path $scan) -or !(Test-Path (Join-Path $PSScriptRoot 'GA75.py'))){throw 'SCANNER_FILES_MISSING'}
if(((& $git -C $repoDir branch --show-current).Trim()) -ne $sourceBranch){throw 'WRONG_SOURCE_BRANCH'}
$h=(Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()
if($h -ne $sha){throw ('GAMEASSEMBLY_HASH_CHANGED='+$h)}
$mh=(Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant()
if($mh -ne $metaSha){throw ('GLOBAL_METADATA_HASH_CHANGED='+$mh)}
& $py -c "import capstone;print('CAPSTONE='+capstone.__version__)"
if($LASTEXITCODE -ne 0){throw 'CAPSTONE_MISSING'}
New-Item -ItemType Directory -Force -Path $work,$out,(Join-Path $work 'pycache') | Out-Null
$oldCache=$env:PYTHONPYCACHEPREFIX
try{$env:PYTHONPYCACHEPREFIX=Join-Path $work 'pycache';& $py -m py_compile $scan;if($LASTEXITCODE -ne 0){throw 'SCANNER_SYNTAX'};& $py $scan --dll $dll --meta $meta --out $out;if($LASTEXITCODE -ne 0){throw 'SCAN_FAILED'}}finally{$env:PYTHONPYCACHEPREFIX=$oldCache}
$names=@('00.txt','01_accessor_args.csv','02_argument_sources.csv','03_shader_property_ids.csv','04_compute_args.csv','05_focus_functions.csv','06_focus_disasm.txt','07_notes.txt')
$files=@(Get-ChildItem -LiteralPath $out -File | Sort-Object Name)
if($files.Count -ne 8){throw ('REPORT_COUNT='+$files.Count)}
foreach($n in $names){if(!(Test-Path (Join-Path $out $n) -PathType Leaf)){throw ('REPORT_MISSING='+$n)}}
if(@($files|Where-Object {$_.Length -gt 100000000}).Count){throw 'FILE_OVER_100MB'}
$summary=Get-Content -LiteralPath (Join-Path $out '00.txt') -Raw
foreach($v in @($sha,$metaSha,'PROCESS_MEMORY_ACCESSED=FALSE','READ_ONLY=True','GAME_FILES_MODIFIED=FALSE','REPORT_FILES=8')){
 if($summary -notmatch [regex]::Escape($v)){throw ('SUMMARY_VALIDATION_FAILED='+$v)}
}
& $git -C $repoDir config core.longpaths true
& $git -C $repoDir config user.name 'voidboys322-debug'
& $git -C $repoDir config user.email 'voidboys322@gmail.com'
$folder='R/O77C_'+$tag
$dest=Join-Path $repoDir ($folder -replace '/','\')
New-Item -ItemType Directory -Force -Path $dest | Out-Null
foreach($f in $files){Copy-Item -LiteralPath $f.FullName -Destination $dest}
& $git -C $repoDir add --sparse -f -- $folder
if($LASTEXITCODE -ne 0){throw 'ADD_FAILED'}
& $git -C $repoDir commit -m 'Publish GA77 shader and compute argument trace'
if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $repoDir rev-parse HEAD).Trim()
if(@(& $git -C $repoDir status --porcelain).Count){throw 'WORKTREE_DIRTY'}
$publish='ga77c-'+$tag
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
 $path=$folder+'/'+$f.Name
 $lh=(& $git -C $repoDir rev-parse ('HEAD:'+$path)).Trim()
 $rh=(& $git -C $repoDir rev-parse ('FETCH_HEAD:'+$path)).Trim()
 if(!$lh -or !$rh -or $lh -ne $rh){throw ('REMOTE_BLOB_MISMATCH='+$f.Name)}
 $verified++
}
if(@(& $git -C $repoDir status --porcelain).Count){throw 'WORKTREE_DIRTY_AFTER_PUSH'}
$props=@(Import-Csv -LiteralPath (Join-Path $out '03_shader_property_ids.csv') | Select-Object -First 24)
$compute=@(Import-Csv -LiteralPath (Join-Path $out '04_compute_args.csv') | Where-Object {$_.accessor_method -match 'FindKernel|SetInt|Dispatch'} | Select-Object -First 30)
$report='https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder
$clip=@('ANIIMO GA77C - RECORTE PARA ANALISE','BRANCH='+$publish,'COMMIT='+$local,'HASH_MATCH=True','READBACK='+$verified,'REPORT='+$report,'',"===== SUMMARY =====",$summary.Trim(),"===== SHADER PROPERTY ARGUMENTS =====")
if($props.Count){$clip+=($props|Format-Table function_rva,accessor_call_rva,arg_rcx_cell,arg_rcx_qword,arg_rcx_string,arg_rcx_token_index,result_store_offset -AutoSize|Out-String -Width 260).Trim()}
$clip+=("===== COMPUTE ARGUMENTS =====")
if($compute.Count){$clip+=($compute|Format-Table function_rva,accessor_call_rva,accessor_method,arg_rdx_cell,arg_rdx_qword,arg_rdx_string,arg_rdx_token_index -AutoSize|Out-String -Width 260).Trim()}
$clipText=$clip -join [Environment]::NewLine
if($clipText.Length -gt 18000){$clipText=$clipText.Substring(0,18000)+[Environment]::NewLine+'[RECORTE; RELATORIOS COMPLETOS NO GITHUB]'}
$clipOK=$false
try{Set-Clipboard -Value $clipText -ErrorAction Stop;$c=Get-Clipboard -Raw -ErrorAction Stop;if($null -ne $c -and $c.TrimEnd([char]13,[char]10) -eq $clipText.TrimEnd([char]13,[char]10)){$clipOK=$true}}catch{}
if(!$clipOK){try{$clipText | & "$env:SystemRoot\System32\clip.exe";$c=Get-Clipboard -Raw -ErrorAction Stop;if($null -ne $c -and $c.TrimEnd([char]13,[char]10) -eq $clipText.TrimEnd([char]13,[char]10)){$clipOK=$true}}catch{}}
Write-Host 'HASH_MATCH=True'
Write-Host ('BRANCH='+$publish)
Write-Host ('COMMIT='+$local)
Write-Host ('READBACK='+$verified)
Write-Host ('REPORT='+$report)
Write-Host 'PROCESS_MEMORY_ACCESSED=FALSE'
Write-Host 'PROCESS_MEMORY_WRITTEN=FALSE'
Write-Host 'GAME_FILES_MODIFIED=FALSE'
Write-Host 'UAB_FILES_MODIFIED=FALSE'
Write-Host 'READ_ONLY=True'
Write-Host ('CLIPBOARD_CHARS='+$clipText.Length)
Write-Host ('CLIPBOARD_READY='+$clipOK)
if(!$clipOK){throw 'CLIPBOARD_VERIFY_FAILED'}
