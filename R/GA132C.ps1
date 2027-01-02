$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$dsha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$msha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$src='ga132-object-flow'
$sourceCommit='1e1cdb57ba2fc2bd0a05697c5cfb26739cb4dc6b'
$pyBlob='cafae9176eb301d1ecdba4a11cda5741d22889c5'
$gaBlob='4c97975e9664afb129395a85292a43b632875c9d'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G132_'+$tag)
$rd=Join-Path $work 'R';$out=Join-Path $work 'OUT'
$python=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
$git=(Get-Command git.exe -ErrorAction Stop).Source
if(!(Test-Path $dll -PathType Leaf) -or !(Test-Path $meta -PathType Leaf) -or !(Test-Path $python -PathType Leaf)){throw 'INPUT_MISSING'}
if((Get-FileHash $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $dsha){throw 'GAMEASSEMBLY_HASH_CHANGED'}
if((Get-FileHash $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $msha){throw 'METADATA_HASH_CHANGED'}
$env:PYTHONDONTWRITEBYTECODE='1';$env:PYTHONUNBUFFERED='1'
New-Item -ItemType Directory -Force -Path $work,$out|Out-Null
& $git clone --depth 1 --filter=blob:none --no-checkout --single-branch --branch $src $repo $rd
if($LASTEXITCODE -ne 0){throw 'CLONE_FAILED'}
$sparse=$true
& $git -C $rd sparse-checkout init --no-cone
if($LASTEXITCODE -ne 0){$sparse=$false}
if($sparse){& $git -C $rd sparse-checkout set --no-cone '/R/GA90.py' '/R/GA132.py';if($LASTEXITCODE -ne 0){$sparse=$false}}
if(!$sparse){try{& $git -C $rd sparse-checkout disable 2>$null|Out-Null}catch{}}
& $git -C $rd checkout -f $src
if($LASTEXITCODE -ne 0){throw 'CHECKOUT_FAILED'}
& $git -C $rd fetch --quiet --depth=1 origin $sourceCommit
if($LASTEXITCODE -ne 0){throw 'SOURCE_FETCH_FAILED'}
if((& $git -C $rd rev-parse FETCH_HEAD).Trim() -ne $sourceCommit){throw 'SOURCE_COMMIT_MISMATCH'}
& $git -C $rd reset --hard $sourceCommit
if($LASTEXITCODE -ne 0){throw 'SOURCE_RESET_FAILED'}
$scan=Join-Path $rd 'R\GA132.py';$helper=Join-Path $rd 'R\GA90.py'
if(!(Test-Path $scan -PathType Leaf) -or !(Test-Path $helper -PathType Leaf)){throw 'SOURCE_FILE_MISSING'}
$actualPy=(& $git -C $rd rev-parse 'HEAD:R/GA132.py').Trim()
$actualGa=(& $git -C $rd rev-parse 'HEAD:R/GA90.py').Trim()
if($actualPy -ne $pyBlob){throw ('GA132_BLOB_MISMATCH='+$actualPy)}
if($actualGa -ne $gaBlob){throw ('GA90_BLOB_MISMATCH='+$actualGa)}
if((& $git -C $rd hash-object $scan).Trim() -ne $pyBlob){throw 'GA132_DISK_BLOB_MISMATCH'}
if((& $git -C $rd hash-object $helper).Trim() -ne $gaBlob){throw 'GA90_DISK_BLOB_MISMATCH'}
Write-Host ('SOURCE_COMMIT='+$sourceCommit)
Write-Host ('GA132_SOURCE_BLOB='+$actualPy)
Write-Host ('GA90_SOURCE_BLOB='+$actualGa)
& $python -B -c "import ast,sys,capstone;src=open(sys.argv[1],encoding='utf-8').read();ast.parse(src);compile(src,sys.argv[1],'exec');print('PY_SYNTAX=True CAPSTONE='+capstone.__version__)" $scan
if($LASTEXITCODE -ne 0){throw 'PYTHON_SYNTAX_OR_DEPENDENCY'}
$priorEap=$ErrorActionPreference;$ErrorActionPreference='Continue'
try{
 & $python -u -B $scan --dll $dll --meta $meta --out $out 2>&1 | Tee-Object -Variable scanOutput | ForEach-Object { Write-Host $_ }
 $scanExit=$LASTEXITCODE
}finally{$ErrorActionPreference=$priorEap}
if($scanExit -ne 0){throw ('GA132_SCAN_FAILED_EXIT='+$scanExit)}
if((Get-FileHash $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $dsha){throw 'DLL_CHANGED_DURING_SCAN'}
if((Get-FileHash $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $msha){throw 'META_CHANGED_DURING_SCAN'}
$names=@('00_summary.txt','01_focus_methods.csv','02_field_accesses.csv','03_field_writes.csv','04_call_edges.csv','05_indirect_calls.csv','06_argument_lineage.csv','07_store_lineage.csv','08_focus_callers.csv','09_branch_target_owners.csv','10_static_pointer_cells.csv','11_focus_disasm.txt','12_store_contexts.txt','13_notes.txt')
$files=@(Get-ChildItem $out -File)
if($files.Count -ne $names.Count){throw ('REPORT_COUNT='+$files.Count)}
foreach($n in $names){if(!(Test-Path (Join-Path $out $n) -PathType Leaf)){throw ('REPORT_MISSING='+$n)}}
if(@($files|Where-Object{$_.Length -ge 100000000}).Count){throw 'FILE_OVER_100MB'}
$sum=Get-Content -LiteralPath (Join-Path $out '00_summary.txt')
if($sum -notcontains 'GA132_TRACE_COMPLETE=True'){throw 'GA132_COMPLETION_MARKER_MISSING'}
$folder='R/O132C_'+$tag;$dest=Join-Path $rd ($folder -replace '/','\')
New-Item -ItemType Directory -Force -Path $dest|Out-Null
foreach($n in $names){Copy-Item (Join-Path $out $n) (Join-Path $dest $n)}
foreach($n in $names){
 if((Get-FileHash (Join-Path $out $n) -Algorithm SHA256).Hash -ne (Get-FileHash (Join-Path $dest $n) -Algorithm SHA256).Hash){throw ('COPY_HASH_MISMATCH='+$n)}
}
& $git -C $rd config core.longpaths true
& $git -C $rd config user.name 'Aniimo Research'
& $git -C $rd config user.email 'aniimo-research@users.noreply.github.com'
$pubBranch='ga132c-'+$tag
& $git -C $rd switch -c $pubBranch
if($LASTEXITCODE -ne 0){throw 'BRANCH_CREATE_FAILED'}
& $git -C $rd add --sparse -f -- $folder
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
$staged=@(& $git -C $rd diff --cached --name-only)
if($staged.Count -ne $names.Count){throw ('STAGED_COUNT='+$staged.Count)}
& $git -C $rd commit -m 'Publish GA132 object handoff and resource identity trace'
if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $rd rev-parse HEAD).Trim()
& $git -C $rd -c http.version=HTTP/1.1 -c http.postBuffer=524288000 push origin ('HEAD:refs/heads/'+$pubBranch)
if($LASTEXITCODE -ne 0){throw 'PUSH_FAILED'}
& $git -C $rd fetch --quiet --depth=1 origin $pubBranch
if($LASTEXITCODE -ne 0){throw 'FETCH_FAILED'}
$remote=(& $git -C $rd rev-parse FETCH_HEAD).Trim()
if($remote -ne $local){throw 'HASH_MISMATCH'}
$readback=0
foreach($n in $names){
 $path=$folder+'/'+$n
 $lh=(& $git -C $rd rev-parse ('HEAD:'+ $path)).Trim()
 $rh=(& $git -C $rd rev-parse ('FETCH_HEAD:'+ $path)).Trim()
 if(!$lh -or !$rh -or $lh -ne $rh){throw ('READBACK_MISMATCH='+$n)}
 $readback++
}
if(@(& $git -C $rd status --porcelain).Count){throw 'WORKTREE_FINAL_DIRTY'}
if((Get-FileHash $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $dsha){throw 'DLL_CHANGED_DURING_PUBLICATION'}
if((Get-FileHash $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $msha){throw 'META_CHANGED_DURING_PUBLICATION'}
$report='https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder
$clip=@('ANIIMO GA132 - OBJETO / RECURSO / FLUXO','BRANCH='+$pubBranch,'COMMIT='+$local,'HASH_MATCH=True','READBACK='+$readback,'REPORT='+$report,'')+$sum
$clip+=@('','===== PLUS50 STORE LINEAGE =====')
foreach($x in @(Import-Csv (Join-Path $out '07_store_lineage.csv'))){
 $clip+=(@($x.function_rva,$x.methods,$x.site_rva,$x.base_origin,$x.size,$x.source_origin,$x.instruction)|ForEach-Object{[string]$_}) -join ','
}
$clip+=@('','===== FOCUS CALLERS =====')
foreach($x in @(Import-Csv (Join-Path $out '08_focus_callers.csv')|Select-Object -First 160)){
 $clip+=(@($x.target_rva,$x.caller_rva,$x.call_site_rva,$x.caller_size)|ForEach-Object{[string]$_}) -join ','
}
$clip+=@('','===== INDIRECT CALLS =====')
foreach($x in @(Import-Csv (Join-Path $out '05_indirect_calls.csv')|Select-Object -First 100)){
 $clip+=(@($x.function_rva,$x.methods,$x.site_rva,$x.target_origin,$x.arg0,$x.arg1,$x.arg2,$x.arg3,$x.instruction)|ForEach-Object{[string]$_}) -join ','
}
$clip+=@('','===== BRANCH TARGET OWNERS =====')
foreach($x in @(Import-Csv (Join-Path $out '09_branch_target_owners.csv')|Select-Object -First 100)){
 $clip+=(@($x.source_function,$x.source_methods,$x.site_rva,$x.branch_kind,$x.target_rva,$x.target_owner_rva,$x.target_methods)|ForEach-Object{[string]$_}) -join ','
}
$clip+=@('','REPORT_FILES='+$readback,'READ_ONLY=True')
$clipText=$clip -join [Environment]::NewLine
if($clipText.Length -gt 18000){$clipText=$clipText.Substring(0,18000)+[Environment]::NewLine+'[RECORTE; RELATORIOS COMPLETOS NO GITHUB]'}
$ok=$false
try{Set-Clipboard -Value $clipText;$v=Get-Clipboard -Raw;if($v.TrimEnd() -eq $clipText.TrimEnd()){$ok=$true}}catch{}
if(!$ok){try{$clipText|& "$env:SystemRoot\System32\clip.exe";$v=Get-Clipboard -Raw;if($v.TrimEnd() -eq $clipText.TrimEnd()){$ok=$true}}catch{}}
Write-Host ('BRANCH='+$pubBranch)
Write-Host ('COMMIT='+$local);Write-Host 'HASH_MATCH=True'
Write-Host ('READBACK='+$readback);Write-Host ('REPORT='+$report)
Write-Host ('CLIPBOARD_VERIFY='+$ok.ToString().ToUpperInvariant())
Write-Host 'GA132_RECOVERY_PUBLICATION_COMPLETE=True'
if(!$ok){throw 'CLIPBOARD_VERIFY_FAILED'}
