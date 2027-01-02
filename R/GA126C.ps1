$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$dsha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$msha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$src='ga126-integrated'
$sourceCommit='1383529372b13a580fba8309547e060d045ceaa8'
$pyBlob='1efdabcc7e8abe9cb2671d0350f54aef35822ec0'
$helperBlob='4c97975e9664afb129395a85292a43b632875c9d'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G126_'+$tag)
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
if($sparse){& $git -C $rd sparse-checkout set --no-cone '/R/GA90.py' '/R/GA126.py';if($LASTEXITCODE -ne 0){$sparse=$false}}
if(!$sparse){try{& $git -C $rd sparse-checkout disable 2>$null|Out-Null}catch{}}
& $git -C $rd checkout -f $src
if($LASTEXITCODE -ne 0){throw 'CHECKOUT_FAILED'}
& $git -C $rd fetch --quiet --depth=1 origin $sourceCommit
if($LASTEXITCODE -ne 0){throw 'SOURCE_FETCH_FAILED'}
if((& $git -C $rd rev-parse FETCH_HEAD).Trim() -ne $sourceCommit){throw 'SOURCE_COMMIT_MISMATCH'}
& $git -C $rd reset --hard $sourceCommit
if($LASTEXITCODE -ne 0){throw 'SOURCE_RESET_FAILED'}
$scan=Join-Path $rd 'R\GA126.py';$helper=Join-Path $rd 'R\GA90.py'
if(!(Test-Path $scan -PathType Leaf) -or !(Test-Path $helper -PathType Leaf)){throw 'SOURCE_FILE_MISSING'}
$actualPy=(& $git -C $rd rev-parse 'HEAD:R/GA126.py').Trim()
$actualGa=(& $git -C $rd rev-parse 'HEAD:R/GA90.py').Trim()
if($actualPy -ne $pyBlob){throw ('GA126_BLOB_MISMATCH='+$actualPy)}
if($actualGa -ne $helperBlob){throw ('GA90_BLOB_MISMATCH='+$actualGa)}
if((& $git -C $rd hash-object $scan).Trim() -ne $pyBlob){throw 'GA126_DISK_BLOB_MISMATCH'}
if((& $git -C $rd hash-object $helper).Trim() -ne $helperBlob){throw 'GA90_DISK_BLOB_MISMATCH'}
Write-Host ('SOURCE_COMMIT='+$sourceCommit)
Write-Host ('GA126_SOURCE_BLOB='+$actualPy)
Write-Host ('GA90_SOURCE_BLOB='+$actualGa)
& $python -B -c "import ast,sys,capstone;src=open(sys.argv[1],encoding='utf-8').read();ast.parse(src);compile(src,sys.argv[1],'exec');print('PY_SYNTAX=True CAPSTONE='+capstone.__version__)" $scan
if($LASTEXITCODE -ne 0){throw 'PYTHON_SYNTAX_OR_DEPENDENCY'}
$priorEap=$ErrorActionPreference
$ErrorActionPreference='Continue'
try{
 & $python -u -B $scan --dll $dll --meta $meta --out $out --workers 7 2>&1 | Tee-Object -Variable scanOutput | ForEach-Object { Write-Host $_ }
 $scanExit=$LASTEXITCODE
}finally{$ErrorActionPreference=$priorEap}
if($scanExit -ne 0){throw ('GA126_SCAN_FAILED_EXIT='+$scanExit)}
if((Get-FileHash $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $dsha){throw 'DLL_CHANGED_DURING_SCAN'}
if((Get-FileHash $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $msha){throw 'META_CHANGED_DURING_SCAN'}
$names=@('00_method_window.csv','01_typed_field30.csv','02_field_accesses.csv','03_samebase_candidates.csv','04_window_outgoing_calls.csv','05_inbound_edges.csv','06_virtual_dispatch.csv','07_selected_disassembly.txt','08_summary.txt','09_object_field_lineage.csv','10_call_argument_lineage.csv','11_lineage_candidates.csv','12_ga126_summary.txt')
$files=@(Get-ChildItem $out -File)
if($files.Count -ne $names.Count){throw ('REPORT_COUNT='+$files.Count)}
foreach($n in $names){if(!(Test-Path (Join-Path $out $n) -PathType Leaf)){throw ('REPORT_MISSING='+$n)}}
if(@($files|Where-Object{$_.Length -ge 100000000}).Count){throw 'FILE_OVER_100MB'}
$sum=Get-Content -LiteralPath (Join-Path $out '12_ga126_summary.txt')
if($sum -notcontains 'GA126_TRACE_COMPLETE=True'){throw 'GA126_COMPLETION_MARKER_MISSING'}
$folder='R/O126C_'+$tag;$dest=Join-Path $rd ($folder -replace '/','\')
New-Item -ItemType Directory -Force -Path $dest|Out-Null
foreach($n in $names){Copy-Item (Join-Path $out $n) (Join-Path $dest $n)}
& $git -C $rd config core.longpaths true
& $git -C $rd config user.name 'Aniimo Research'
& $git -C $rd config user.email 'aniimo-research@users.noreply.github.com'
$pubBranch='ga126c-'+$tag
& $git -C $rd switch -c $pubBranch
if($LASTEXITCODE -ne 0){throw 'BRANCH_CREATE_FAILED'}
& $git -C $rd add --sparse -f -- $folder
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
$staged=@(& $git -C $rd diff --cached --name-only)
if($staged.Count -ne $names.Count){throw ('STAGED_COUNT='+$staged.Count)}
& $git -C $rd commit -m 'Publish integrated GA126 vegetation object-lineage trace'
if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $rd rev-parse HEAD).Trim()
& $git -C $rd -c http.version=HTTP/1.1 -c http.postBuffer=524288000 push origin ('HEAD:refs/heads/'+$pubBranch)
if($LASTEXITCODE -ne 0){throw 'PUSH_FAILED'}
& $git -C $rd fetch --quiet --depth=1 origin $pubBranch
if($LASTEXITCODE -ne 0){throw 'FETCH_FAILED'}
$remote=(& $git -C $rd rev-parse FETCH_HEAD).Trim()
if($remote -ne $local){throw 'HASH_MISMATCH'}
$readback=0
foreach($n in $names){$path=$folder+'/'+$n;$lh=(& $git -C $rd rev-parse ('HEAD:'+ $path)).Trim();$rh=(& $git -C $rd rev-parse ('FETCH_HEAD:'+ $path)).Trim();if(!$lh -or !$rh -or $lh -ne $rh){throw ('READBACK_MISMATCH='+$n)};$readback++}
if(@(& $git -C $rd status --porcelain).Count){throw 'WORKTREE_FINAL_DIRTY'}
$methods=@(Import-Csv -LiteralPath (Join-Path $out '00_method_window.csv'))
$same=@(Import-Csv -LiteralPath (Join-Path $out '03_samebase_candidates.csv')|Where-Object{([int]$_.field30_read4+[int]$_.field30_write4)-gt 0}|Select-Object -First 80)
$edges=@(Import-Csv -LiteralPath (Join-Path $out '05_inbound_edges.csv')|Select-Object -First 120)
$lineage=@(Import-Csv -LiteralPath (Join-Path $out '11_lineage_candidates.csv')|Sort-Object{[int]$_.heuristic_score}-Descending|Select-Object -First 100)
$calls=@(Import-Csv -LiteralPath (Join-Path $out '10_call_argument_lineage.csv')|Where-Object{$_.resource_pointer_argument -eq 'true' -or $_.target_role}|Select-Object -First 120)
$report='https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder
$clip=@('ANIIMO GA126 - RECORTE PARA ANALISE','BRANCH='+$pubBranch,'COMMIT='+$local,'HASH_MATCH=True','READBACK='+$readback,'REPORT='+$report,'')+$sum+@('','===== TOP OBJECT LINEAGE (HEURISTIC; NOT PROOF) =====')
foreach($x in $lineage){$clip+=($x.function_rva+','+$x.methods+','+$x.classification+','+$x.heuristic_score+','+$x.resource_path_field30_events+','+$x.resource_path_field148_events+','+$x.known_render_or_compute_targets)}
$clip+=@('','===== RESOURCE-POINTER CALL ARGUMENTS =====')
foreach($x in $calls){$clip+=($x.caller_rva+','+$x.site_rva+','+$x.target_rva+','+$x.target_role+','+$x.arg_rcx+','+$x.arg_rdx+','+$x.arg_r8+','+$x.arg_r9)}
$clip+=@('','===== INBOUND GENERATOR / RESOURCE / RENDER EDGES =====')
foreach($x in $edges){$clip+=($x.caller_rva+','+$x.site_rva+','+$x.target_rva+','+$x.target_role+','+$x.kind)}
$clip+=@('','METHOD_ROWS='+$methods.Count,'SAMEBASE_ROWS='+$same.Count,'READBACK_FILES='+$readback,'READ_ONLY=True')
$clipText=$clip -join [Environment]::NewLine
if($clipText.Length -gt 18000){$clipText=$clipText.Substring(0,18000)+[Environment]::NewLine+'[RECORTE; RELATORIOS COMPLETOS NO GITHUB]'}
$ok=$false
try{Set-Clipboard -Value $clipText;$v=Get-Clipboard -Raw;if($v.TrimEnd() -eq $clipText.TrimEnd()){$ok=$true}}catch{}
if(!$ok){try{$clipText|& "$env:SystemRoot\System32\clip.exe";$v=Get-Clipboard -Raw;if($v.TrimEnd() -eq $clipText.TrimEnd()){$ok=$true}}catch{}}
Write-Host ('BRANCH='+$pubBranch)
Write-Host ('COMMIT='+$local);Write-Host 'HASH_MATCH=True'
Write-Host ('READBACK='+$readback);Write-Host ('REPORT='+$report)
Write-Host ('CLIPBOARD_VERIFY='+$ok.ToString().ToUpperInvariant())
Write-Host 'GA126C_COMPLETE=True'
if(!$ok){throw 'CLIPBOARD_VERIFY_FAILED'}
