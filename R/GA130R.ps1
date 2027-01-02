$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$dsha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$msha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$out=Join-Path $env:TEMP 'G130_270102_101629\OUT'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$src='ga130-object-id'
$sourceCommit='8731ff1d165589edda1c1d506f69382bf662c98a'
$tag='270102_101629'
$names=@('00_summary.txt','01_direct_edges.csv','02_call_argument_lineage.csv','03_typed_field_accesses.csv','04_typed_object_groups.csv','05_pair_writer_candidates.csv','06_pair_writer_inbound.csv','07_call_contexts.txt','08_selected_disasm.txt','09_static_pointer_cells.csv','10_method_map.csv','11_generator_groups.csv','12_notes.txt')
$python=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
$git=(Get-Command git.exe -ErrorAction Stop).Source
if(!(Test-Path $dll -PathType Leaf) -or !(Test-Path $meta -PathType Leaf)){throw 'GAME_INPUT_MISSING'}
if((Get-FileHash $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $dsha){throw 'GAMEASSEMBLY_HASH_CHANGED'}
if((Get-FileHash $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $msha){throw 'METADATA_HASH_CHANGED'}
if(!(Test-Path $out -PathType Container)){throw ('COMPLETED_OUTPUT_NOT_FOUND='+$out)}
$files=@(Get-ChildItem -LiteralPath $out -File)
if($files.Count -ne $names.Count){throw ('REPORT_COUNT='+$files.Count)}
foreach($n in $names){if(!(Test-Path (Join-Path $out $n) -PathType Leaf)){throw ('REPORT_MISSING='+$n)}}
if(@($files|Where-Object{$_.Length -ge 100000000}).Count){throw 'FILE_OVER_100MB'}
$sum=Get-Content -LiteralPath (Join-Path $out '00_summary.txt')
if($sum -notcontains 'GA130_TRACE_COMPLETE=True'){throw 'GA130_COMPLETION_MARKER_MISSING'}
if($sum -notcontains 'REPORT_FILES=13'){throw 'GA130_REPORT_COUNT_MARKER_MISSING'}
$counts=@{}
foreach($n in @('01_direct_edges.csv','02_call_argument_lineage.csv','03_typed_field_accesses.csv','04_typed_object_groups.csv','05_pair_writer_candidates.csv','06_pair_writer_inbound.csv','09_static_pointer_cells.csv','10_method_map.csv','11_generator_groups.csv')){
 $counts[$n]=@(Import-Csv -LiteralPath (Join-Path $out $n)).Count
}
if($counts['01_direct_edges.csv'] -ne 71){throw ('DIRECT_EDGE_COUNT_MISMATCH='+$counts['01_direct_edges.csv'])}
if($counts['02_call_argument_lineage.csv'] -ne 71){throw ('ARGUMENT_ROW_COUNT_MISMATCH='+$counts['02_call_argument_lineage.csv'])}
if($counts['03_typed_field_accesses.csv'] -ne 51748){throw ('FIELD_ACCESS_COUNT_MISMATCH='+$counts['03_typed_field_accesses.csv'])}
if($counts['04_typed_object_groups.csv'] -ne 26700){throw ('OBJECT_GROUP_COUNT_MISMATCH='+$counts['04_typed_object_groups.csv'])}
if($counts['05_pair_writer_candidates.csv'] -ne 79){throw ('PAIR_WRITER_COUNT_MISMATCH='+$counts['05_pair_writer_candidates.csv'])}
if($counts['06_pair_writer_inbound.csv'] -ne 50){throw ('WRITER_EDGE_COUNT_MISMATCH='+$counts['06_pair_writer_inbound.csv'])}
if($counts['09_static_pointer_cells.csv'] -ne 81){throw ('STATIC_POINTER_COUNT_MISMATCH='+$counts['09_static_pointer_cells.csv'])}
if((Get-FileHash $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $dsha){throw 'DLL_CHANGED_BEFORE_PUBLICATION'}
if((Get-FileHash $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $msha){throw 'META_CHANGED_BEFORE_PUBLICATION'}
$work=Join-Path $env:TEMP ('G130R_'+(Get-Date -Format 'yyMMdd_HHmmss'))
$rd=Join-Path $work 'R';$folder='R/O130C_'+$tag;$dest=Join-Path $rd ($folder -replace '/','\')
New-Item -ItemType Directory -Force -Path $work|Out-Null
& $git clone --depth 1 --filter=blob:none --no-checkout --single-branch --branch $src $repo $rd
if($LASTEXITCODE -ne 0){throw 'CLONE_FAILED'}
$sparse=$true
& $git -C $rd sparse-checkout init --no-cone
if($LASTEXITCODE -ne 0){$sparse=$false}
if($sparse){& $git -C $rd sparse-checkout set --no-cone '/R/GA90.py' '/R/GA130.py' '/R/GA130C.ps1';if($LASTEXITCODE -ne 0){$sparse=$false}}
if(!$sparse){try{& $git -C $rd sparse-checkout disable 2>$null|Out-Null}catch{}}
& $git -C $rd checkout -f $src
if($LASTEXITCODE -ne 0){throw 'CHECKOUT_FAILED'}
if((& $git -C $rd rev-parse HEAD).Trim() -ne $sourceCommit){throw 'SOURCE_COMMIT_MISMATCH'}
if((& $git -C $rd rev-parse 'HEAD:R/GA130.py').Trim() -ne 'a28a4e3b80461f7c3465f988ae583c878cb590ff'){throw 'FIXED_SCANNER_BLOB_MISMATCH'}
if((& $git -C $rd rev-parse 'HEAD:R/GA130C.ps1').Trim() -ne 'fb69b45d3d11b3775efea9394cf7bc11ae4f899e'){throw 'FIXED_RUNNER_BLOB_MISMATCH'}
New-Item -ItemType Directory -Force -Path $dest|Out-Null
foreach($n in $names){Copy-Item -LiteralPath (Join-Path $out $n) -Destination (Join-Path $dest $n)}
foreach($n in $names){
 $a=(Get-FileHash -LiteralPath (Join-Path $out $n) -Algorithm SHA256).Hash
 $b=(Get-FileHash -LiteralPath (Join-Path $dest $n) -Algorithm SHA256).Hash
 if($a -ne $b){throw ('COPY_HASH_MISMATCH='+$n)}
}
& $git -C $rd config core.longpaths true
& $git -C $rd config user.name 'Aniimo Research'
& $git -C $rd config user.email 'aniimo-research@users.noreply.github.com'
$pubBranch='ga130p-'+$tag
& $git -C $rd switch -c $pubBranch
if($LASTEXITCODE -ne 0){throw 'BRANCH_CREATE_FAILED'}
& $git -C $rd add --sparse -f -- $folder
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
$staged=@(& $git -C $rd diff --cached --name-only)
if($staged.Count -ne $names.Count){throw ('STAGED_COUNT='+$staged.Count)}
& $git -C $rd commit -m 'Publish recovered GA130 completed analysis reports'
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
if((Get-FileHash $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $dsha){throw 'DLL_CHANGED_DURING_RECOVERY'}
if((Get-FileHash $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $msha){throw 'META_CHANGED_DURING_RECOVERY'}
$report='https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder
$clip=@('ANIIMO GA130 - RECUPERACAO DOS RELATORIOS','BRANCH='+$pubBranch,'COMMIT='+$local,'HASH_MATCH=True','READBACK='+$readback,'REPORT='+$report,'')+$sum+@('','===== VALIDATED REPORT ROWS =====')
foreach($n in @('01_direct_edges.csv','02_call_argument_lineage.csv','03_typed_field_accesses.csv','04_typed_object_groups.csv','05_pair_writer_candidates.csv','06_pair_writer_inbound.csv','09_static_pointer_cells.csv','10_method_map.csv','11_generator_groups.csv')){$clip+=($n+'='+$counts[$n])}
$clip+=@('','===== GENERATOR GROUPS =====')
foreach($x in @(Import-Csv -LiteralPath (Join-Path $out '11_generator_groups.csv')|Select-Object -First 80)){
 $line=@($x.function_rva,$x.methods,$x.base_register,$x.offsets,$x.w50,$x.r30,$x.w30,$x.w3c,$x.score)|ForEach-Object{[string]$_};$clip+=($line -join ',')
}
$clip+=@('','===== PAIR WRITERS =====')
foreach($x in @(Import-Csv -LiteralPath (Join-Path $out '05_pair_writer_candidates.csv')|Select-Object -First 80)){
 $line=@($x.function_rva,$x.methods,$x.base_register,$x.offsets,$x.w140_qword,$x.w148_qword,$x.r50,$x.w50,$x.score)|ForEach-Object{[string]$_};$clip+=($line -join ',')
}
$clip+=@('','===== CALL ARGUMENT LINEAGE =====')
foreach($x in @(Import-Csv -LiteralPath (Join-Path $out '02_call_argument_lineage.csv')|Select-Object -First 180)){
 $line=@($x.target_rva,$x.target_role,$x.caller_rva,$x.call_site_rva,$x.arg0_origin,$x.arg1_origin,$x.arg2_origin,$x.arg3_origin)|ForEach-Object{[string]$_};$clip+=($line -join ',')
}
$clip+=@('','===== WRITER INBOUND =====')
foreach($x in @(Import-Csv -LiteralPath (Join-Path $out '06_pair_writer_inbound.csv')|Select-Object -First 120)){
 $line=@($x.target_rva,$x.caller_rva,$x.call_site_rva,$x.caller_size)|ForEach-Object{[string]$_};$clip+=($line -join ',')
}
$clip+=@('','REPORT_FILES='+$readback,'READ_ONLY=True','RESCAN_PERFORMED=FALSE')
$clipText=$clip -join [Environment]::NewLine
if($clipText.Length -gt 18000){$clipText=$clipText.Substring(0,18000)+[Environment]::NewLine+'[RECORTE; RELATORIOS COMPLETOS NO GITHUB]'}
$ok=$false
try{Set-Clipboard -Value $clipText;$v=Get-Clipboard -Raw;if($v.TrimEnd() -eq $clipText.TrimEnd()){$ok=$true}}catch{}
if(!$ok){try{$clipText|& "$env:SystemRoot\System32\clip.exe";$v=Get-Clipboard -Raw;if($v.TrimEnd() -eq $clipText.TrimEnd()){$ok=$true}}catch{}}
Write-Host ('BRANCH='+$pubBranch)
Write-Host ('COMMIT='+$local);Write-Host 'HASH_MATCH=True'
Write-Host ('READBACK='+$readback);Write-Host ('REPORT='+$report)
Write-Host ('CLIPBOARD_VERIFY='+$ok.ToString().ToUpperInvariant())
Write-Host 'GA130_RECOVERY_COMPLETE=True'
if(!$ok){throw 'CLIPBOARD_VERIFY_FAILED'}
