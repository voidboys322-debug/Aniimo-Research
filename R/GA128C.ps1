$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$dsha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$msha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$src='ga128-resource-lineage'
$sourceCommit='5f30b8eba5c0991aff2a2cc38062fc2abbaeb2d0'
$pyBlob='2e0f04fbbb1b80f4424ad7a1e987a3edf20f9107'
$gaBlob='4c97975e9664afb129395a85292a43b632875c9d'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$reuse=$false
$reuseOut=$null
$work=Join-Path $env:TEMP ('G128_'+$tag)
$reuseNames=@('01_direct_edges.csv','02_field_accesses.csv','03_field_groups.csv','04_object_candidates.csv','05_candidate_disasm.txt','06_slot100_calls.csv','07_slot100_vtables.csv','08_vtable_refs.csv','09_render_edges.csv','10_method_map.csv','11_register_flow.csv','12_notes.txt')
$prior=Get-ChildItem -LiteralPath $env:TEMP -Directory -Filter 'G128_*' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending
foreach($d in $prior){
 $candidate=Join-Path $d.FullName 'OUT'
 if(!(Test-Path $candidate -PathType Container)){continue}
 $items=@(Get-ChildItem -LiteralPath $candidate -File)
 if($items.Count -ne 12){continue}
 $found=@($items|ForEach-Object{$_.Name})
 if(@($reuseNames|Where-Object{$_ -notin $found}).Count){continue}
 if(@($items|Where-Object{$_.Length -ge 100000000}).Count){continue}
 $reuseOut=$candidate;$reuse=$true;break
}
$rd=Join-Path $work 'R';$out=if($reuse){$reuseOut}else{Join-Path $work 'OUT'}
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
if($sparse){& $git -C $rd sparse-checkout set --no-cone '/R/GA90.py' '/R/GA128.py';if($LASTEXITCODE -ne 0){$sparse=$false}}
if(!$sparse){try{& $git -C $rd sparse-checkout disable 2>$null|Out-Null}catch{}}
& $git -C $rd checkout -f $src
if($LASTEXITCODE -ne 0){throw 'CHECKOUT_FAILED'}
& $git -C $rd fetch --quiet --depth=1 origin $sourceCommit
if($LASTEXITCODE -ne 0){throw 'SOURCE_FETCH_FAILED'}
if((& $git -C $rd rev-parse FETCH_HEAD).Trim() -ne $sourceCommit){throw 'SOURCE_COMMIT_MISMATCH'}
& $git -C $rd reset --hard $sourceCommit
if($LASTEXITCODE -ne 0){throw 'SOURCE_RESET_FAILED'}
$scan=Join-Path $rd 'R\GA128.py';$helper=Join-Path $rd 'R\GA90.py'
if(!(Test-Path $scan -PathType Leaf) -or !(Test-Path $helper -PathType Leaf)){throw 'SOURCE_FILE_MISSING'}
$actualPy=(& $git -C $rd rev-parse 'HEAD:R/GA128.py').Trim()
$actualGa=(& $git -C $rd rev-parse 'HEAD:R/GA90.py').Trim()
if($actualPy -ne $pyBlob){throw ('GA128_BLOB_MISMATCH='+$actualPy)}
if($actualGa -ne $gaBlob){throw ('GA90_BLOB_MISMATCH='+$actualGa)}
if((& $git -C $rd hash-object $scan).Trim() -ne $pyBlob){throw 'GA128_DISK_BLOB_MISMATCH'}
if((& $git -C $rd hash-object $helper).Trim() -ne $gaBlob){throw 'GA90_DISK_BLOB_MISMATCH'}
Write-Host ('SOURCE_COMMIT='+$sourceCommit)
Write-Host ('GA128_SOURCE_BLOB='+$actualPy)
Write-Host ('GA90_SOURCE_BLOB='+$actualGa)
& $python -B -c "import ast,sys,capstone;src=open(sys.argv[1],encoding='utf-8').read();ast.parse(src);compile(src,sys.argv[1],'exec');print('PY_SYNTAX=True CAPSTONE='+capstone.__version__)" $scan
if($LASTEXITCODE -ne 0){throw 'PYTHON_SYNTAX_OR_DEPENDENCY'}
if($reuse){
 Write-Host ('REUSING_EXISTING_SCAN='+$out)
 $disPath=Join-Path $out '05_candidate_disasm.txt'
 $disText=[IO.File]::ReadAllText($disPath)
 $disText=$disText.Replace('\n',[Environment]::NewLine)
 [IO.File]::WriteAllText($disPath,$disText,[Text.UTF8Encoding]::new($false))
 $notePath=Join-Path $out '12_notes.txt'
 $noteText=[IO.File]::ReadAllText($notePath).Replace('\n',[Environment]::NewLine)
 [IO.File]::WriteAllText($notePath,$noteText,[Text.UTF8Encoding]::new($false))
 function Get-CsvRows([string]$Name){$rows=Import-Csv -LiteralPath (Join-Path $out $Name);return ($rows|Measure-Object).Count}
 $summary=@(
  'ANIIMO GA128 TARGETED OBJECT LINEAGE / VIRTUAL SLOT / VEGETATION RENDER CROSS-CHECK',
  'GAMEASSEMBLY_SHA256='+$dsha,'METADATA_SHA256='+$msha,
  'P_DATA_FUNCTIONS=383976','SCRIPTS_METHOD_COUNT=57961',
  'ALL_CODE_TARGET_DIRECT_EDGES='+ (Get-CsvRows '01_direct_edges.csv'),
  'FIELD_ACCESS_ROWS='+ (Get-CsvRows '02_field_accesses.csv'),
  'FIELD_BASE_GROUPS='+ (Get-CsvRows '03_field_groups.csv'),
  'OBJECT_LAYOUT_CANDIDATE_GROUPS='+ (Get-CsvRows '04_object_candidates.csv'),
  'VIRTUAL_SLOT_100_CALL_SITES='+ (Get-CsvRows '06_slot100_calls.csv'),
  'STATIC_SLOT100_VTABLE_CANDIDATES='+ (Get-CsvRows '07_slot100_vtables.csv'),
  'STATIC_REFERENCES_TO_VTABLE_STARTS='+ (Get-CsvRows '08_vtable_refs.csv'),
  'RENDER_TARGET_DIRECT_EDGES='+ (Get-CsvRows '09_render_edges.csv'),
  'CANDIDATE_FUNCTIONS_DISASSEMBLED='+([regex]::Matches($disText,'FUNCTION_RVA=')).Count,
  'METHOD_MAP_ROWS='+ (Get-CsvRows '10_method_map.csv'),
  'PROCESS_MEMORY_ACCESSED=FALSE','PROCESS_MEMORY_WRITTEN=FALSE',
  'GAME_FILES_MODIFIED=FALSE','UAB_FILES_MODIFIED=FALSE','READ_ONLY=True',
  'REPORT_FILES=13','GA128_TRACE_COMPLETE=True','REUSED_EXISTING_SCAN=True'
 )
 [IO.File]::WriteAllLines((Join-Path $out '00_summary.txt'),$summary,[Text.UTF8Encoding]::new($false))
}else{
 $priorEap=$ErrorActionPreference
 $ErrorActionPreference='Continue'
 try{
  & $python -u -B $scan --dll $dll --meta $meta --out $out --workers 7 2>&1 | Tee-Object -Variable scanOutput | ForEach-Object { Write-Host $_ }
  $scanExit=$LASTEXITCODE
 }finally{$ErrorActionPreference=$priorEap}
 if($scanExit -ne 0){throw ('GA128_SCAN_FAILED_EXIT='+$scanExit)}
}
if((Get-FileHash $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $dsha){throw 'DLL_CHANGED_DURING_SCAN'}
if((Get-FileHash $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $msha){throw 'META_CHANGED_DURING_SCAN'}
$names=@('00_summary.txt','01_direct_edges.csv','02_field_accesses.csv','03_field_groups.csv','04_object_candidates.csv','05_candidate_disasm.txt','06_slot100_calls.csv','07_slot100_vtables.csv','08_vtable_refs.csv','09_render_edges.csv','10_method_map.csv','11_register_flow.csv','12_notes.txt')
$files=@(Get-ChildItem $out -File)
if($files.Count -ne $names.Count){throw ('REPORT_COUNT='+$files.Count)}
foreach($n in $names){if(!(Test-Path (Join-Path $out $n) -PathType Leaf)){throw ('REPORT_MISSING='+$n)}}
if(@($files|Where-Object{$_.Length -ge 100000000}).Count){throw 'FILE_OVER_100MB'}
$sum=Get-Content -LiteralPath (Join-Path $out '00_summary.txt')
if($sum -notcontains 'GA128_TRACE_COMPLETE=True'){throw 'GA128_COMPLETION_MARKER_MISSING'}
$folder='R/O128C_'+$tag;$dest=Join-Path $rd ($folder -replace '/','\')
New-Item -ItemType Directory -Force -Path $dest|Out-Null
foreach($n in $names){Copy-Item (Join-Path $out $n) (Join-Path $dest $n)}
& $git -C $rd config core.longpaths true
& $git -C $rd config user.name 'Aniimo Research'
& $git -C $rd config user.email 'aniimo-research@users.noreply.github.com'
$pubBranch='ga128c-'+$tag
& $git -C $rd switch -c $pubBranch
if($LASTEXITCODE -ne 0){throw 'BRANCH_CREATE_FAILED'}
& $git -C $rd add --sparse -f -- $folder
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
$staged=@(& $git -C $rd diff --cached --name-only)
if($staged.Count -ne $names.Count){throw ('STAGED_COUNT='+$staged.Count)}
& $git -C $rd commit -m 'Publish GA128 targeted resource object lineage trace'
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
$report='https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder
$clip=@('ANIIMO GA128 - RECORTE PARA ANALISE','BRANCH='+$pubBranch,'COMMIT='+$local,'HASH_MATCH=True','READBACK='+$readback,'REPORT='+$report,'')+$sum+@('','===== OBJECT CANDIDATES TOP 80 =====')
$cands=@(Import-Csv -LiteralPath (Join-Path $out '04_object_candidates.csv')|Select-Object -First 80)
foreach($x in $cands){$clip+=($x.function_rva+','+$x.methods+','+$x.base_register+','+$x.offsets+','+$x.score+','+$x.w140+','+$x.w148+','+$x.w30+','+$x.w3c)}
$clip+=@('','===== DIRECT EDGES =====')
foreach($x in @(Import-Csv -LiteralPath (Join-Path $out '01_direct_edges.csv')|Select-Object -First 160)){$clip+=($x.caller_rva+','+$x.site_rva+','+$x.target_rva+','+$x.target_role+','+$x.kind+','+$x.arg0_origin)}
$clip+=@('','===== SLOT 0x100 CALLS =====')
foreach($x in @(Import-Csv -LiteralPath (Join-Path $out '06_slot100_calls.csv')|Select-Object -First 100)){$clip+=($x.function_rva+','+$x.load_site_rva+','+$x.dispatch_site_rva+','+$x.vtable_base_origin)}
$clip+=@('','===== STATIC SLOT 0x100 TABLES =====')
foreach($x in @(Import-Csv -LiteralPath (Join-Path $out '07_slot100_vtables.csv')|Select-Object -First 120)){$clip+=($x.table_start_rva+','+$x.slot_function_rva+','+$x.slot_methodinfo_rva+','+$x.neighbor_valid_pairs+','+$x.slot_method_indices)}
$clip+=@('','===== RENDER EDGES =====')
foreach($x in @(Import-Csv -LiteralPath (Join-Path $out '09_render_edges.csv')|Select-Object -First 100)){$clip+=($x.caller_rva+','+$x.target_rva+','+$x.target_role+','+$x.kind+','+$x.arg0_origin)}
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
Write-Host 'GA128C_COMPLETE=True'
if(!$ok){throw 'CLIPBOARD_VERIFY_FAILED'}
