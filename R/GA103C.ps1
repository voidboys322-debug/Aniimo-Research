$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$dsha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$msha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$writersSha='80dc7308ca18785f26326b4b34c7002bd9e7788f'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$src='ga103-indirect-config-lineage'
$ga102Commit='3eacd74b52fcf70fd91b414daca130ca12f719db'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G103_'+$tag)
$rd=Join-Path $work 'R';$out=Join-Path $work 'OUT';$inDir=Join-Path $work 'INPUT'
$py=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
$git=(Get-Command git.exe -ErrorAction Stop).Source
if(!(Test-Path $dll -PathType Leaf) -or !(Test-Path $meta -PathType Leaf) -or !(Test-Path $py -PathType Leaf)){throw 'INPUT_MISSING'}
if((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $dsha){throw 'GAMEASSEMBLY_HASH_CHANGED'}
if((Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $msha){throw 'METADATA_HASH_CHANGED'}
$env:PYTHONDONTWRITEBYTECODE='1';$env:PYTHONUNBUFFERED='1'
New-Item -ItemType Directory -Force -Path $work,$out,$inDir|Out-Null
& $git clone --depth 1 --filter=blob:none --no-checkout --single-branch --branch $src $repo $rd
if($LASTEXITCODE -ne 0){throw 'CLONE_FAILED'}
$sparse=$true
& $git -C $rd sparse-checkout init --no-cone
if($LASTEXITCODE -ne 0){$sparse=$false}
if($sparse){
 & $git -C $rd sparse-checkout set --no-cone '/R/GA90.py' '/R/GA103.py'
 if($LASTEXITCODE -ne 0){$sparse=$false}
}
if(!$sparse){try{& $git -C $rd sparse-checkout disable 2>$null|Out-Null}catch{}}
& $git -C $rd checkout -f $src
if($LASTEXITCODE -ne 0){throw 'CHECKOUT_FAILED'}
& $git -C $rd fetch --quiet --depth=1 origin $src
if($LASTEXITCODE -ne 0){throw 'SOURCE_REFRESH_FAILED'}
& $git -C $rd reset --hard FETCH_HEAD
if($LASTEXITCODE -ne 0){throw 'SOURCE_RESET_FAILED'}
$sourceCommit=(& $git -C $rd rev-parse HEAD).Trim()
$scan=Join-Path $rd 'R\GA103.py';$ga=Join-Path $rd 'R\GA90.py'
$scanBlob=(& $git -C $rd rev-parse 'HEAD:R/GA103.py').Trim()
$gaBlob=(& $git -C $rd rev-parse 'HEAD:R/GA90.py').Trim()
if($scanBlob -ne 'f35f112e085260d74128e4483a20dbde5b609066'){throw ('GA103_SOURCE_BLOB_MISMATCH='+$scanBlob)}
if($gaBlob -ne '4c97975e9664afb129395a85292a43b632875c9d'){throw ('GA90_SOURCE_BLOB_MISMATCH='+$gaBlob)}
foreach($q in @($scan,$ga)){if(!(Test-Path -LiteralPath $q -PathType Leaf)){throw ('SOURCE_FILE_MISSING='+$q)}}
if((& $git -C $rd hash-object $scan).Trim() -ne $scanBlob){throw 'GA103_DISK_BLOB_MISMATCH'}
if((& $git -C $rd hash-object $ga).Trim() -ne $gaBlob){throw 'GA90_DISK_BLOB_MISMATCH'}
& $git -C $rd fetch --quiet --depth=1 origin $ga102Commit
if($LASTEXITCODE -ne 0){throw 'GA102_COMMIT_FETCH_FAILED'}
$fetchedGa102=(& $git -C $rd rev-parse FETCH_HEAD).Trim()
if($fetchedGa102 -ne $ga102Commit){throw ('GA102_COMMIT_MISMATCH='+$fetchedGa102)}
$writers=Join-Path $inDir '04_arg1_receiver_writers.csv'
$extract="import subprocess,sys; spec=sys.argv[2]+':R/O102C_261231_193204/04_arg1_receiver_writers.csv'; data=subprocess.check_output(['git','-C',sys.argv[1],'cat-file','blob',spec]); open(sys.argv[3],'wb').write(data); print('GA102_WRITERS_BYTES='+str(len(data)))"
& $py -B -c $extract $rd $ga102Commit $writers
if($LASTEXITCODE -ne 0){throw 'GA102_WRITERS_EXTRACTION_FAILED'}
$writersActual=(& $git -C $rd hash-object $writers).Trim()
if($writersActual -ne $writersSha){throw ('GA102_WRITERS_BLOB_MISMATCH='+$writersActual)}
Write-Host ('SOURCE_COMMIT='+$sourceCommit)
Write-Host ('GA103_SOURCE_BLOB='+$scanBlob)
Write-Host ('GA90_SOURCE_BLOB='+$gaBlob)
Write-Host ('GA102_WRITERS_BLOB='+$writersActual)
Write-Host 'INPUT_BLOBS_VERIFIED=1'
& $py -B -c "import ast,sys,capstone;ast.parse(open(sys.argv[1],encoding='utf-8').read());print('PY_SYNTAX=True CAPSTONE='+capstone.__version__)" $scan
if($LASTEXITCODE -ne 0){throw 'PYTHON_SYNTAX_OR_DEPENDENCY'}
& $py -B $scan --dll $dll --meta $meta --writers $writers --out $out
if($LASTEXITCODE -ne 0){throw 'GA103_SCAN_FAILED'}
if((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $dsha){throw 'DLL_CHANGED_DURING_SCAN'}
if((Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $msha){throw 'META_CHANGED_DURING_SCAN'}
$names=@('00.txt','01_target_functions.csv','02_writer_candidates.csv','03_static_pointer_hits.csv','04_pointer_windows.csv','05_code_pointer_refs.csv','06_direct_callers.csv','07_direct_jmp_xrefs.csv','08_corrected_field_access.csv','09_focus_disasm.txt','10_direct_callees.csv','11_notes.txt')
$files=@(Get-ChildItem -LiteralPath $out -File)
if($files.Count -ne $names.Count){throw ('REPORT_COUNT='+$files.Count)}
foreach($n in $names){if(!(Test-Path -LiteralPath (Join-Path $out $n) -PathType Leaf)){throw ('REPORT_MISSING='+$n)}}
if(@($files|Where-Object{$_.Length -gt 100000000}).Count){throw 'FILE_OVER_100MB'}
$folder='R/O103C_'+$tag;$dest=Join-Path $rd ($folder -replace '/','\')
New-Item -ItemType Directory -Force -Path $dest|Out-Null
foreach($n in $names){Copy-Item -LiteralPath (Join-Path $out $n) -Destination (Join-Path $dest $n)}
& $git -C $rd config core.longpaths true
& $git -C $rd config user.name 'voidboys322-debug'
& $git -C $rd config user.email 'voidboys322@gmail.com'
$branch='ga103c-'+$tag
& $git -C $rd switch -c $branch
if($LASTEXITCODE -ne 0){throw 'BRANCH_CREATE_FAILED'}
& $git -C $rd add --sparse -f -- $folder
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
$staged=@(& $git -C $rd diff --cached --name-only)
if($staged.Count -ne $names.Count){$staged;throw 'STAGED_COUNT_MISMATCH'}
& $git -C $rd commit -m 'Publish GA103 indirect config and generator lineage'
if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $rd rev-parse HEAD).Trim()
if(@(& $git -C $rd status --porcelain).Count){& $git -C $rd status --short;throw 'WORKTREE_DIRTY'}
for($i=1;$i -le 3;$i++){
 & $git -C $rd -c http.version=HTTP/1.1 -c http.postBuffer=524288000 push origin ('HEAD:refs/heads/'+$branch)
 if($LASTEXITCODE -eq 0){break};if($i -eq 3){throw 'PUSH_FAILED'}
}
& $git -C $rd fetch --quiet --depth=1 origin $branch
if($LASTEXITCODE -ne 0){throw 'FETCH_FAILED'}
$remote=(& $git -C $rd rev-parse FETCH_HEAD).Trim()
if($remote -ne $local){throw 'HASH_MISMATCH'}
$readback=0
foreach($n in $names){
 $path=$folder+'/'+$n;$lh=(& $git -C $rd rev-parse ('HEAD:'+ $path)).Trim();$rh=(& $git -C $rd rev-parse ('FETCH_HEAD:'+ $path)).Trim()
 if(!$lh -or !$rh -or $lh -ne $rh){throw ('READBACK_MISMATCH='+$n)};$readback++
}
if(@(& $git -C $rd status --porcelain).Count){throw 'WORKTREE_FINAL_DIRTY'}
$summary=Get-Content -LiteralPath (Join-Path $out '00.txt') -Raw
$targets=@(Import-Csv -LiteralPath (Join-Path $out '01_target_functions.csv'))
$writersOut=@(Import-Csv -LiteralPath (Join-Path $out '02_writer_candidates.csv'))
$ptrs=@(Import-Csv -LiteralPath (Join-Path $out '03_static_pointer_hits.csv'))
$calls=@(Import-Csv -LiteralPath (Join-Path $out '06_direct_callers.csv'))
$jmps=@(Import-Csv -LiteralPath (Join-Path $out '07_direct_jmp_xrefs.csv'))
$clip=@('ANIIMO GA103 - RECORTE PARA ANALISE','BRANCH='+$branch,'COMMIT='+$local,'HASH_MATCH=True','READBACK='+$readback,
 'REPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder,'','===== SUMMARY =====',$summary.Trim(),
 '','===== TARGET FUNCTIONS =====')
$clip+=($targets|Format-Table target_rva,method_indices,target_role,direct_calls,direct_jmps,static_pointer_cells -AutoSize|Out-String -Width 190).Trim()
$clip+=('===== WRITER CANDIDATES =====')
$clip+=($writersOut|Format-Table function_rva,method_indices,base_register,w30,w34,w38,w40,w50,types30,types34,types38,types40,types50,arg1_layout_score -AutoSize|Out-String -Width 220).Trim()
$clip+=('===== STATIC POINTER HITS =====')
$clip+=($ptrs|Format-Table cell_rva,target_rva,method_indices,target_role -AutoSize|Out-String -Width 180).Trim()
$clip+=('===== DIRECT CALLERS =====')
$clip+=($calls|Where-Object{$_.target_rva -in @('0xab6c30','0xab7330','0xab7490','0x17a7a00','0x17a80b0','0x17a8750')}|Format-Table -AutoSize|Out-String -Width 180).Trim()
$clip+=('===== DIRECT JMP XREFS =====')
$clip+=($jmps|Where-Object{$_.target_rva -in @('0xab6c30','0xab7330','0xab7490','0x17a7a00','0x17a80b0','0x17a8750')}|Format-Table -AutoSize|Out-String -Width 180).Trim()
$clipText=$clip -join [Environment]::NewLine
if($clipText.Length -gt 18000){$clipText=$clipText.Substring(0,18000)+[Environment]::NewLine+'[RECORTE; ARQUIVOS COMPLETOS NO GITHUB]'}
$ok=$false
try{Set-Clipboard -Value $clipText;$v=Get-Clipboard -Raw;if($v.TrimEnd() -eq $clipText.TrimEnd()){$ok=$true}}catch{}
if(!$ok){try{$clipText|& "$env:SystemRoot\System32\clip.exe";$v=Get-Clipboard -Raw;if($v.TrimEnd() -eq $clipText.TrimEnd()){$ok=$true}}catch{}}
Write-Host ('SOURCE_COMMIT='+$sourceCommit)
Write-Host ('BRANCH='+$branch);Write-Host ('COMMIT='+$local);Write-Host 'HASH_MATCH=True'
Write-Host ('READBACK='+$readback);Write-Host ('REPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder)
Write-Host 'READ_ONLY=True';Write-Host ('CLIPBOARD_VERIFY='+$ok.ToString().ToUpperInvariant());Write-Host 'GA103C_COMPLETE=True'
if(!$ok){throw 'CLIPBOARD_VERIFY_FAILED'}
