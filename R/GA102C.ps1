$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$dsha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$msha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$clusterSha='12b7949a87e635a88aefa31dd6b43fcf245dddbf'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$src='ga102-generator-receiver-flow'
$ga90Commit='4493490508d45c5ab6223a41e8d107d92a1930c0'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G102_'+$tag)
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
 & $git -C $rd sparse-checkout set --no-cone '/R/GA90.py' '/R/GA102.py'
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
$scan=Join-Path $rd 'R\GA102.py';$ga=Join-Path $rd 'R\GA90.py'
$scanBlob=(& $git -C $rd rev-parse 'HEAD:R/GA102.py').Trim()
$gaBlob=(& $git -C $rd rev-parse 'HEAD:R/GA90.py').Trim()
if($scanBlob -ne 'c50758688b939b89a020a04853ec3fca8aa48d70'){throw ('GA102_SOURCE_BLOB_MISMATCH='+$scanBlob)}
if($gaBlob -ne '4c97975e9664afb129395a85292a43b632875c9d'){throw ('GA90_SOURCE_BLOB_MISMATCH='+$gaBlob)}
foreach($q in @($scan,$ga)){if(!(Test-Path -LiteralPath $q -PathType Leaf)){throw ('SOURCE_FILE_MISSING='+$q)}}
if((& $git -C $rd hash-object $scan).Trim() -ne $scanBlob){throw 'GA102_DISK_BLOB_MISMATCH'}
if((& $git -C $rd hash-object $ga).Trim() -ne $gaBlob){throw 'GA90_DISK_BLOB_MISMATCH'}
$clusters=Join-Path $inDir '02_field_clusters.csv'
& $git -C $rd fetch --quiet --depth=1 origin $ga90Commit
if($LASTEXITCODE -ne 0){throw 'GA90_COMMIT_FETCH_FAILED'}
$fetchedGa90=(& $git -C $rd rev-parse FETCH_HEAD).Trim()
if($fetchedGa90 -ne $ga90Commit){throw ('GA90_COMMIT_MISMATCH='+$fetchedGa90)}
$extract="import subprocess,sys; spec=sys.argv[2]+':R/O90C_261231_135318/02_field_clusters.csv'; data=subprocess.check_output(['git','-C',sys.argv[1],'cat-file','blob',spec]); open(sys.argv[3],'wb').write(data); print('GA90_CLUSTER_BYTES='+str(len(data)))"
& $py -B -c $extract $rd $ga90Commit $clusters
if($LASTEXITCODE -ne 0){throw 'GA90_CLUSTER_EXTRACTION_FAILED'}
$clusterActual=(& $git -C $rd hash-object $clusters).Trim()
if($clusterActual -ne $clusterSha){throw ('GA90_CLUSTER_BLOB_MISMATCH='+$clusterActual)}
Write-Host ('SOURCE_COMMIT='+$sourceCommit)
Write-Host ('GA102_SOURCE_BLOB='+$scanBlob)
Write-Host ('GA90_SOURCE_BLOB='+$gaBlob)
Write-Host ('GA90_CLUSTER_BLOB='+$clusterActual)
Write-Host 'INPUT_BLOBS_VERIFIED=1'
& $py -B -c "import ast,sys,capstone;ast.parse(open(sys.argv[1],encoding='utf-8').read());print('PY_SYNTAX=True CAPSTONE='+capstone.__version__)" $scan
if($LASTEXITCODE -ne 0){throw 'PYTHON_SYNTAX_OR_DEPENDENCY'}
& $py -B $scan --dll $dll --meta $meta --clusters $clusters --out $out
if($LASTEXITCODE -ne 0){throw 'GA102_SCAN_FAILED'}
if((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $dsha){throw 'DLL_CHANGED_DURING_SCAN'}
if((Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $msha){throw 'META_CHANGED_DURING_SCAN'}
$names=@('00.txt','01_all_candidate_types.csv','02_generator_pointer_cluster.csv','03_selected_field_access.csv','04_arg1_receiver_writers.csv','05_direct_callers.csv','06_direct_callees.csv','07_focus_disasm.txt','08_store_contexts.txt','09_notes.txt')
$files=@(Get-ChildItem -LiteralPath $out -File)
if($files.Count -ne $names.Count){throw ('REPORT_COUNT='+$files.Count)}
foreach($n in $names){if(!(Test-Path -LiteralPath (Join-Path $out $n) -PathType Leaf)){throw ('REPORT_MISSING='+$n)}}
if(@($files|Where-Object{$_.Length -gt 100000000}).Count){throw 'FILE_OVER_100MB'}
$folder='R/O102C_'+$tag;$dest=Join-Path $rd ($folder -replace '/','\')
New-Item -ItemType Directory -Force -Path $dest|Out-Null
foreach($n in $names){Copy-Item -LiteralPath (Join-Path $out $n) -Destination (Join-Path $dest $n)}
& $git -C $rd config core.longpaths true
& $git -C $rd config user.name 'voidboys322-debug'
& $git -C $rd config user.email 'voidboys322@gmail.com'
$branch='ga102c-'+$tag
& $git -C $rd switch -c $branch
if($LASTEXITCODE -ne 0){throw 'BRANCH_CREATE_FAILED'}
& $git -C $rd add --sparse -f -- $folder
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
$staged=@(& $git -C $rd diff --cached --name-only)
if($staged.Count -ne $names.Count){$staged;throw 'STAGED_COUNT_MISMATCH'}
& $git -C $rd commit -m 'Publish GA102 generator receiver lineage'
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
$candidates=@(Import-Csv -LiteralPath (Join-Path $out '01_all_candidate_types.csv'))
$ptrs=@(Import-Csv -LiteralPath (Join-Path $out '02_generator_pointer_cluster.csv'))
$writers=@(Import-Csv -LiteralPath (Join-Path $out '04_arg1_receiver_writers.csv'))
$calls=@(Import-Csv -LiteralPath (Join-Path $out '05_direct_callers.csv'))
$clip=@('ANIIMO GA102 - RECORTE PARA ANALISE','BRANCH='+$branch,'COMMIT='+$local,'HASH_MATCH=True','READBACK='+$readback,
 'REPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder,'','===== SUMMARY =====',$summary.Trim(),
 '','===== ALL GLOBAL CANDIDATE TYPES =====')
$clip+=($candidates|Sort-Object {[int]$_.typed_layout_score} -Descending|Format-Table function_rva,method_indices,base_register,score,receiver_origins,typed_w30,typed_w34,typed_w38,typed_w40,typed_w50,typed_layout_score,typed_generator_layout -AutoSize|Out-String -Width 240).Trim()
$clip+=('===== GENERATOR POINTER CLUSTER =====')
$clip+=($ptrs|Format-Table cell_rva,target_rva,method_indices,target_role,function_size -AutoSize|Out-String -Width 180).Trim()
$clip+=('===== ARG1 RECEIVER WRITERS =====')
$clip+=($writers|Format-Table function_rva,method_indices,base_register,base_origin,w30,w34,w38,w40,w50,types30,types34,types38,types40,types50,arg1_layout_score,typed_generator_layout -AutoSize|Out-String -Width 240).Trim()
$clip+=('===== DIRECT CALLERS =====')
$clip+=($calls|Format-Table -AutoSize|Out-String -Width 180).Trim()
$clipText=$clip -join [Environment]::NewLine
if($clipText.Length -gt 18000){$clipText=$clipText.Substring(0,18000)+[Environment]::NewLine+'[RECORTE; ARQUIVOS COMPLETOS NO GITHUB]'}
$ok=$false
try{Set-Clipboard -Value $clipText;$v=Get-Clipboard -Raw;if($v.TrimEnd() -eq $clipText.TrimEnd()){$ok=$true}}catch{}
if(!$ok){try{$clipText|& "$env:SystemRoot\System32\clip.exe";$v=Get-Clipboard -Raw;if($v.TrimEnd() -eq $clipText.TrimEnd()){$ok=$true}}catch{}}
Write-Host ('SOURCE_COMMIT='+$sourceCommit)
Write-Host ('BRANCH='+$branch);Write-Host ('COMMIT='+$local);Write-Host 'HASH_MATCH=True'
Write-Host ('READBACK='+$readback);Write-Host ('REPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder)
Write-Host 'READ_ONLY=True';Write-Host ('CLIPBOARD_VERIFY='+$ok.ToString().ToUpperInvariant());Write-Host 'GA102C_COMPLETE=True'
if(!$ok){throw 'CLIPBOARD_VERIFY_FAILED'}
