$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$dsha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$msha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$src='ga97-list-count-density-path'
$prior93='R/O93C_261231_161808/02_direct_callers.csv'
$prior94='R/O94C_261231_165107/05_static_target_refs.csv'
$prior96='R/O96C_261231_171654'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G97_'+$tag)
$rd=Join-Path $work 'R';$out=Join-Path $work 'OUT'
$py=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
$git=(Get-Command git.exe -ErrorAction Stop).Source
if(!(Test-Path $dll -PathType Leaf) -or !(Test-Path $meta -PathType Leaf) -or !(Test-Path $py -PathType Leaf)){throw 'INPUT_MISSING'}
if((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $dsha){throw 'GAMEASSEMBLY_HASH_CHANGED'}
if((Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $msha){throw 'METADATA_HASH_CHANGED'}
$env:PYTHONDONTWRITEBYTECODE='1';$env:PYTHONUNBUFFERED='1'
New-Item -ItemType Directory -Force -Path $work,$out|Out-Null
& $git clone --depth 1 --filter=blob:none --no-checkout --single-branch --branch $src $repo $rd
if($LASTEXITCODE -ne 0){throw 'CLONE_FAILED'}
$sparse=$true
& $git -C $rd sparse-checkout init --no-cone
if($LASTEXITCODE -ne 0){$sparse=$false}
if($sparse){
 & $git -C $rd sparse-checkout set --no-cone '/R/GA90.py' '/R/GA97.py' ('/'+$prior93) ('/'+$prior94) ('/'+$prior96+'/06_control_flow_edges.csv')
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
$sourceBlob=(& $git -C $rd rev-parse 'HEAD:R/GA97.py').Trim()
if($sourceBlob -ne '786a1b52bf00146d1da7fa1e27af7ddf2e9e4496'){throw ('GA97_SOURCE_BLOB_MISMATCH='+$sourceBlob)}
Write-Host ('SOURCE_COMMIT='+$sourceCommit)
Write-Host ('GA97_SOURCE_BLOB='+$sourceBlob)
$scan=Join-Path $rd 'R\GA97.py';$ga90=Join-Path $rd 'R\GA90.py'
$x93=Join-Path $rd ($prior93 -replace '/','\');$s94=Join-Path $rd ($prior94 -replace '/','\')
$s96=Join-Path $rd (($prior96+'/06_control_flow_edges.csv') -replace '/','\')
foreach($q in @($scan,$ga90,$x93,$s94,$s96)){if(!(Test-Path $q -PathType Leaf)){throw ('SOURCE_FILE_MISSING='+$q)}}
$priorFolder=Split-Path -Parent $s96
if(!(Test-Path -LiteralPath (Join-Path $priorFolder '06_control_flow_edges.csv') -PathType Leaf)){throw ('GA96_EDGE_FILE_MISSING='+$priorFolder)}
$diskBlob=(& $git -C $rd hash-object $scan).Trim()
if($diskBlob -ne '786a1b52bf00146d1da7fa1e27af7ddf2e9e4496'){throw ('GA97_DISK_BLOB_MISMATCH='+$diskBlob)}
Write-Host ('GA96_EDGE_FILE=True')
Write-Host ('GA97_DISK_BLOB='+$diskBlob)
& $py -B -c "import ast,sys,capstone;ast.parse(open(sys.argv[1],encoding='utf-8').read());print('PY_SYNTAX=True CAPSTONE='+capstone.__version__)" $scan
if($LASTEXITCODE -ne 0){throw 'PYTHON_SYNTAX_OR_DEPENDENCY'}
& $py -B $scan --dll $dll --meta $meta --prior-xrefs $x93 --prior-static $s94 --prior-ga96 $priorFolder --out $out
if($LASTEXITCODE -ne 0){throw 'GA97_SCAN_FAILED'}
if((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $dsha){throw 'DLL_CHANGED_DURING_SCAN'}
if((Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $msha){throw 'META_CHANGED_DURING_SCAN'}
$names=@('00.txt','01_helper_return_fields.csv','02_collection_layout.csv','03_collection_operations.csv','04_value_dataflow.csv','05_tainted_calls.csv','06_tainted_stores.csv','07_conditional_dependence.csv','08_growdensity_chains.csv','09_sampler_inputs.csv','10_helper_branch_edges.csv','11_helper_branch_disasm.txt','12_control_flow_edges.csv','13_reused_direct_xrefs.csv','14_reused_static_refs.csv','15_focus_field_access.csv','16_method_indices.csv','17_focus_disasm.txt','18_notes.txt')
$files=@(Get-ChildItem -LiteralPath $out -File)
if($files.Count -ne $names.Count){throw ('REPORT_COUNT='+$files.Count)}
foreach($n in $names){if(!(Test-Path (Join-Path $out $n) -PathType Leaf)){throw ('REPORT_MISSING='+$n)}}
if(@($files|Where-Object{$_.Length -gt 100000000}).Count){throw 'FILE_OVER_100MB'}
$folder='R/O97C_'+$tag;$dest=Join-Path $rd ($folder -replace '/','\')
New-Item -ItemType Directory -Force -Path $dest|Out-Null
foreach($n in $names){Copy-Item -LiteralPath (Join-Path $out $n) -Destination (Join-Path $dest $n)}
& $git -C $rd config core.longpaths true
& $git -C $rd config user.name 'voidboys322-debug'
& $git -C $rd config user.email 'voidboys322@gmail.com'
$branch='ga97c-'+$tag
& $git -C $rd switch -c $branch
if($LASTEXITCODE -ne 0){throw 'BRANCH_CREATE_FAILED'}
& $git -C $rd add --sparse -f -- $folder
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
$staged=@(& $git -C $rd diff --cached --name-only)
if($staged.Count -ne $names.Count){$staged;throw 'STAGED_COUNT_MISMATCH'}
& $git -C $rd commit -m 'Publish GA97 collection count and density control chain'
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
$ops=@(Import-Csv -LiteralPath (Join-Path $out '03_collection_operations.csv'))
$stores=@(Import-Csv -LiteralPath (Join-Path $out '06_tainted_stores.csv')|Where-Object{$_.field_offset -eq '0x30'})
$branches=@(Import-Csv -LiteralPath (Join-Path $out '07_conditional_dependence.csv'))
$helper=@(Import-Csv -LiteralPath (Join-Path $out '10_helper_branch_edges.csv'))
$clip=@('ANIIMO GA97 - RECORTE PARA ANALISE','BRANCH='+$branch,'COMMIT='+$local,'HASH_MATCH=True','READBACK='+$readback,
 'REPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder,'','===== SUMMARY =====',$summary.Trim(),
 '','===== COLLECTION OPERATIONS =====')
$clip+=($ops|Format-Table -AutoSize|Out-String -Width 220).Trim()
$clip+=('===== FIELD +0x30 STORES =====')
$clip+=($stores|Format-Table -Wrap -AutoSize|Out-String -Width 220).Trim()
$clip+=('===== CONDITIONAL DEPENDENCE =====')
$clip+=($branches|Format-Table -AutoSize|Out-String -Width 200).Trim()
$clip+=('===== HELPER BRANCH TARGETS =====')
$clip+=($helper|Format-Table -AutoSize|Out-String -Width 180).Trim()
$clipText=$clip -join [Environment]::NewLine
if($clipText.Length -gt 18000){$clipText=$clipText.Substring(0,18000)+[Environment]::NewLine+'[RECORTE; ARQUIVOS COMPLETOS NO GITHUB]'}
$ok=$false
try{Set-Clipboard -Value $clipText;$c=Get-Clipboard -Raw;if($c.TrimEnd() -eq $clipText.TrimEnd()){$ok=$true}}catch{}
if(!$ok){try{$clipText|& "$env:SystemRoot\System32\clip.exe";$c=Get-Clipboard -Raw;if($c.TrimEnd() -eq $clipText.TrimEnd()){$ok=$true}}catch{}}
Write-Host ('BRANCH='+$branch);Write-Host ('COMMIT='+$local);Write-Host 'HASH_MATCH=True'
Write-Host ('READBACK='+$readback);Write-Host ('REPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder)
Write-Host 'READ_ONLY=True';Write-Host ('CLIPBOARD_VERIFY='+$ok.ToString().ToUpperInvariant());Write-Host 'GA97C_COMPLETE=True'
if(!$ok){throw 'CLIPBOARD_VERIFY_FAILED'}
