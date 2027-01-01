$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$dsha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$msha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$src='ga111-crossflow-continuations'
$sourceCommit='7376651dd35b9b46c115c01e9b2aa7a063681442'
$pyBlob='b12ac818d0a475a36762f265586ac67ce63c7186'
$helperBlob='4c97975e9664afb129395a85292a43b632875c9d'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G111_'+$tag)
$rd=Join-Path $work 'R';$out=Join-Path $work 'OUT'
$py=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
$git=(Get-Command git.exe -ErrorAction Stop).Source
if(!(Test-Path -LiteralPath $dll -PathType Leaf) -or !(Test-Path -LiteralPath $meta -PathType Leaf) -or !(Test-Path -LiteralPath $py -PathType Leaf)){throw 'INPUT_MISSING'}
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
 & $git -C $rd sparse-checkout set --no-cone '/R/GA90.py' '/R/GA111.py'
 if($LASTEXITCODE -ne 0){$sparse=$false}
}
if(!$sparse){try{& $git -C $rd sparse-checkout disable 2>$null|Out-Null}catch{}}
& $git -C $rd checkout -f $src
if($LASTEXITCODE -ne 0){throw 'CHECKOUT_FAILED'}
& $git -C $rd fetch --quiet --depth=1 origin $sourceCommit
if($LASTEXITCODE -ne 0){throw 'SOURCE_COMMIT_FETCH_FAILED'}
$fetched=(& $git -C $rd rev-parse FETCH_HEAD).Trim()
if($fetched -ne $sourceCommit){throw ('SOURCE_COMMIT_MISMATCH='+$fetched)}
& $git -C $rd reset --hard $sourceCommit
if($LASTEXITCODE -ne 0){throw 'SOURCE_RESET_FAILED'}
$scan=Join-Path $rd 'R\GA111.py';$ga=Join-Path $rd 'R\GA90.py'
if(!(Test-Path -LiteralPath $scan -PathType Leaf) -or !(Test-Path -LiteralPath $ga -PathType Leaf)){throw 'SOURCE_FILE_MISSING'}
$actualPy=(& $git -C $rd rev-parse 'HEAD:R/GA111.py').Trim()
$actualGa=(& $git -C $rd rev-parse 'HEAD:R/GA90.py').Trim()
if($actualPy -ne $pyBlob){throw ('GA111_SOURCE_BLOB_MISMATCH='+$actualPy)}
if($actualGa -ne $helperBlob){throw ('GA90_SOURCE_BLOB_MISMATCH='+$actualGa)}
if((& $git -C $rd hash-object $scan).Trim() -ne $pyBlob){throw 'GA111_DISK_BLOB_MISMATCH'}
if((& $git -C $rd hash-object $ga).Trim() -ne $helperBlob){throw 'GA90_DISK_BLOB_MISMATCH'}
Write-Host ('SOURCE_COMMIT='+$sourceCommit)
Write-Host ('GA111_SOURCE_BLOB='+$actualPy)
Write-Host ('GA90_SOURCE_BLOB='+$actualGa)
& $py -B -c "import ast,sys,capstone;ast.parse(open(sys.argv[1],encoding='utf-8').read());print('PY_SYNTAX=True CAPSTONE='+capstone.__version__)" $scan
if($LASTEXITCODE -ne 0){throw 'PYTHON_SYNTAX_OR_DEPENDENCY'}
& $py -B $scan --dll $dll --meta $meta --out $out
if($LASTEXITCODE -ne 0){throw 'GA111_SCAN_FAILED'}
if((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $dsha){throw 'DLL_CHANGED_DURING_SCAN'}
if((Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $msha){throw 'META_CHANGED_DURING_SCAN'}
$names=@(
'00.txt','01_function_map.csv','02_control_flow_edges.csv','03_direct_calls.csv',
'04_target_xrefs.csv','05_static_pointer_and_data_xrefs.csv',
'06_property_cell_xrefs.csv','07_selected_disasm.txt','08_continuations.csv','09_notes.txt'
)
$files=@(Get-ChildItem -LiteralPath $out -File)
if($files.Count -ne $names.Count){throw ('REPORT_COUNT='+$files.Count)}
foreach($n in $names){if(!(Test-Path -LiteralPath (Join-Path $out $n) -PathType Leaf)){throw ('REPORT_MISSING='+$n)}}
if(@($files|Where-Object{$_.Length -ge 100000000}).Count){throw 'FILE_OVER_100MB'}
$folder='R/O111C_'+$tag;$dest=Join-Path $rd ($folder -replace '/','\')
New-Item -ItemType Directory -Force -Path $dest|Out-Null
foreach($n in $names){Copy-Item -LiteralPath (Join-Path $out $n) -Destination (Join-Path $dest $n)}
& $git -C $rd config core.longpaths true
& $git -C $rd config user.name 'Aniimo Research'
& $git -C $rd config user.email 'aniimo-research@users.noreply.github.com'
$pubBranch='ga111c-'+$tag
& $git -C $rd switch -c $pubBranch
if($LASTEXITCODE -ne 0){throw 'BRANCH_CREATE_FAILED'}
& $git -C $rd add --sparse -f -- $folder
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
$staged=@(& $git -C $rd diff --cached --name-only)
if($staged.Count -ne $names.Count){$staged;throw 'STAGED_COUNT_MISMATCH'}
& $git -C $rd commit -m 'Publish GA111 helper continuation and foliage registry trace'
if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $rd rev-parse HEAD).Trim()
if(@(& $git -C $rd status --porcelain).Count){& $git -C $rd status --short;throw 'WORKTREE_DIRTY'}
for($i=1;$i -le 3;$i++){
 & $git -C $rd -c http.version=HTTP/1.1 -c http.postBuffer=524288000 push origin ('HEAD:refs/heads/'+$pubBranch)
 if($LASTEXITCODE -eq 0){break};if($i -eq 3){throw 'PUSH_FAILED'}
}
& $git -C $rd fetch --quiet --depth=1 origin $pubBranch
if($LASTEXITCODE -ne 0){throw 'FETCH_FAILED'}
$remote=(& $git -C $rd rev-parse FETCH_HEAD).Trim()
if($remote -ne $local){throw 'HASH_MISMATCH'}
$readback=0
foreach($n in $names){
 $path=$folder+'/'+$n;$lh=(& $git -C $rd rev-parse ('HEAD:'+ $path)).Trim();$rh=(& $git -C $rd rev-parse ('FETCH_HEAD:'+ $path)).Trim()
 if(!$lh -or !$rh -or $lh -ne $rh){throw ('READBACK_MISMATCH='+$n)};$readback++
}
if(@(& $git -C $rd status --porcelain).Count){throw 'WORKTREE_FINAL_DIRTY'}
$sum=Get-Content -LiteralPath (Join-Path $out '00.txt') -Raw
$targets=@(Import-Csv -LiteralPath (Join-Path $out '01_function_map.csv'))
$branches=@(Import-Csv -LiteralPath (Join-Path $out '02_control_flow_edges.csv'))
$calls=@(Import-Csv -LiteralPath (Join-Path $out '03_direct_calls.csv'))
$xrefs=@(Import-Csv -LiteralPath (Join-Path $out '04_target_xrefs.csv'))
$ptr=@(Import-Csv -LiteralPath (Join-Path $out '05_static_pointer_and_data_xrefs.csv'))
$props=@(Import-Csv -LiteralPath (Join-Path $out '06_property_cell_xrefs.csv'))
$cont=@(Import-Csv -LiteralPath (Join-Path $out '08_continuations.csv'))
$clip=@('ANIIMO GA111 - RECORTE PARA ANALISE','BRANCH='+$pubBranch,'COMMIT='+$local,'HASH_MATCH=True','READBACK='+$readback,
 'REPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder,'','===== SUMMARY =====',$sum.Trim(),
 '','===== FUNCTION MAP =====')
$clip+=($targets|Format-Table target_rva,owner_rva,target_is_pdata_start,owner_method_indices,role -AutoSize|Out-String -Width 210).Trim()
$clip+=('===== FOLIAGE REGISTRY XREFS =====')
$clip+=($xrefs|Where-Object{$_.target_rva -eq '0x17a7ad5'}|Format-Table caller_rva,caller_methods,instruction_rva,branch_kind,instruction -AutoSize|Out-String -Width 200).Trim()
$clip+=('===== REGISTRY BRANCHES =====')
$clip+=($branches|Where-Object{$_.destination_rva -eq '0x17a7ad5' -or $_.source_target_rva -eq '0x17a7aa0'}|Format-Table source_target_rva,instruction_rva,branch_kind,destination_rva,destination_owner_rva -AutoSize|Out-String -Width 180).Trim()
$clip+=('===== HELPER CONTINUATIONS =====')
$clip+=($cont|Where-Object{$_.destination_rva -in @('0x22d6fc1','0x2d5c5a','0x659525','0x65e545')}|Format-Table source_owner_rva,source_instruction_rva,branch_kind,destination_rva,destination_owner_rva -AutoSize|Out-String -Width 180).Trim()
$clip+=('===== PROPERTY CELL XREFS =====')
$clip+=($props|Format-Table function_rva,instruction_rva,cell_rva,property_name -AutoSize|Out-String -Width 180).Trim()
$clipText=$clip -join [Environment]::NewLine
if($clipText.Length -gt 16000){$clipText=$clipText.Substring(0,16000)+[Environment]::NewLine+'[RECORTE; RELATORIOS COMPLETOS NO GITHUB]'}
$ok=$false
try{Set-Clipboard -Value $clipText;$v=Get-Clipboard -Raw;if($v.TrimEnd() -eq $clipText.TrimEnd()){$ok=$true}}catch{}
if(!$ok){try{$clipText|& "$env:SystemRoot\System32\clip.exe";$v=Get-Clipboard -Raw;if($v.TrimEnd() -eq $clipText.TrimEnd()){$ok=$true}}catch{}}
Write-Host ('SOURCE_COMMIT='+$sourceCommit)
Write-Host ('BRANCH='+$pubBranch);Write-Host ('COMMIT='+$local);Write-Host 'HASH_MATCH=True'
Write-Host ('READBACK='+$readback);Write-Host ('REPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder)
Write-Host 'READ_ONLY=True';Write-Host ('CLIPBOARD_VERIFY='+$ok.ToString().ToUpperInvariant());Write-Host 'GA111C_COMPLETE=True'
if(!$ok){throw 'CLIPBOARD_VERIFY_FAILED'}
