$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$sha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$metaSha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$src='ga83-foliage-method-window'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G83_'+$tag)
$out=Join-Path $work 'OUT'
$rd=Join-Path $work 'R'
$py=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
$git=(Get-Command git.exe -ErrorAction Stop).Source
if(!(Test-Path $dll -PathType Leaf)){throw 'GAMEASSEMBLY_MISSING'}
if(!(Test-Path $meta -PathType Leaf)){throw 'GLOBAL_METADATA_MISSING'}
if(!(Test-Path $py)){throw 'PYTHON311_MISSING'}
$h=(Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()
if($h -ne $sha){throw ('GAMEASSEMBLY_HASH_CHANGED='+$h)}
$mh=(Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant()
if($mh -ne $metaSha){throw ('GLOBAL_METADATA_HASH_CHANGED='+$mh)}
& $py -c "import capstone;print('CAPSTONE='+capstone.__version__)"
if($LASTEXITCODE -ne 0){throw 'CAPSTONE_MISSING'}
New-Item -ItemType Directory -Force -Path $work,$out | Out-Null
& $git clone --depth 1 --filter=blob:none --sparse --single-branch --branch $src $repo $rd
if($LASTEXITCODE -ne 0){throw 'CLONE_FAILED'}
& $git -C $rd sparse-checkout set --no-cone /R/GA83C.ps1 /R/GA83.py
if($LASTEXITCODE -ne 0){throw 'SPARSE_FAILED'}
$scan=Join-Path $rd 'R\GA83.py'
if(!(Test-Path $scan)){throw 'SCANNER_MISSING'}
& $py -c "import ast,sys;ast.parse(open(sys.argv[1],encoding='utf-8').read());print('PY_SYNTAX=True')" $scan
if($LASTEXITCODE -ne 0){throw 'SCANNER_SYNTAX'}
& $py -u $scan --dll $dll --meta $meta --out $out
if($LASTEXITCODE -ne 0){throw 'SCAN_FAILED'}
if((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $sha){throw 'GAMEASSEMBLY_CHANGED_DURING_SCAN'}
if((Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $metaSha){throw 'METADATA_CHANGED_DURING_SCAN'}
$names=@('00.txt','01_modules.csv','02_method_map.csv','03_direct_callers.csv','04_function_pointers.csv','05_pointer_code_refs.csv','06_static_tokens.csv','07_object_fields.csv','08_indirect_calls.csv','09_disasm.txt','10_notes.txt','11_global_cell_refs.csv','12_global_cell_summary.csv','13_indirect_call_targets.csv','14_api_target_methods.csv','15_foliage_config_calls.csv','16_foliage_config_cells.csv','17_api_target_calls.csv','18_api_target_rip_refs.csv','19_api_target_owners.csv','20_api_target_disasm.txt','21_api_helper_targets.csv','22_api_helper_disasm.txt','23_api_helper_calls.csv','24_api_helper_rip_refs.csv','25_api_helper_summary.csv','27_scripts_method_window.csv','28_scripts_window_disasm.txt','29_scripts_window_field_ops.csv','30_scripts_window_calls.csv','31_scripts_window_static_refs.csv','32_scripts_window_summary.csv')
$files=@(Get-ChildItem -LiteralPath $out -File | Sort-Object Name)
if($files.Count -ne 32){throw ('REPORT_COUNT='+$files.Count)}
foreach($n in $names){if(!(Test-Path (Join-Path $out $n) -PathType Leaf)){throw ('REPORT_MISSING='+$n)}}
if(@($files | Where-Object {$_.Length -gt 100000000}).Count){throw 'FILE_OVER_100MB'}
$summary=Get-Content -LiteralPath (Join-Path $out '00.txt') -Raw
foreach($v in @($sha,$metaSha,'PROCESS_MEMORY_ACCESSED=FALSE','PROCESS_MEMORY_WRITTEN=FALSE','READ_ONLY=True','GAME_FILES_MODIFIED=FALSE','UAB_FILES_MODIFIED=FALSE','REPORT_FILES=32','SCRIPTS_METHOD_WINDOW_START=19510','SCRIPTS_METHOD_WINDOW_END=19600')){
 if($summary -notmatch [regex]::Escape($v)){throw ('SUMMARY_VALIDATION_FAILED='+$v)}
}
& $git -C $rd config core.longpaths true
& $git -C $rd config user.name 'voidboys322-debug'
& $git -C $rd config user.email 'voidboys322@gmail.com'
$folder='R/O83C_'+$tag
$dest=Join-Path $rd ($folder -replace '/','\')
New-Item -ItemType Directory -Force -Path $dest | Out-Null
foreach($f in $files){Copy-Item -LiteralPath $f.FullName -Destination $dest}
& $git -C $rd add --sparse -f -- $folder
if($LASTEXITCODE -ne 0){throw 'ADD_FAILED'}
& $git -C $rd commit -m 'Publish GA83 FoliageVoxel method window trace'
if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $rd rev-parse HEAD).Trim()
if(@(& $git -C $rd status --porcelain).Count){throw 'WORKTREE_DIRTY'}
$publish='ga83c-'+$tag
for($i=1;$i -le 3;$i++){
 & $git -C $rd -c http.version=HTTP/1.1 -c http.postBuffer=524288000 -c core.compression=0 push origin ('HEAD:refs/heads/'+$publish)
 if($LASTEXITCODE -eq 0){break}
 if($i -eq 3){throw 'PUSH_FAILED_REPORTS_RETAINED'}
}
& $git -C $rd fetch --depth=1 origin $publish
if($LASTEXITCODE -ne 0){throw 'REMOTE_FETCH_FAILED'}
$remote=(& $git -C $rd rev-parse FETCH_HEAD).Trim()
if($local -ne $remote){throw 'COMMIT_HASH_MISMATCH'}
$verified=0
foreach($f in $files){
 $path=$folder+'/'+$f.Name
 $lh=(& $git -C $rd rev-parse ('HEAD:'+$path)).Trim()
 $rh=(& $git -C $rd rev-parse ('FETCH_HEAD:'+$path)).Trim()
 if(!$lh -or !$rh -or $lh -ne $rh){throw ('REMOTE_BLOB_MISMATCH='+$f.Name)}
 $verified++
}
$report='https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder
$clip=@('ANIIMO GA83C - RECORTE PARA ANALISE','BRANCH='+$publish,'COMMIT='+$local,'HASH_MATCH=True','READBACK='+$verified,'REPORT='+$report,'',"===== SUMMARY =====",$summary.Trim(),"===== SCRIPTS METHOD WINDOW =====")
$mw=@(Import-Csv -LiteralPath (Join-Path $out '27_scripts_method_window.csv'))
if($mw.Count){$clip+=($mw | Format-Table method_index,method_token,pointer_rva,owner_rva,owner_size,pointer_offset_in_owner,exact_function_start -AutoSize | Out-String -Width 240).Trim()}
$fo=@(Import-Csv -LiteralPath (Join-Path $out '29_scripts_window_field_ops.csv'))
$clip+=("===== FIELD +0x40 / +0x50 OPS (FIRST 80) =====")
if($fo.Count){$clip+=($fo | Where-Object {$_.displacement -in @('0x40','0x50')} | Select-Object -First 80 | Format-Table function_rva,label,site,mnemonic,base,displacement,operand_access,instruction -AutoSize | Out-String -Width 240).Trim()}
$sc=@(Import-Csv -LiteralPath (Join-Path $out '30_scripts_window_calls.csv'))
$clip+=("===== METHOD WINDOW CALLS (FIRST 65) =====")
if($sc.Count){$clip+=($sc | Select-Object -First 65 | Format-Table function_rva,site,target_rva,target_label -AutoSize | Out-String -Width 220).Trim()}
$sr=@(Import-Csv -LiteralPath (Join-Path $out '31_scripts_window_static_refs.csv'))
$clip+=("===== METHOD WINDOW STATIC REFS =====")
if($sr.Count){$clip+=($sr | Select-Object -First 55 | Format-Table function_rva,method_token,site,cell_rva,known_name,encoded_token -AutoSize | Out-String -Width 220).Trim()}
$clipText=$clip -join [Environment]::NewLine
if($clipText.Length -gt 18000){$clipText=$clipText.Substring(0,18000)+[Environment]::NewLine+'[RECORTE; RELATORIOS COMPLETOS NO GITHUB]'}
$clipOK=$false
try{Set-Clipboard -Value $clipText -ErrorAction Stop;$c=Get-Clipboard -Raw -ErrorAction Stop;if($null -ne $c -and $c.TrimEnd([char]13,[char]10) -eq $clipText.TrimEnd([char]13,[char]10)){$clipOK=$true}}catch{}
if(!$clipOK){try{$clipText | & "$env:SystemRoot\System32\clip.exe";$c=Get-Clipboard -Raw -ErrorAction Stop;if($null -ne $c -and $c.TrimEnd([char]13,[char]10) -eq $clipText.TrimEnd([char]13,[char]10)){$clipOK=$true}}catch{}}
Write-Host ('BRANCH='+$publish)
Write-Host ('COMMIT='+$local)
Write-Host 'HASH_MATCH=True'
Write-Host ('READBACK='+$verified)
Write-Host ('REPORT='+$report)
Write-Host 'PROCESS_MEMORY_ACCESSED=FALSE'
Write-Host 'PROCESS_MEMORY_WRITTEN=FALSE'
Write-Host 'GAME_FILES_MODIFIED=FALSE'
Write-Host 'UAB_FILES_MODIFIED=FALSE'
Write-Host 'READ_ONLY=True'
Write-Host ('CLIPBOARD_CHARS='+$clipText.Length)
Write-Host ('CLIPBOARD_READY='+$clipOK.ToString().ToUpperInvariant())
Write-Host ('CLIPBOARD_VERIFY='+$clipOK.ToString().ToUpperInvariant())
Write-Host 'GA83C_COMPLETE=True'
if(!$clipOK){throw 'CLIPBOARD_VERIFY_FAILED'}
