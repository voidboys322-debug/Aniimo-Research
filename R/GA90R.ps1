$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$sha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$metaSha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$src='ga90-dispatch-object-lineage'
$tag='261231_135318'
$work=Join-Path $env:TEMP 'G90_261231_135318'
$out=Join-Path $work 'OUT'
$pub=Join-Path $work 'PUB'
$py=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
$git=(Get-Command git.exe -ErrorAction Stop).Source
if(!(Test-Path $dll -PathType Leaf)-or !(Test-Path $meta -PathType Leaf)){throw 'GAME_INPUT_MISSING'}
if(!(Test-Path $out -PathType Container)){throw 'PREVIOUS_OUTPUT_NOT_FOUND'}
if((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $sha){throw 'GAMEASSEMBLY_HASH_CHANGED'}
if((Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $metaSha){throw 'METADATA_HASH_CHANGED'}
$names=@('00.txt','01_methods.csv','02_field_clusters.csv','03_field_writes.csv','04_neighborhood_disasm.txt','05_store_contexts.txt','06_direct_calls.csv','07_static_ptrs.csv','08_ptr_windows.csv','09_code_ptr_refs.csv','10_notes.txt')
$files=@(Get-ChildItem -LiteralPath $out -File|Sort-Object Name)
if($files.Count -ne 11){throw ('REPORT_COUNT='+$files.Count)}
foreach($n in $names){if(!(Test-Path (Join-Path $out $n) -PathType Leaf)){throw ('REPORT_MISSING='+$n)}}
if(@($files|Where-Object{$_.Length -gt 100000000}).Count){throw 'FILE_OVER_100MB'}
$sum=Get-Content -LiteralPath (Join-Path $out '00.txt') -Raw
foreach($v in @($sha,$metaSha,'READ_ONLY=True','PROCESS_MEMORY_ACCESSED=FALSE','PROCESS_MEMORY_WRITTEN=FALSE','DISPATCH_OBJECT_LINEAGE_TRACE_COMPLETE=True','REPORT_FILES=11')){if($sum -notmatch [regex]::Escape($v)){throw ('SUMMARY_INVALID='+$v)}}
if(Test-Path $pub){throw 'RECOVERY_PUBLISH_FOLDER_ALREADY_EXISTS'}
& $git clone --depth 1 --filter=blob:none --sparse --single-branch --branch $src $repo $pub;if($LASTEXITCODE -ne 0){throw 'CLONE_FAILED'}
& $git -C $pub sparse-checkout set --no-cone /R/GA90.py;if($LASTEXITCODE -ne 0){throw 'SPARSE_FAILED'}
& $git -C $pub config core.longpaths true
& $git -C $pub config user.name 'voidboys322-debug'
& $git -C $pub config user.email 'voidboys322@gmail.com'
$folder='R/O90C_'+$tag;$dest=Join-Path $pub ($folder -replace '/','\')
New-Item -ItemType Directory -Force -Path $dest|Out-Null
foreach($f in $files){Copy-Item -LiteralPath $f.FullName -Destination $dest}
& $git -C $pub add --sparse -f -- $folder;if($LASTEXITCODE -ne 0){throw 'ADD_FAILED'}
& $git -C $pub commit -m 'Publish recovered GA90 dispatcher lineage reports';if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $pub rev-parse HEAD).Trim()
if(@(& $git -C $pub status --porcelain).Count){throw 'WORKTREE_DIRTY'}
$publish='ga90c-'+$tag
for($i=1;$i -le 3;$i++){& $git -C $pub -c http.version=HTTP/1.1 -c http.postBuffer=524288000 -c core.compression=0 push origin ('HEAD:refs/heads/'+$publish);if($LASTEXITCODE -eq 0){break};if($i -eq 3){throw 'PUSH_FAILED'}}
& $git -C $pub fetch --depth=1 origin $publish;if($LASTEXITCODE -ne 0){throw 'FETCH_FAILED'}
$remote=(& $git -C $pub rev-parse FETCH_HEAD).Trim();if($local -ne $remote){throw 'HASH_MISMATCH'}
$verified=0
foreach($f in $files){$path=$folder+'/'+$f.Name;$lh=(& $git -C $pub rev-parse ('HEAD:'+$path)).Trim();$rh=(& $git -C $pub rev-parse ('FETCH_HEAD:'+$path)).Trim();if(!$lh -or !$rh -or $lh -ne $rh){throw ('BLOB_MISMATCH='+$f.Name)};$verified++}
if((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $sha){throw 'DLL_CHANGED_DURING_RECOVERY'}
if((Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $metaSha){throw 'META_CHANGED_DURING_RECOVERY'}
$report='https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder
$clip=@('ANIIMO GA90C - RESULTADO RECUPERADO; SCAN NAO REEXECUTADO','BRANCH='+$publish,'COMMIT='+$local,'HASH_MATCH=True','READBACK='+$verified,'REPORT='+$report,'',"===== SUMMARY =====",$sum.Trim())
$km=@(Import-Csv -LiteralPath (Join-Path $out '01_methods.csv')|Where-Object{[int]$_.method_index -ge 19530 -and [int]$_.method_index -le 19600})
$clip+=("===== KEY METHODS 19530-19600 =====")
$clip+=($km|Format-Table method_index,pointer_rva,owner_rva,exact_function_start -AutoSize|Out-String -Width 160).Trim()
$ca=@(Import-Csv -LiteralPath (Join-Path $out '02_field_clusters.csv')|Where-Object{$_.candidate -eq 'true' -and $_.scripts_method_indices -match '^(195[2-9][0-9]|1960[0-9]|1961[0-9]|19620)(,|$)'})
$clip+=("===== NEIGHBORHOOD CONFIG CANDIDATES =====")
$clip+=($ca|Format-Table function_rva,scripts_method_indices,base_register,offsets,w30,w34,w38,w64,w68,layout_signature,generation_signature -AutoSize|Out-String -Width 240).Trim()
$dc=@(Import-Csv -LiteralPath (Join-Path $out '06_direct_calls.csv'))
$clip+=("===== FOCUS DIRECT CALLERS =====")
$clip+=($dc|Format-Table target_rva,caller_rva,call_site_rva,caller_size -AutoSize|Out-String -Width 180).Trim()
$sp=@(Import-Csv -LiteralPath (Join-Path $out '07_static_ptrs.csv'))
$clip+=("===== STATIC POINTER CELLS (FIRST 80) =====")
$clip+=($sp|Select-Object -First 80|Format-Table section,cell_rva,target_rva,target_method_indices -AutoSize|Out-String -Width 180).Trim()
$clipText=$clip -join [Environment]::NewLine
if($clipText.Length -gt 16000){$clipText=$clipText.Substring(0,16000)+[Environment]::NewLine+'[RECORTE; ARQUIVOS COMPLETOS NO GITHUB]'}
$ok=$false
try{Set-Clipboard -Value $clipText -ErrorAction Stop;$c=Get-Clipboard -Raw -ErrorAction Stop;if($c.TrimEnd([char]13,[char]10) -eq $clipText.TrimEnd([char]13,[char]10)){$ok=$true}}catch{}
if(!$ok){try{$clipText|& "$env:SystemRoot\System32\clip.exe";$c=Get-Clipboard -Raw -ErrorAction Stop;if($c.TrimEnd([char]13,[char]10) -eq $clipText.TrimEnd([char]13,[char]10)){$ok=$true}}catch{}}
Write-Host 'SCAN_REEXECUTED=FALSE';Write-Host ('BRANCH='+$publish);Write-Host ('COMMIT='+$local);Write-Host 'HASH_MATCH=True';Write-Host ('READBACK='+$verified);Write-Host ('REPORT='+$report);Write-Host 'READ_ONLY=True';Write-Host ('CLIPBOARD_VERIFY='+$ok.ToString().ToUpperInvariant());Write-Host 'GA90_RECOVERY_COMPLETE=True'
if(!$ok){throw 'CLIPBOARD_VERIFY_FAILED'}
