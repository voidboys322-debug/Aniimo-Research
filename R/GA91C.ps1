$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$sha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$metaSha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$src='ga91-dispatch-data-xrefs'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G91_'+$tag);$out=Join-Path $work 'OUT';$rd=Join-Path $work 'R'
$py=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
$git=(Get-Command git.exe -ErrorAction Stop).Source
if(!(Test-Path $dll -PathType Leaf)-or !(Test-Path $meta -PathType Leaf)-or !(Test-Path $py)){throw 'INPUT_MISSING'}
if((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $sha){throw 'GAMEASSEMBLY_HASH_CHANGED'}
if((Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $metaSha){throw 'METADATA_HASH_CHANGED'}
& $py -c "import capstone,ast;print('CAPSTONE='+capstone.__version__)";if($LASTEXITCODE -ne 0){throw 'PYTHON_DEPENDENCY'}
New-Item -ItemType Directory -Force -Path $work,$out|Out-Null
& $git clone --depth 1 --filter=blob:none --sparse --single-branch --branch $src $repo $rd;if($LASTEXITCODE -ne 0){throw 'CLONE_FAILED'}
& $git -C $rd sparse-checkout set --no-cone /R/GA90.py /R/GA91.py;if($LASTEXITCODE -ne 0){throw 'SPARSE_FAILED'}
$scan=Join-Path $rd 'R\GA91.py'
& $py -c "import ast,sys;ast.parse(open(sys.argv[1],encoding='utf-8').read());import capstone;print('PY_SYNTAX=True')" $scan;if($LASTEXITCODE -ne 0){throw 'PY_SYNTAX'}
& $py -u $scan --dll $dll --meta $meta --out $out;if($LASTEXITCODE -ne 0){throw 'SCAN_FAILED'}
if((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $sha){throw 'DLL_CHANGED_DURING_SCAN'}
if((Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $metaSha){throw 'META_CHANGED_DURING_SCAN'}
$names=@('00.txt','01_focus_methods.csv','02_raw_table_windows.csv','03_static_data_refs.csv','04_global_code_xrefs.csv','05_focus_indirect_calls.csv','06_focus_direct_calls.csv','07_focus_disasm.txt','08_notes.txt')
$files=@(Get-ChildItem -LiteralPath $out -File|Sort-Object Name)
if($files.Count -ne $names.Count){throw ('REPORT_COUNT='+$files.Count)}
foreach($n in $names){if(!(Test-Path (Join-Path $out $n) -PathType Leaf)){throw ('REPORT_MISSING='+$n)}}
if(@($files|Where-Object{$_.Length -gt 100000000}).Count){throw 'FILE_OVER_100MB'}
$sum=Get-Content -LiteralPath (Join-Path $out '00.txt') -Raw
foreach($v in @($sha,$metaSha,'READ_ONLY=True','PROCESS_MEMORY_ACCESSED=FALSE','PROCESS_MEMORY_WRITTEN=FALSE','GA91_GLOBAL_TABLE_TRACE_COMPLETE=True')){if($sum -notmatch [regex]::Escape($v)){throw ('SUMMARY_INVALID='+$v)}}
& $git -C $rd config core.longpaths true
& $git -C $rd config user.name 'voidboys322-debug'
& $git -C $rd config user.email 'voidboys322@gmail.com'
$folder='R/O91C_'+$tag;$dest=Join-Path $rd ($folder -replace '/','\')
New-Item -ItemType Directory -Force -Path $dest|Out-Null
foreach($f in $files){Copy-Item -LiteralPath $f.FullName -Destination $dest}
& $git -C $rd add --sparse -f -- $folder;if($LASTEXITCODE -ne 0){throw 'ADD_FAILED'}
& $git -C $rd commit -m 'Publish GA91 global dispatcher table xrefs';if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $rd rev-parse HEAD).Trim()
if(@(& $git -C $rd status --porcelain).Count){throw 'WORKTREE_DIRTY'}
$publish='ga91c-'+$tag
for($i=1;$i -le 3;$i++){& $git -C $rd -c http.version=HTTP/1.1 -c http.postBuffer=524288000 -c core.compression=0 push origin ('HEAD:refs/heads/'+$publish);if($LASTEXITCODE -eq 0){break};if($i -eq 3){throw 'PUSH_FAILED'}}
& $git -C $rd fetch --depth=1 origin $publish;if($LASTEXITCODE -ne 0){throw 'FETCH_FAILED'}
$remote=(& $git -C $rd rev-parse FETCH_HEAD).Trim();if($local -ne $remote){throw 'HASH_MISMATCH'}
$verified=0
foreach($f in $files){$path=$folder+'/'+$f.Name;$lh=(& $git -C $rd rev-parse ('HEAD:'+$path)).Trim();$rh=(& $git -C $rd rev-parse ('FETCH_HEAD:'+$path)).Trim();if(!$lh -or !$rh -or $lh -ne $rh){throw ('BLOB_MISMATCH='+$f.Name)};$verified++}
$report='https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder
$clip=@('ANIIMO GA91C - RECORTE PARA ANALISE','BRANCH='+$publish,'COMMIT='+$local,'HASH_MATCH=True','READBACK='+$verified,'REPORT='+$report,'',"===== SUMMARY =====",$sum.Trim())
$w=@(Import-Csv -LiteralPath (Join-Path $out '02_raw_table_windows.csv'))
$clip+=("===== TABLE WINDOW POINTERS =====")
$clip+=($w|Where-Object{$_.target_rva -or $_.value -ne '0'}|Select-Object -First 100|Format-Table section,cell_rva,value,target_rva,target_owner_rva,scripts_method_indices -AutoSize|Out-String -Width 220).Trim()
$d=@(Import-Csv -LiteralPath (Join-Path $out '03_static_data_refs.csv'))
$clip+=("===== STATIC DATA REFS (FIRST 80) =====")
$clip+=($d|Select-Object -First 80|Format-Table section,source_cell_rva,value,target_rva,target_window -AutoSize|Out-String -Width 220).Trim()
$x=@(Import-Csv -LiteralPath (Join-Path $out '04_global_code_xrefs.csv'))
$clip+=("===== GLOBAL CODE XREFS (FIRST 100) =====")
$clip+=($x|Select-Object -First 100|Format-Table function_rva,scripts_method_indices,site_rva,target_data_rva,instruction -AutoSize|Out-String -Width 220).Trim()
$i=@(Import-Csv -LiteralPath (Join-Path $out '05_focus_indirect_calls.csv'))
$clip+=("===== FOCUS INDIRECT CALLS (FIRST 60) =====")
$clip+=($i|Select-Object -First 60|Format-Table function_rva,site_rva,call_operand,preceding_instructions -AutoSize|Out-String -Width 220).Trim()
$clipText=$clip -join [Environment]::NewLine
if($clipText.Length -gt 18000){$clipText=$clipText.Substring(0,18000)+[Environment]::NewLine+'[RECORTE; ARQUIVOS COMPLETOS NO GITHUB]'}
$ok=$false
try{Set-Clipboard -Value $clipText -ErrorAction Stop;$c=Get-Clipboard -Raw -ErrorAction Stop;if($c.TrimEnd([char]13,[char]10) -eq $clipText.TrimEnd([char]13,[char]10)){$ok=$true}}catch{}
if(!$ok){try{$clipText|& "$env:SystemRoot\System32\clip.exe";$c=Get-Clipboard -Raw -ErrorAction Stop;if($c.TrimEnd([char]13,[char]10) -eq $clipText.TrimEnd([char]13,[char]10)){$ok=$true}}catch{}}
Write-Host ('BRANCH='+$publish);Write-Host ('COMMIT='+$local);Write-Host 'HASH_MATCH=True';Write-Host ('READBACK='+$verified);Write-Host ('REPORT='+$report);Write-Host 'READ_ONLY=True';Write-Host ('CLIPBOARD_VERIFY='+$ok.ToString().ToUpperInvariant());Write-Host 'GA91C_COMPLETE=True'
if(!$ok){throw 'CLIPBOARD_VERIFY_FAILED'}
