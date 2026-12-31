$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$sha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$metaSha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$src='ga89-local-writer-provenance'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G89_'+$tag);$out=Join-Path $work 'OUT';$rd=Join-Path $work 'R'
$py=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
$git=(Get-Command git.exe -ErrorAction Stop).Source
if(!(Test-Path $dll -PathType Leaf)-or !(Test-Path $meta -PathType Leaf)-or !(Test-Path $py)){throw 'INPUT_MISSING'}
if((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $sha){throw 'GAMEASSEMBLY_HASH_CHANGED'}
if((Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $metaSha){throw 'METADATA_HASH_CHANGED'}
& $py -c "import capstone,ast;print('CAPSTONE='+capstone.__version__)";if($LASTEXITCODE -ne 0){throw 'PYTHON_DEPENDENCY'}
New-Item -ItemType Directory -Force -Path $work,$out|Out-Null
& $git clone --depth 1 --filter=blob:none --sparse --single-branch --branch $src $repo $rd;if($LASTEXITCODE -ne 0){throw 'CLONE_FAILED'}
& $git -C $rd sparse-checkout set --no-cone /R/GA89.py;if($LASTEXITCODE -ne 0){throw 'SPARSE_FAILED'}
$scan=Join-Path $rd 'R\GA89.py'
& $py -c "import ast,sys;ast.parse(open(sys.argv[1],encoding='utf-8').read());print('PY_SYNTAX=True')" $scan;if($LASTEXITCODE -ne 0){throw 'PY_SYNTAX'}
& $py -u $scan --dll $dll --meta $meta --out $out;if($LASTEXITCODE -ne 0){throw 'SCAN_FAILED'}
if((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $sha){throw 'DLL_CHANGED_DURING_SCAN'}
if((Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $metaSha){throw 'META_CHANGED_DURING_SCAN'}
$names=@('00.txt','01_local_methods.csv','02_local_fields.csv','03_local_disasm.txt','04_writer_disasm.txt','05_candidates.csv','06_writer_fields.csv','07_direct_callers.csv','08_caller_context.txt','09_rip_refs.csv','10_notes.txt')
$files=@(Get-ChildItem -LiteralPath $out -File|Sort-Object Name)
if($files.Count -ne 11){throw ('REPORT_COUNT='+$files.Count)}
foreach($n in $names){if(!(Test-Path (Join-Path $out $n) -PathType Leaf)){throw ('REPORT_MISSING='+$n)}}
if(@($files|Where-Object{$_.Length -gt 100000000}).Count){throw 'FILE_OVER_100MB'}
$sum=Get-Content -LiteralPath (Join-Path $out '00.txt') -Raw
foreach($v in @($sha,$metaSha,'READ_ONLY=True','PROCESS_MEMORY_ACCESSED=FALSE','PROCESS_MEMORY_WRITTEN=FALSE','LOCAL_WRITER_TRACE_COMPLETE=True','REPORT_FILES=11')){if($sum -notmatch [regex]::Escape($v)){throw ('SUMMARY_INVALID='+$v)}}
& $git -C $rd config core.longpaths true
& $git -C $rd config user.name 'voidboys322-debug'
& $git -C $rd config user.email 'voidboys322@gmail.com'
$folder='R/O89C_'+$tag;$dest=Join-Path $rd ($folder -replace '/','\')
New-Item -ItemType Directory -Force -Path $dest|Out-Null
foreach($f in $files){Copy-Item -LiteralPath $f.FullName -Destination $dest}
& $git -C $rd add --sparse -f -- $folder;if($LASTEXITCODE -ne 0){throw 'ADD_FAILED'}
& $git -C $rd commit -m 'Publish GA89 local writer provenance';if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $rd rev-parse HEAD).Trim()
if(@(& $git -C $rd status --porcelain).Count){throw 'WORKTREE_DIRTY'}
$publish='ga89c-'+$tag
for($i=1;$i -le 3;$i++){& $git -C $rd -c http.version=HTTP/1.1 -c http.postBuffer=524288000 -c core.compression=0 push origin ('HEAD:refs/heads/'+$publish);if($LASTEXITCODE -eq 0){break};if($i -eq 3){throw 'PUSH_FAILED'}}
& $git -C $rd fetch --depth=1 origin $publish;if($LASTEXITCODE -ne 0){throw 'FETCH_FAILED'}
$remote=(& $git -C $rd rev-parse FETCH_HEAD).Trim();if($local -ne $remote){throw 'HASH_MISMATCH'}
$verified=0
foreach($f in $files){$path=$folder+'/'+$f.Name;$lh=(& $git -C $rd rev-parse ('HEAD:'+$path)).Trim();$rh=(& $git -C $rd rev-parse ('FETCH_HEAD:'+$path)).Trim();if(!$lh -or !$rh -or $lh -ne $rh){throw ('BLOB_MISMATCH='+$f.Name)};$verified++}
$report='https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder
$clip=@('ANIIMO GA89C - RECORTE PARA ANALISE','BRANCH='+$publish,'COMMIT='+$local,'HASH_MATCH=True','READBACK='+$verified,'REPORT='+$report,'',"===== SUMMARY =====",$sum.Trim())
$ca=@(Import-Csv -LiteralPath (Join-Path $out '05_candidates.csv'))
$clip+=("===== CANDIDATE WRITERS =====")
$clip+=($ca|Where-Object{$_.writes_34 -gt 0}|Format-Table function_rva,scripts_method_indices,base_register,offsets,writes_34 -AutoSize|Out-String -Width 220).Trim()
$wr=@(Import-Csv -LiteralPath (Join-Path $out '06_writer_fields.csv'))
$clip+=("===== LOCAL +34 WRITERS =====")
$clip+=($wr|Where-Object{[int]($_.scripts_method_indices.Split(',')[0]) -ge 19380 -and [int]($_.scripts_method_indices.Split(',')[0]) -lt 19750}|Format-Table function_rva,scripts_method_indices,site_rva,field_offset,base_register,access,instruction -AutoSize|Out-String -Width 240).Trim()
$dc=@(Import-Csv -LiteralPath (Join-Path $out '07_direct_callers.csv'))
$focus=@('0x179cae0','0x179e860','0x179f5b0','0x17a31c0','0x17a33d0','0x17a80b0','0x17a8260','0x17a8750','0x17ac5f0','0x17ac7a0','0x17af510','0x17b2e00','0x17b6710')
$clip+=("===== FOCUS DIRECT CALLERS =====")
$clip+=($dc|Where-Object{$focus -contains $_.target_rva}|Format-Table target_rva,caller_rva,call_site_rva,caller_size -AutoSize|Out-String -Width 200).Trim()
$clipText=$clip -join [Environment]::NewLine
if($clipText.Length -gt 16000){$clipText=$clipText.Substring(0,16000)+[Environment]::NewLine+'[RECORTE; DISASSEMBLIES COMPLETOS NO GITHUB]'}
$ok=$false
try{Set-Clipboard -Value $clipText -ErrorAction Stop;$c=Get-Clipboard -Raw -ErrorAction Stop;if($c.TrimEnd([char]13,[char]10) -eq $clipText.TrimEnd([char]13,[char]10)){$ok=$true}}catch{}
if(!$ok){try{$clipText|& "$env:SystemRoot\System32\clip.exe";$c=Get-Clipboard -Raw -ErrorAction Stop;if($c.TrimEnd([char]13,[char]10) -eq $clipText.TrimEnd([char]13,[char]10)){$ok=$true}}catch{}}
Write-Host ('BRANCH='+$publish);Write-Host ('COMMIT='+$local);Write-Host 'HASH_MATCH=True';Write-Host ('READBACK='+$verified);Write-Host ('REPORT='+$report);Write-Host 'READ_ONLY=True';Write-Host ('CLIPBOARD_VERIFY='+$ok.ToString().ToUpperInvariant());Write-Host 'GA89C_COMPLETE=True'
if(!$ok){throw 'CLIPBOARD_VERIFY_FAILED'}
