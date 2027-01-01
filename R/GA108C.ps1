$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12

$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$dsha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$msha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$src='ga108-density-property-flow'
$sourceCommit='5def2d0a05520ebfc23996a20193a529cda3872e'
$pyBlob='2729a5cd45793e9d42ec19d2bbc15a489cd88ad4'
$helperBlob='4c97975e9664afb129395a85292a43b632875c9d'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G108_'+$tag)
$rd=Join-Path $work 'R'
$out=Join-Path $work 'OUT'
$py=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
$git=(Get-Command git.exe -ErrorAction Stop).Source

if(!(Test-Path -LiteralPath $dll -PathType Leaf) -or !(Test-Path -LiteralPath $meta -PathType Leaf) -or !(Test-Path -LiteralPath $py -PathType Leaf)){throw 'INPUT_MISSING'}
if((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $dsha){throw 'GAMEASSEMBLY_HASH_CHANGED'}
if((Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $msha){throw 'METADATA_HASH_CHANGED'}
$env:PYTHONDONTWRITEBYTECODE='1'
$env:PYTHONUNBUFFERED='1'
New-Item -ItemType Directory -Force -Path $work,$out | Out-Null

& $git clone --depth 1 --filter=blob:none --no-checkout --single-branch --branch $src $repo $rd
if($LASTEXITCODE -ne 0){throw 'CLONE_FAILED'}

$sparse=$true
& $git -C $rd sparse-checkout init --no-cone
if($LASTEXITCODE -ne 0){$sparse=$false}
if($sparse){
 & $git -C $rd sparse-checkout set --no-cone '/R/GA90.py' '/R/GA108.py'
 if($LASTEXITCODE -ne 0){$sparse=$false}
}
if(!$sparse){try{& $git -C $rd sparse-checkout disable 2>$null | Out-Null}catch{}}

& $git -C $rd checkout -f $src
if($LASTEXITCODE -ne 0){throw 'CHECKOUT_FAILED'}
& $git -C $rd fetch --quiet --depth=1 origin $sourceCommit
if($LASTEXITCODE -ne 0){throw 'SOURCE_COMMIT_FETCH_FAILED'}
$fetched=(& $git -C $rd rev-parse FETCH_HEAD).Trim()
if($fetched -ne $sourceCommit){throw ('SOURCE_COMMIT_MISMATCH='+$fetched)}
& $git -C $rd reset --hard $sourceCommit
if($LASTEXITCODE -ne 0){throw 'SOURCE_RESET_FAILED'}

$scan=Join-Path $rd 'R\GA108.py'
$ga=Join-Path $rd 'R\GA90.py'
if(!(Test-Path -LiteralPath $scan -PathType Leaf) -or !(Test-Path -LiteralPath $ga -PathType Leaf)){throw 'SOURCE_FILE_MISSING'}
if((& $git -C $rd rev-parse 'HEAD:R/GA108.py').Trim() -ne $pyBlob){throw 'GA108_SOURCE_BLOB_MISMATCH'}
if((& $git -C $rd rev-parse 'HEAD:R/GA90.py').Trim() -ne $helperBlob){throw 'GA90_SOURCE_BLOB_MISMATCH'}
if((& $git -C $rd hash-object $scan).Trim() -ne $pyBlob){throw 'GA108_DISK_BLOB_MISMATCH'}
if((& $git -C $rd hash-object $ga).Trim() -ne $helperBlob){throw 'GA90_DISK_BLOB_MISMATCH'}

& $py -c "import ast,pathlib; p=pathlib.Path(r'$scan'); ast.parse(p.read_text(encoding='utf-8-sig')); print('PY_SYNTAX=True')"
if($LASTEXITCODE -ne 0){throw 'PYTHON_SYNTAX_FAILED'}
& $py -c "import capstone; print('CAPSTONE='+capstone.__version__)"
if($LASTEXITCODE -ne 0){throw 'CAPSTONE_MISSING'}

Write-Host 'ANIIMO GA108 PROPERTY / HELPER / GENERATOR INPUT LINEAGE (STATIC READ ONLY)'
Write-Host 'PROCESS_MEMORY_ACCESSED=FALSE PROCESS_MEMORY_WRITTEN=FALSE'
& $py $scan --dll $dll --meta $meta --out $out
if($LASTEXITCODE -ne 0){throw 'GA108_SCAN_FAILED'}

$names=@(
 '00.txt',
 '01_property_map.csv',
 '02_growdensity_helper_calls.csv',
 '03_helper_owners.csv',
 '04_helper_disasm.txt',
 '05_property_global_refs.csv',
 '06_generator_writer_candidates.csv',
 '07_generator_writer_sites.csv',
 '08_notes.txt'
)
$files=@(Get-ChildItem -LiteralPath $out -File | Sort-Object Name)
if($files.Count -ne 9){throw ('REPORT_COUNT='+$files.Count)}
foreach($n in $names){if(!(Test-Path -LiteralPath (Join-Path $out $n) -PathType Leaf)){throw ('REPORT_MISSING='+$n)}}
foreach($f in $files){if($f.Length -ge 100000000){throw ('FILE_OVER_100MB='+$f.Name)}}
if((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $dsha){throw 'GAMEASSEMBLY_CHANGED_DURING_SCAN'}
if((Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $msha){throw 'METADATA_CHANGED_DURING_SCAN'}

$summary=Get-Content -LiteralPath (Join-Path $out '00.txt') -Raw
foreach($v in @($dsha,$msha,'PROCESS_MEMORY_ACCESSED=FALSE','PROCESS_MEMORY_WRITTEN=FALSE','READ_ONLY=True','REPORT_FILES=9')){
 if($summary -notmatch [regex]::Escape($v)){throw ('SUMMARY_VALIDATION_FAILED='+$v)}
}

$publish='ga108c-'+$tag
$folder='R/O108C_'+$tag
$dest=Join-Path $rd $folder
New-Item -ItemType Directory -Force -Path $dest | Out-Null
foreach($f in $files){Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $dest $f.Name)}
& $git -C $rd checkout -b $publish
if($LASTEXITCODE -ne 0){throw 'REPORT_BRANCH_CREATE_FAILED'}
& $git -C $rd add -- $folder
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
& $git -C $rd commit -m 'Publish GA108 property helper and generator lineage'
if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $rd rev-parse HEAD).Trim()
if(!$local){throw 'LOCAL_COMMIT_MISSING'}

$pushOK=$false
for($i=1;$i -le 3;$i++){
 & $git -C $rd push -u origin HEAD
 if($LASTEXITCODE -eq 0){$pushOK=$true;break}
 Start-Sleep -Seconds 2
}
if(!$pushOK){throw 'PUSH_FAILED_REPORTS_RETAINED'}
& $git -C $rd fetch --quiet origin $publish
if($LASTEXITCODE -ne 0){throw 'REMOTE_FETCH_FAILED'}
$remote=(& $git -C $rd rev-parse ('origin/'+$publish)).Trim()
if($local -ne $remote){throw 'COMMIT_HASH_MISMATCH'}
$dirty=(& $git -C $rd status --porcelain)
if($dirty){throw 'WORKTREE_NOT_CLEAN'}

$verified=0
foreach($f in $files){
 $rel=$folder+'/'+$f.Name
 $localBlob=(& $git -C $rd hash-object $f.FullName).Trim()
 $remoteBlob=(& $git -C $rd rev-parse ('origin/'+$publish+':'+$rel)).Trim()
 if(!$localBlob -or $localBlob -ne $remoteBlob){throw ('READBACK_HASH_MISMATCH='+$f.Name)}
 $verified++
}
if($verified -ne 9){throw ('READBACK_COUNT='+$verified)}

$report='https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder
$clip=New-Object System.Collections.Generic.List[string]
$clip.Add('ANIIMO GA108 - RECORTE PARA ANALISE')
$clip.Add('BRANCH='+$publish)
$clip.Add('COMMIT='+$local)
$clip.Add('SOURCE_COMMIT='+$sourceCommit)
$clip.Add('HASH_MATCH=True')
$clip.Add('READBACK='+$verified)
$clip.Add('REPORT='+$report)
$clip.Add('')
$clip.Add('===== SUMMARY =====')
$clip.Add($summary.Trim())
$clip.Add('')
$clip.Add('===== PROPERTY MAP =====')
$pm=@(Import-Csv -LiteralPath (Join-Path $out '01_property_map.csv'))
if($pm.Count){$clip.Add((($pm | Format-Table cell_rva,property_name,encoded_qword_actual,token_index,qword_matches_expected -AutoSize | Out-String -Width 220).Trim()))}
$clip.Add('')
$clip.Add('===== GROWDENSITY HELPER CALLS =====')
$hc=@(Import-Csv -LiteralPath (Join-Path $out '02_growdensity_helper_calls.csv') | Where-Object {$_.function_rva -in @('0x17a9120','0x17a93a0')})
if($hc.Count){$clip.Add((($hc | Format-Table function_rva,call_site_rva,helper_rva,arg_rdx,arg_r8,arg_xmm3 -AutoSize | Out-String -Width 240).Trim()))}
$clip.Add('')
$clip.Add('===== TOP GENERATOR WRITER CANDIDATES =====')
$wc=@(Import-Csv -LiteralPath (Join-Path $out '06_generator_writer_candidates.csv') | Select-Object -First 35)
if($wc.Count){$clip.Add((($wc | Format-Table function_rva,method_indices,base_register,score,core_write_offsets,all_observed_offsets -AutoSize | Out-String -Width 220).Trim()))}
$clipText=$clip -join [Environment]::NewLine
if($clipText.Length -gt 18000){$clipText=$clipText.Substring(0,18000)+[Environment]::NewLine+'[CLIPBOARD CAPPED; FULL REPORTS IN GITHUB]'}
$clipOK=$false
try{
 Set-Clipboard -Value $clipText -ErrorAction Stop
 $clipRead=Get-Clipboard -Raw -ErrorAction Stop
 if($clipRead -ceq $clipText){$clipOK=$true}
}catch{$clipOK=$false}

Write-Host ''
Write-Host ('BRANCH='+$publish)
Write-Host ('COMMIT='+$local)
Write-Host 'HASH_MATCH=True'
Write-Host ('READBACK='+$verified)
Write-Host ('REPORT='+$report)
Write-Host ('CLIPBOARD_VERIFY='+$clipOK)
Write-Host 'READ_ONLY=True'
Write-Host 'GA108C_COMPLETE=True'
