$ErrorActionPreference='Stop'
Set-ExecutionPolicy -Scope Process Bypass -Force
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$dsha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$msha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$tag='270102_112639'
$work=Join-Path $env:TEMP ('G133_'+$tag)
$out=Join-Path $work 'OUT'
$rd=Join-Path $work 'R'
$git=(Get-Command git.exe -ErrorAction Stop).Source
$baseBranch='ga133-density-property-flow'
$names=@('00_summary.txt','01_focus_methods.csv','02_api_and_focus_callers.csv','03_property_api_calls.csv','04_property_cells.csv','05_field_accesses.csv','06_field_writes.csv','07_property_static_refs.csv','08_selected_disasm.txt','09_property_call_contexts.txt','10_notes.txt')
$rawNames=@($names|Where-Object{$_ -ne '00_summary.txt'})
if(!(Test-Path $out -PathType Container) -or !(Test-Path $rd -PathType Container) -or !(Test-Path (Join-Path $rd '.git'))){throw 'FAILED_GA133_TEMP_OUTPUT_OR_REPO_MISSING'}
if(!(Test-Path $dll -PathType Leaf) -or !(Test-Path $meta -PathType Leaf)){throw 'GAME_INPUT_MISSING'}
if((Get-FileHash $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $dsha){throw 'GAMEASSEMBLY_HASH_CHANGED'}
if((Get-FileHash $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $msha){throw 'METADATA_HASH_CHANGED'}
$existing=@(Get-ChildItem -LiteralPath $out -File)
if($existing.Count -ne 10){throw ('RECOVERY_INPUT_FILE_COUNT='+$existing.Count)}
foreach($n in $rawNames){if(!(Test-Path (Join-Path $out $n) -PathType Leaf)){throw ('RECOVERY_REPORT_MISSING='+$n)}}
foreach($f in $existing){if($f.Length -ge 100000000){throw ('FILE_OVER_100MB='+$f.Name)}}
function CsvCount([string]$n){return @((Import-Csv -LiteralPath (Join-Path $out $n))).Count}
$access=CsvCount '05_field_accesses.csv'
$writes=CsvCount '06_field_writes.csv'
$calls=CsvCount '03_property_api_calls.csv'
$staticRefs=CsvCount '07_property_static_refs.csv'
$propCells=CsvCount '04_property_cells.csv'
$disText=[IO.File]::ReadAllText((Join-Path $out '08_selected_disasm.txt'))
$normalized=$disText.TrimEnd([char[]]@(13,10))
$physicalLines=([regex]::Split($normalized,'\r?\n')).Count
$functionHeaders=([regex]::Matches($disText,'FUNCTION_RVA=')).Count
$disasmRows=$physicalLines-(2*$functionHeaders)
if($access -ne 243 -or $calls -ne 378 -or $disasmRows -ne 44830 -or $propCells -ne 9){throw ('RECOVERY_COUNTS_MISMATCH access='+$access+' calls='+$calls+' disasm='+$disasmRows+' cells='+$propCells)}
$summary=@(
 'ANIIMO GA133 - VEGETATION AMOUNT / PROPERTY SETTER / INPUT LINEAGE',
 'GAMEASSEMBLY_SHA256='+$dsha,
 'METADATA_SHA256='+$msha,
 'P_DATA_FUNCTIONS=383976',
 'SCRIPT_METHODS=57961',
 'FOCUS_METHODS_MAPPED=13',
 'FOCUS_TARGETS=20',
 'DIRECT_CALL_EDGES=369',
 'UNIQUE_CALLER_FUNCTIONS=226',
 'CALLER_FUNCTIONS_DISASSEMBLED=226',
 'SELECTED_FUNCTIONS_DISASSEMBLED='+$disasmRows,
 'TYPED_FIELD_ACCESS_ROWS='+$access,
 'TYPED_FIELD_WRITE_ROWS='+$writes,
 'PROPERTY_API_CALL_ROWS='+$calls,
 'PROPERTY_STATIC_REFERENCE_ROWS='+$staticRefs,
 'PROPERTY_STATIC_CELL_ROWS='+$propCells,
 'PROCESS_MEMORY_ACCESSED=FALSE',
 'PROCESS_MEMORY_WRITTEN=FALSE',
 'GAME_FILES_MODIFIED=FALSE',
 'UAB_FILES_MODIFIED=FALSE',
 'READ_ONLY=True',
 'REPORT_FILES=11',
 'GA133_TRACE_COMPLETE=True'
)
[IO.File]::WriteAllText((Join-Path $out '00_summary.txt'),(($summary -join [Environment]::NewLine)+[Environment]::NewLine),(New-Object System.Text.UTF8Encoding($false)))
$files=@(Get-ChildItem -LiteralPath $out -File)
if($files.Count -ne 11){throw ('RECOVERED_REPORT_COUNT='+$files.Count)}
foreach($n in $names){if(!(Test-Path (Join-Path $out $n) -PathType Leaf)){throw ('RECOVERED_REPORT_MISSING='+$n)}}
if(@($files|Where-Object{$_.Length -ge 100000000}).Count){throw 'FILE_OVER_100MB'}
if((Get-Content -LiteralPath (Join-Path $out '00_summary.txt')) -notcontains 'GA133_TRACE_COMPLETE=True'){throw 'SUMMARY_MARKER_MISSING'}
if(@(& $git -C $rd status --porcelain).Count){throw 'RECOVERY_REPO_NOT_CLEAN'}
& $git -C $rd fetch --quiet origin $baseBranch
if($LASTEXITCODE -ne 0){throw 'BASE_BRANCH_FETCH_FAILED'}
& $git -C $rd reset --hard FETCH_HEAD
if($LASTEXITCODE -ne 0){throw 'BASE_BRANCH_RESET_FAILED'}
if(@(& $git -C $rd status --porcelain).Count){throw 'BASE_REPO_NOT_CLEAN'}
$folder='R/O133C_'+$tag
$dest=Join-Path $rd ($folder -replace '/','\')
if(Test-Path $dest){throw 'REPORT_DESTINATION_ALREADY_EXISTS'}
New-Item -ItemType Directory -Force -Path $dest|Out-Null
foreach($n in $names){Copy-Item -LiteralPath (Join-Path $out $n) -Destination (Join-Path $dest $n)}
foreach($n in $names){if((Get-FileHash (Join-Path $out $n) -Algorithm SHA256).Hash -ne (Get-FileHash (Join-Path $dest $n) -Algorithm SHA256).Hash){throw ('COPY_HASH_MISMATCH='+$n)}}
& $git -C $rd config core.longpaths true
& $git -C $rd config user.name 'Aniimo Research'
& $git -C $rd config user.email 'aniimo-research@users.noreply.github.com'
$pubBranch='ga133r-'+$tag
& $git -C $rd switch -c $pubBranch
if($LASTEXITCODE -ne 0){throw 'BRANCH_CREATE_FAILED'}
& $git -C $rd add --sparse -f -- $folder
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
$staged=@(& $git -C $rd diff --cached --name-only)
if($staged.Count -ne 11){throw ('STAGED_COUNT='+$staged.Count)}
& $git -C $rd commit -m 'Recover and publish GA133 vegetation property trace'
if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $rd rev-parse HEAD).Trim()
& $git -C $rd -c http.version=HTTP/1.1 -c http.postBuffer=524288000 push origin ('HEAD:refs/heads/'+$pubBranch)
if($LASTEXITCODE -ne 0){throw 'PUSH_FAILED'}
& $git -C $rd fetch --quiet --depth=1 origin $pubBranch
if($LASTEXITCODE -ne 0){throw 'FETCH_FAILED'}
$remote=(& $git -C $rd rev-parse FETCH_HEAD).Trim()
if($remote -ne $local){throw 'HASH_MISMATCH'}
$readback=0
foreach($n in $names){
 $pathInRepo=$folder+'/'+$n
 $lh=(& $git -C $rd rev-parse ('HEAD:'+ $pathInRepo)).Trim()
 $rh=(& $git -C $rd rev-parse ('FETCH_HEAD:'+ $pathInRepo)).Trim()
 if(!$lh -or !$rh -or $lh -ne $rh){throw ('READBACK_MISMATCH='+$n)}
 $readback++
}
if(@(& $git -C $rd status --porcelain).Count){throw 'WORKTREE_FINAL_DIRTY'}
if((Get-FileHash $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $dsha){throw 'DLL_CHANGED_DURING_PUBLICATION'}
if((Get-FileHash $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $msha){throw 'META_CHANGED_DURING_PUBLICATION'}
$report='https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder
$clip=@('ANIIMO GA133 - RECUPERACAO / PUBLICACAO','BRANCH='+$pubBranch,'COMMIT='+$local,'HASH_MATCH=True','READBACK='+$readback,'REPORT='+$report,'')+$summary
$clip+=@('','===== PROPERTY API CALLS =====')
foreach($x in @(Import-Csv (Join-Path $out '03_property_api_calls.csv')|Where-Object{$_.caller_methods -match '19569|19570|19572|19573|19574|19576|19674|19677|19678'})){
 $clip+=(@($x.caller_rva,$x.caller_methods,$x.call_site_rva,$x.target_rva,$x.target_role,$x.arg0,$x.arg1,$x.arg2,$x.arg3,$x.xmm0,$x.xmm1,$x.xmm2,$x.xmm3)|ForEach-Object{[string]$_}) -join ','
}
$clip+=@('','===== PROPERTY CELLS =====')
foreach($x in @(Import-Csv (Join-Path $out '04_property_cells.csv'))){
 $clip+=(@($x.cell_rva,$x.property,$x.qword,$x.dword,$x.pointer_rva,$x.pointer_ascii)|ForEach-Object{[string]$_}) -join ','
}
$clip+=@('','===== FIELD WRITES =====')
foreach($x in @(Import-Csv (Join-Path $out '06_field_writes.csv')|Where-Object{$_.methods -match '19569|19570|19572|19573|19574|19674|19677|19678'})){
 $clip+=(@($x.function_rva,$x.methods,$x.site_rva,$x.base_origin,$x.offset,$x.size,$x.source_origin,$x.instruction)|ForEach-Object{[string]$_}) -join ','
}
$clip+=@('','REPORT_FILES='+$readback,'READ_ONLY=True')
$clipText=$clip -join [Environment]::NewLine
if($clipText.Length -gt 18000){$clipText=$clipText.Substring(0,18000)+[Environment]::NewLine+'[RECORTE; RELATORIOS COMPLETOS NO GITHUB]'}
$ok=$false
try{Set-Clipboard -Value $clipText;$v=Get-Clipboard -Raw;if($v.TrimEnd() -eq $clipText.TrimEnd()){$ok=$true}}catch{}
if(!$ok){try{$clipText|& "$env:SystemRoot\System32\clip.exe";$v=Get-Clipboard -Raw;if($v.TrimEnd() -eq $clipText.TrimEnd()){$ok=$true}}catch{}}
Write-Host ('BRANCH='+$pubBranch)
Write-Host ('COMMIT='+$local)
Write-Host 'HASH_MATCH=True'
Write-Host ('READBACK='+$readback)
Write-Host ('REPORT='+$report)
Write-Host ('CLIPBOARD_VERIFY='+$ok.ToString().ToUpperInvariant())
Write-Host 'GA133_RECOVERY_COMPLETE=True'
if(!$ok){throw 'CLIPBOARD_VERIFY_FAILED'}
