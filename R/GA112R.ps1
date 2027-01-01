$ErrorActionPreference='Stop'
$work=Join-Path $env:TEMP 'G112_270101_114243'
$rd=Join-Path $work 'R'
$out=Join-Path $work 'OUT'
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$tag='270101_114243'
$folder="R/O112C_$tag"
$pubBranch="ga112c-$tag"
$dsha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$msha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$names=@('00_methods.csv','01_rcx_field_access.csv','02_rcx_field_writes.csv','03_focus_disasm.txt','04_direct_xrefs.csv','05_property_cell_xrefs.csv','06_indirect_dispatch.csv','07_resource_field_access.csv','08_call_contexts.txt','09_static_pointer_map.csv','10_pointer_rip_refs.csv','11_notes.txt')
$git=(Get-Command git.exe -ErrorAction Stop).Source
if(!(Test-Path $out -PathType Container)){throw "OUTPUT_FOLDER_NOT_FOUND=$out"}
if(!(Test-Path $rd -PathType Container)){throw "REPO_FOLDER_NOT_FOUND=$rd"}
if((Get-FileHash (Join-Path $root 'GameAssembly.dll') -Algorithm SHA256).Hash.ToLowerInvariant() -ne $dsha){throw 'GAMEASSEMBLY_HASH_CHANGED'}
if((Get-FileHash (Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat') -Algorithm SHA256).Hash.ToLowerInvariant() -ne $msha){throw 'METADATA_HASH_CHANGED'}
$files=@(Get-ChildItem $out -File)
if($files.Count -ne 12){throw "OUTPUT_FILE_COUNT=$($files.Count); EXPECTED=12"}
foreach($n in $names){$f=Join-Path $out $n;if(!(Test-Path $f -PathType Leaf)){throw "MISSING_REPORT=$n"};if((Get-Item $f).Length -ge 100000000){throw "FILE_OVER_100MB=$n"}}
if((& $git -C $rd branch --show-current).Trim() -ne 'ga112-field-flow'){throw 'SOURCE_BRANCH_MISMATCH'}
if(@(& $git -C $rd status --porcelain).Count){throw 'SOURCE_WORKTREE_NOT_CLEAN'}
$dest=Join-Path $rd ($folder -replace '/','\')
New-Item -ItemType Directory -Force -Path $dest|Out-Null
foreach($n in $names){Copy-Item (Join-Path $out $n) (Join-Path $dest $n)}
& $git -C $rd config core.longpaths true
& $git -C $rd config user.name 'Aniimo Research'
& $git -C $rd config user.email 'aniimo-research@users.noreply.github.com'
& $git -C $rd switch -c $pubBranch
if($LASTEXITCODE -ne 0){throw 'BRANCH_CREATE_FAILED'}
& $git -C $rd add --sparse -f -- $folder
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
$staged=@(& $git -C $rd diff --cached --name-only)
if($staged.Count -ne 12){throw "STAGED_COUNT=$($staged.Count)"}
& $git -C $rd commit -m 'Publish GA112 generator field origin and resource trace'
if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $rd rev-parse HEAD).Trim()
& $git -C $rd -c http.version=HTTP/1.1 -c http.postBuffer=524288000 push origin "HEAD:refs/heads/$pubBranch"
if($LASTEXITCODE -ne 0){throw 'PUSH_FAILED'}
& $git -C $rd fetch --quiet --depth=1 origin $pubBranch
if($LASTEXITCODE -ne 0){throw 'FETCH_FAILED'}
$remote=(& $git -C $rd rev-parse FETCH_HEAD).Trim()
if($remote -ne $local){throw 'REMOTE_HASH_MISMATCH'}
$readback=0
foreach($n in $names){$path=$folder+'/'+$n;$a=(& $git -C $rd rev-parse ('HEAD:'+$path)).Trim();$b=(& $git -C $rd rev-parse ('FETCH_HEAD:'+$path)).Trim();if(!$a -or $a -ne $b){throw "READBACK_MISMATCH=$n"};$readback++}
if(@(& $git -C $rd status --porcelain).Count){throw 'FINAL_WORKTREE_NOT_CLEAN'}
$methods=@(Import-Csv (Join-Path $out '00_methods.csv')|Where-Object{$_.focus_method -eq 'true'})
$writes=@(Import-Csv (Join-Path $out '02_rcx_field_writes.csv'))
$props=@(Import-Csv (Join-Path $out '05_property_cell_xrefs.csv'))
$resource=@(Import-Csv (Join-Path $out '07_resource_field_access.csv'))
$report="https://github.com/voidboys322-debug/Aniimo-Research/tree/$local/$folder"
$clip=@('ANIIMO GA112 - RECUPERACAO','BRANCH='+$pubBranch,'COMMIT='+$local,'HASH_MATCH=True','READBACK='+$readback,'REPORT='+$report,'P_DATA_FUNCTIONS=383976','TOTAL_INSTRUCTIONS=22576935','MAIN_SCAN_SECONDS=407.7','POINTER_RIP_SCAN_OWNERS=234','RCX_FIELD_ACCESS_ROWS=354','RCX_FIELD_WRITE_ROWS=71','DIRECT_XREFS=344','PROPERTY_XREFS='+$props.Count,'RESOURCE_FIELD_ROWS='+$resource.Count,'')
$clip+='FOCUS METHODS:'
$clip+=@($methods|ForEach-Object{"$($_.method_index),$($_.owner_rva),$($_.owner_size)"})
$clip+=@('RCX_WRITES='+$writes.Count,'REPORT_FILES='+$readback,'READ_ONLY=True','GAMEASSEMBLY_SHA256='+$dsha,'METADATA_SHA256='+$msha)
$clipText=$clip -join [Environment]::NewLine
$ok=$false
try{Set-Clipboard -Value $clipText;$ok=((Get-Clipboard -Raw).TrimEnd() -eq $clipText.TrimEnd())}catch{}
if(!$ok){try{$clipText|& "$env:SystemRoot\System32\clip.exe";$ok=((Get-Clipboard -Raw).TrimEnd() -eq $clipText.TrimEnd())}catch{}}
Write-Host "BRANCH=$pubBranch"
Write-Host "COMMIT=$local"
Write-Host 'HASH_MATCH=True'
Write-Host "READBACK=$readback"
Write-Host "REPORT=$report"
Write-Host "CLIPBOARD_VERIFY=$($ok.ToString().ToUpperInvariant())"
Write-Host 'GA112_RECOVERY_COMPLETE=True'
if(!$ok){throw 'CLIPBOARD_VERIFY_FAILED'}
