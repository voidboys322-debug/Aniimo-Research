$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$dsha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$msha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$sourceCommit='ec55853ab84db2f99c3a9c0d78bcd18d16427429'
$pyBlob='d58c1421192c2c481075e9e4d1baba8204ae2a06'
$helperBlob='4c97975e9664afb129395a85292a43b632875c9d'
$work=Join-Path $env:TEMP 'G119_270101_153914'
$rd=Join-Path $work 'R'
$out=Join-Path $work 'OUT'
$git=(Get-Command git.exe -ErrorAction Stop).Source
$names=@(
'00_focus_targets.csv',
'01_direct_inbound.csv',
'02_upstream_callers.csv',
'03_shared_callers.csv',
'04_generation_global_references.csv',
'05_static_unity_function_pointers.csv',
'06_code_xrefs_to_unity_function_pointers.csv',
'07_vegetation_growth_strings.csv',
'08_indirect_calls_jumps.csv',
'09_selected_disasm_and_contexts.txt',
'10_summary.txt'
)
if(!(Test-Path $dll -PathType Leaf) -or !(Test-Path $meta -PathType Leaf)){throw 'GAME_INPUT_MISSING'}
if((Get-FileHash $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $dsha){throw 'GAMEASSEMBLY_HASH_CHANGED'}
if((Get-FileHash $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $msha){throw 'METADATA_HASH_CHANGED'}
if(!(Test-Path $rd -PathType Container) -or !(Test-Path (Join-Path $rd '.git'))){throw 'EXISTING_GA121_CLONE_MISSING'}
if(!(Test-Path $out -PathType Container)){throw 'GA121_OUTPUT_FOLDER_MISSING'}
$files=@(Get-ChildItem -LiteralPath $out -File)
if($files.Count -ne 11){throw ('OUTPUT_FILE_COUNT='+$files.Count)}
foreach($n in $names){
 $f=Join-Path $out $n
 if(!(Test-Path $f -PathType Leaf)){throw ('OUTPUT_REPORT_MISSING='+$n)}
 if((Get-Item $f).Length -ge 100000000){throw ('OUTPUT_REPORT_OVER_100MB='+$n)}
}
$sum=Get-Content -LiteralPath (Join-Path $out '10_summary.txt') -Raw
if($sum -notmatch 'GA121_TRACE_COMPLETE=True'){throw 'GA121_TRACE_NOT_COMPLETE'}
if($sum -notmatch [regex]::Escape('GAMEASSEMBLY_SHA256='+$dsha)){throw 'SUMMARY_DLL_HASH_MISMATCH'}
if($sum -notmatch [regex]::Escape('METADATA_SHA256='+$msha)){throw 'SUMMARY_META_HASH_MISMATCH'}
$head=(& $git -C $rd rev-parse HEAD).Trim()
if($head -ne $sourceCommit){throw ('EXISTING_CLONE_HEAD_MISMATCH='+$head)}
$py=(& $git -C $rd rev-parse 'HEAD:R/GA121.py').Trim()
$ga=(& $git -C $rd rev-parse 'HEAD:R/GA90.py').Trim()
if($py -ne $pyBlob){throw ('GA121_SOURCE_BLOB_MISMATCH='+$py)}
if($ga -ne $helperBlob){throw ('GA90_SOURCE_BLOB_MISMATCH='+$ga)}
if(@(& $git -C $rd status --porcelain).Count){throw 'EXISTING_CLONE_NOT_CLEAN'}
& $git -C $rd config core.longpaths true
& $git -C $rd config user.name 'Aniimo Research'
& $git -C $rd config user.email 'aniimo-research@users.noreply.github.com'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$folder='R/O121R_'+$tag
$dest=Join-Path $rd ($folder -replace '/','\')
New-Item -ItemType Directory -Force -Path $dest|Out-Null
foreach($n in $names){Copy-Item -LiteralPath (Join-Path $out $n) -Destination (Join-Path $dest $n)}
$pubBranch='ga121r-'+$tag
& $git -C $rd switch -c $pubBranch
if($LASTEXITCODE -ne 0){throw 'BRANCH_CREATE_FAILED'}
& $git -C $rd add --sparse -f -- $folder
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
$staged=@(& $git -C $rd diff --cached --name-only)
if($staged.Count -ne 11){throw ('STAGED_COUNT='+$staged.Count)}
& $git -C $rd commit -m 'Recover and publish completed GA121 reports'
if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $rd rev-parse HEAD).Trim()
& $git -C $rd -c http.version=HTTP/1.1 -c http.postBuffer=524288000 push origin ('HEAD:refs/heads/'+$pubBranch)
if($LASTEXITCODE -ne 0){throw 'PUSH_FAILED'}
& $git -C $rd fetch --quiet --depth=1 origin $pubBranch
if($LASTEXITCODE -ne 0){throw 'FETCH_FAILED'}
$remote=(& $git -C $rd rev-parse FETCH_HEAD).Trim()
if($remote -ne $local){throw 'REMOTE_COMMIT_HASH_MISMATCH'}
$readback=0
foreach($n in $names){
 $path=$folder+'/'+$n
 $lh=(& $git -C $rd rev-parse ('HEAD:'+ $path)).Trim()
 $rh=(& $git -C $rd rev-parse ('FETCH_HEAD:'+ $path)).Trim()
 if(!$lh -or !$rh -or $lh -ne $rh){throw ('READBACK_HASH_MISMATCH='+$n)}
 $readback++
}
if(@(& $git -C $rd status --porcelain).Count){throw 'FINAL_WORKTREE_NOT_CLEAN'}
$report='https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder
$globals=@(Import-Csv -LiteralPath (Join-Path $out '04_generation_global_references.csv'))
$wrappers=@(Import-Csv -LiteralPath (Join-Path $out '01_direct_inbound.csv') | Where-Object {$_.target_rva -in @('0x445a5a0','0x445b9f0','0x445bb70','0x445a620','0x445bce0','0x445be60','0x445a2a0','0x445b740','0x1f4a6a0','0x1f4a8a4','0x4459da0','0x445ad50','0x4459f60','0x445b1b0','0x1ed7180','0x4486890','0x44879f0','0x1ed3660','0x1ed39f6','0x1ed3e2f','0x4511360','0x4511700','0x443bef0','0x443c020','0x443c108','0x443c1c0','0x1edac00','0x443c120','0x443c170','0x443c360','0x443c2f0','0x443c210','0x443c280')})
$clip=@(
'ANIIMO GA121 - RECUPERACAO DOS RELATORIOS JA CALCULADOS',
'BRANCH='+$pubBranch,'COMMIT='+$local,'HASH_MATCH=True','READBACK='+$readback,'REPORT='+$report,
'SCAN_REEXECUTED=False','ORIGINAL_FILES_MODIFIED=False','',
'===== SUMMARY ====='
)+(Get-Content -LiteralPath (Join-Path $out '10_summary.txt'))+@(
'','===== GENERATION GLOBAL REFERENCES ====='
)
foreach($x in $globals){$clip+=('{0} {1} {2} {3} {4}' -f $x.function_rva,$x.site_rva,$x.cell_rva,$x.raw_qword,$x.decoded_pointer_string)}
$clip+=@('','===== DIRECT CALLERS TO UNITY WRAPPERS =====')
foreach($x in $wrappers){$clip+=('{0} {1} {2} {3}' -f $x.target_rva,$x.target_role,$x.caller_rva,$x.call_site_rva)}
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
Write-Host 'GA121_RECOVERY_COMPLETE=True'
if(!$ok){throw 'CLIPBOARD_VERIFY_FAILED'}
