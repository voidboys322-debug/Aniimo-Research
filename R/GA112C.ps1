$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$dsha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$msha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$src='ga112-field-flow'
$sourceCommit='04acc706fea209ece312c5b726fdf79f0bf34e11'
$pyBlob='d5979aa2ad46c48b401e90c3d35cbb8b30e74ae9'
$helperBlob='4c97975e9664afb129395a85292a43b632875c9d'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G112_'+$tag)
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
 & $git -C $rd sparse-checkout set --no-cone '/R/GA90.py' '/R/GA112.py'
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
$scan=Join-Path $rd 'R\GA112.py';$ga=Join-Path $rd 'R\GA90.py'
if(!(Test-Path -LiteralPath $scan -PathType Leaf) -or !(Test-Path -LiteralPath $ga -PathType Leaf)){throw 'SOURCE_FILE_MISSING'}
$actualPy=(& $git -C $rd rev-parse 'HEAD:R/GA112.py').Trim()
$actualGa=(& $git -C $rd rev-parse 'HEAD:R/GA90.py').Trim()
if($actualPy -ne $pyBlob){throw ('GA112_SOURCE_BLOB_MISMATCH='+$actualPy)}
if($actualGa -ne $helperBlob){throw ('GA90_SOURCE_BLOB_MISMATCH='+$actualGa)}
if((& $git -C $rd hash-object $scan).Trim() -ne $pyBlob){throw 'GA112_DISK_BLOB_MISMATCH'}
if((& $git -C $rd hash-object $ga).Trim() -ne $helperBlob){throw 'GA90_DISK_BLOB_MISMATCH'}
Write-Host ('SOURCE_COMMIT='+$sourceCommit)
Write-Host ('GA112_SOURCE_BLOB='+$actualPy)
Write-Host ('GA90_SOURCE_BLOB='+$actualGa)
& $py -B -c "import ast,sys,capstone;ast.parse(open(sys.argv[1],encoding='utf-8').read());print('PY_SYNTAX=True CAPSTONE='+capstone.__version__)" $scan
if($LASTEXITCODE -ne 0){throw 'PYTHON_SYNTAX_OR_DEPENDENCY'}
$scanOutput=@()
& $py -u -B $scan --dll $dll --meta $meta --out $out 2>&1 | Tee-Object -Variable scanOutput | ForEach-Object { Write-Host $_ }
$scanExit=$LASTEXITCODE
if($scanExit -ne 0){throw ('GA112_SCAN_FAILED_EXIT='+$scanExit)}
$scanSummary=@($scanOutput|ForEach-Object{[string]$_}|Where-Object{$_ -notmatch '^GA112_PROGRESS_FUNCTIONS=' -and $_ -match '^(ANIIMO GA112|[A-Z][A-Z0-9_]+=)'})
if((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $dsha){throw 'DLL_CHANGED_DURING_SCAN'}
if((Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $msha){throw 'META_CHANGED_DURING_SCAN'}
$names=@(
'00_methods.csv','01_rcx_field_access.csv','02_rcx_field_writes.csv','03_focus_disasm.txt',
'04_direct_xrefs.csv','05_property_cell_xrefs.csv','06_indirect_dispatch.csv',
'07_resource_field_access.csv','08_call_contexts.txt','09_static_pointer_map.csv',
'10_pointer_rip_refs.csv','11_notes.txt'
)
$files=@(Get-ChildItem -LiteralPath $out -File)
if($files.Count -ne $names.Count){throw ('REPORT_COUNT='+$files.Count)}
foreach($n in $names){if(!(Test-Path -LiteralPath (Join-Path $out $n) -PathType Leaf)){throw ('REPORT_MISSING='+$n)}}
if(@($files|Where-Object{$_.Length -ge 100000000}).Count){throw 'FILE_OVER_100MB'}
$folder='R/O112C_'+$tag;$dest=Join-Path $rd ($folder -replace '/','\')
New-Item -ItemType Directory -Force -Path $dest|Out-Null
foreach($n in $names){Copy-Item -LiteralPath (Join-Path $out $n) -Destination (Join-Path $dest $n)}
& $git -C $rd config core.longpaths true
& $git -C $rd config user.name 'Aniimo Research'
& $git -C $rd config user.email 'aniimo-research@users.noreply.github.com'
$pubBranch='ga112c-'+$tag
& $git -C $rd switch -c $pubBranch
if($LASTEXITCODE -ne 0){throw 'BRANCH_CREATE_FAILED'}
& $git -C $rd add --sparse -f -- $folder
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
$staged=@(& $git -C $rd diff --cached --name-only)
if($staged.Count -ne $names.Count){$staged;throw 'STAGED_COUNT_MISMATCH'}
& $git -C $rd commit -m 'Publish GA112 generator field origin and resource trace'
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
$methods=@(Import-Csv -LiteralPath (Join-Path $out '00_methods.csv')|Where-Object{$_.focus_method -eq 'true'})
$writes=@(Import-Csv -LiteralPath (Join-Path $out '02_rcx_field_writes.csv'))
$props=@(Import-Csv -LiteralPath (Join-Path $out '05_property_cell_xrefs.csv'))
$resource=@(Import-Csv -LiteralPath (Join-Path $out '07_resource_field_access.csv'))
$xrefs=@(Import-Csv -LiteralPath (Join-Path $out '04_direct_xrefs.csv'))
$indirect=@(Import-Csv -LiteralPath (Join-Path $out '06_indirect_dispatch.csv'))
$clip=@('ANIIMO GA112 - RECORTE PARA ANALISE','BRANCH='+$pubBranch,'COMMIT='+$local,'HASH_MATCH=True','READBACK='+$readback,
 'REPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder,'','===== SUMMARY =====')
$clip+=$scanSummary
$clip+=@('SOURCE_COMMIT='+$sourceCommit,'REPORT_FILES='+$readback,'READ_ONLY=True',
 'GAMEASSEMBLY_SHA256='+$dsha,'METADATA_SHA256='+$msha,
 '','===== FOCUS METHODS 19530-19541 =====')
$clip+=($methods|Format-Table method_index,owner_rva,owner_size -AutoSize|Out-String -Width 120).Trim()
$clip+=('===== RCX FIELD WRITES =====')
$clip+=($writes|Format-Table function_rva,methods,site_rva,field_offset,instruction -AutoSize|Out-String -Width 190).Trim()
$clip+=('===== RESOURCE FIELD ACCESS =====')
$clip+=($resource|Where-Object{$_.access -in @('W','RW') -or $_.instruction -match '\+ 0x30'}|Format-Table function_rva,methods,site_rva,base_register,access,instruction -AutoSize|Out-String -Width 190).Trim()
$clip+=('===== PROPERTY CELL XREFS =====')
$clip+=($props|Format-Table function_rva,site_rva,cell_rva,property_name -AutoSize|Out-String -Width 150).Trim()
$clip+=('===== INDIRECT DISPATCH =====')
$clip+=($indirect|Format-Table function_rva,site_rva,kind,instruction -AutoSize|Out-String -Width 150).Trim()
$clipText=$clip -join [Environment]::NewLine
if($clipText.Length -gt 16000){$clipText=$clipText.Substring(0,16000)+[Environment]::NewLine+'[RECORTE; RELATORIOS COMPLETOS NO GITHUB]'}
$ok=$false
try{Set-Clipboard -Value $clipText;$v=Get-Clipboard -Raw;if($v.TrimEnd() -eq $clipText.TrimEnd()){$ok=$true}}catch{}
if(!$ok){try{$clipText|& "$env:SystemRoot\System32\clip.exe";$v=Get-Clipboard -Raw;if($v.TrimEnd() -eq $clipText.TrimEnd()){$ok=$true}}catch{}}
Write-Host ('SOURCE_COMMIT='+$sourceCommit)
Write-Host ('BRANCH='+$pubBranch);Write-Host ('COMMIT='+$local);Write-Host 'HASH_MATCH=True'
Write-Host ('READBACK='+$readback);Write-Host ('REPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder)
Write-Host 'READ_ONLY=True';Write-Host ('CLIPBOARD_VERIFY='+$ok.ToString().ToUpperInvariant());Write-Host 'GA112C_COMPLETE=True'
if(!$ok){throw 'CLIPBOARD_VERIFY_FAILED'}
