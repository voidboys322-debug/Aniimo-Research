$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$dsha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$msha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$src='ga95-integrated-density-provenance'
$prior93='R/O93C_261231_161808/02_direct_callers.csv'
$prior94='R/O94C_261231_165107/05_static_target_refs.csv'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G95_'+$tag)
$rd=Join-Path $work 'R';$out=Join-Path $work 'OUT'
$py=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
$git=(Get-Command git.exe -ErrorAction Stop).Source
if(!(Test-Path $dll -PathType Leaf) -or !(Test-Path $meta -PathType Leaf) -or !(Test-Path $py -PathType Leaf)){throw 'INPUT_MISSING'}
if((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $dsha){throw 'GAMEASSEMBLY_HASH_CHANGED'}
if((Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $msha){throw 'METADATA_HASH_CHANGED'}
$env:PYTHONDONTWRITEBYTECODE='1';$env:PYTHONUNBUFFERED='1'
New-Item -ItemType Directory -Force -Path $work,$out|Out-Null
& $git clone --depth 1 --single-branch --branch $src $repo $rd
if($LASTEXITCODE -ne 0){throw 'CLONE_FAILED'}
$scan=Join-Path $rd 'R\GA95.py';$ga90=Join-Path $rd 'R\GA90.py'
$x93=Join-Path $rd ($prior93 -replace '/','\');$s94=Join-Path $rd ($prior94 -replace '/','\')
foreach($q in @($scan,$ga90,$x93,$s94)){if(!(Test-Path $q -PathType Leaf)){throw ('SOURCE_FILE_MISSING='+$q)}}
& $py -B -c "import ast,sys,capstone;ast.parse(open(sys.argv[1],encoding='utf-8').read());print('PY_SYNTAX=True CAPSTONE='+capstone.__version__)" $scan
if($LASTEXITCODE -ne 0){throw 'PYTHON_SYNTAX_OR_DEPENDENCY'}
& $py -B $scan --dll $dll --meta $meta --prior-xrefs $x93 --prior-static $s94 --out $out
if($LASTEXITCODE -ne 0){throw 'GA95_SCAN_FAILED'}
if((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $dsha){throw 'DLL_CHANGED_DURING_SCAN'}
if((Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $msha){throw 'META_CHANGED_DURING_SCAN'}
$names=@('00.txt','01_helper_object_fields.csv','02_value_provenance.csv','03_tainted_destination_stores.csv','04_control_flow_edges.csv','05_reused_direct_xrefs.csv','06_reused_static_refs.csv','07_method_indices.csv','08_focus_field_access.csv','09_focus_disasm.txt','10_notes.txt')
$files=@(Get-ChildItem -LiteralPath $out -File)
if($files.Count -ne $names.Count){throw ('REPORT_COUNT='+$files.Count)}
foreach($n in $names){if(!(Test-Path (Join-Path $out $n) -PathType Leaf)){throw ('REPORT_MISSING='+$n)}}
if(@($files|Where-Object{$_.Length -gt 100000000}).Count){throw 'FILE_OVER_100MB'}
$folder='R/O95C_'+$tag;$dest=Join-Path $rd ($folder -replace '/','\')
New-Item -ItemType Directory -Force -Path $dest|Out-Null
foreach($n in $names){Copy-Item -LiteralPath (Join-Path $out $n) -Destination (Join-Path $dest $n)}
& $git -C $rd config core.longpaths true
& $git -C $rd config user.name 'voidboys322-debug'
& $git -C $rd config user.email 'voidboys322@gmail.com'
$branch='ga95c-'+$tag
& $git -C $rd switch -c $branch
if($LASTEXITCODE -ne 0){throw 'BRANCH_CREATE_FAILED'}
& $git -C $rd add -f -- $folder
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
$staged=@(& $git -C $rd diff --cached --name-only)
if($staged.Count -ne $names.Count){$staged;throw 'STAGED_COUNT_MISMATCH'}
& $git -C $rd commit -m 'Publish GA95 integrated helper count provenance'
if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $rd rev-parse HEAD).Trim()
if(@(& $git -C $rd status --porcelain).Count){& $git -C $rd status --short;throw 'WORKTREE_DIRTY'}
for($i=1;$i -le 3;$i++){
 & $git -C $rd -c http.version=HTTP/1.1 -c http.postBuffer=524288000 push origin ('HEAD:refs/heads/'+$branch)
 if($LASTEXITCODE -eq 0){break}
 if($i -eq 3){throw 'PUSH_FAILED'}
}
& $git -C $rd fetch --quiet --depth=1 origin $branch
if($LASTEXITCODE -ne 0){throw 'FETCH_FAILED'}
$remote=(& $git -C $rd rev-parse FETCH_HEAD).Trim()
if($remote -ne $local){throw 'HASH_MISMATCH'}
$readback=0
foreach($n in $names){
 $path=$folder+'/'+$n;$lh=(& $git -C $rd rev-parse ('HEAD:'+ $path)).Trim();$rh=(& $git -C $rd rev-parse ('FETCH_HEAD:'+ $path)).Trim()
 if(!$lh -or !$rh -or $lh -ne $rh){throw ('READBACK_MISMATCH='+$n)}
 $readback++
}
if(@(& $git -C $rd status --porcelain).Count){throw 'WORKTREE_FINAL_DIRTY'}
$summary=Get-Content -LiteralPath (Join-Path $out '00.txt') -Raw
$flow=@(Import-Csv -LiteralPath (Join-Path $out '02_value_provenance.csv'))
$edges=@(Import-Csv -LiteralPath (Join-Path $out '04_control_flow_edges.csv')|Where-Object{$_.target_rva -in @('0x17a9120','0x17a93a0')})
$clip=@('ANIIMO GA95 - RECORTE PARA ANALISE','BRANCH='+$branch,'COMMIT='+$local,'HASH_MATCH=True','READBACK='+$readback,
 'REPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder,'','===== SUMMARY =====',$summary.Trim(),'','===== VALUE PROVENANCE =====')
$clip+=($flow|Where-Object{$_.kind -in @('tainted_call_argument','tainted_store')}|Select-Object -First 50 function_rva,site_rva,kind,source,destination,target,detail|Format-Table -Wrap -AutoSize|Out-String -Width 240).Trim()
$clip+=('===== GROWDENSITY EDGES =====')
$clip+=($edges|Select-Object caller_rva,site_rva,edge_type,target_rva,target_role|Format-Table -AutoSize|Out-String -Width 180).Trim()
$clipText=$clip -join [Environment]::NewLine
if($clipText.Length -gt 18000){$clipText=$clipText.Substring(0,18000)+[Environment]::NewLine+'[RECORTE; ARQUIVOS COMPLETOS NO GITHUB]'}
$ok=$false
try{Set-Clipboard -Value $clipText;$c=Get-Clipboard -Raw;if($c.TrimEnd() -eq $clipText.TrimEnd()){$ok=$true}}catch{}
if(!$ok){try{$clipText|& "$env:SystemRoot\System32\clip.exe";$c=Get-Clipboard -Raw;if($c.TrimEnd() -eq $clipText.TrimEnd()){$ok=$true}}catch{}}
Write-Host ('BRANCH='+$branch);Write-Host ('COMMIT='+$local);Write-Host 'HASH_MATCH=True'
Write-Host ('READBACK='+$readback);Write-Host ('REPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder)
Write-Host 'READ_ONLY=True';Write-Host ('CLIPBOARD_VERIFY='+$ok.ToString().ToUpperInvariant());Write-Host 'GA95C_COMPLETE=True'
if(!$ok){throw 'CLIPBOARD_VERIFY_FAILED'}
