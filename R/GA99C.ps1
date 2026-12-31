$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$root='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$dll=Join-Path $root 'GameAssembly.dll'
$meta=Join-Path $root 'Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat'
$dsha='2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936'
$msha='a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$src='ga99-mode-budget-constructors'
$ga90='R/O90C_261231_135318'
$ga98='R/O98C_261231_174159'
$ga90Commit='4493490508d45c5ab6223a41e8d107d92a1930c0'
$ga98Commit='c11008ea7a3c6d983ce591c0394437eecf1c3d59'
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('G99_'+$tag)
$rd=Join-Path $work 'R';$out=Join-Path $work 'OUT'
$py=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
$git=(Get-Command git.exe -ErrorAction Stop).Source
if(!(Test-Path $dll -PathType Leaf) -or !(Test-Path $meta -PathType Leaf) -or !(Test-Path $py -PathType Leaf)){throw 'INPUT_MISSING'}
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
 & $git -C $rd sparse-checkout set --no-cone '/R/GA90.py' '/R/GA99.py'
 if($LASTEXITCODE -ne 0){$sparse=$false}
}
if(!$sparse){try{& $git -C $rd sparse-checkout disable 2>$null|Out-Null}catch{}}
& $git -C $rd checkout -f $src
if($LASTEXITCODE -ne 0){throw 'CHECKOUT_FAILED'}
& $git -C $rd fetch --quiet --depth=1 origin $src
if($LASTEXITCODE -ne 0){throw 'SOURCE_REFRESH_FAILED'}
& $git -C $rd reset --hard FETCH_HEAD
if($LASTEXITCODE -ne 0){throw 'SOURCE_RESET_FAILED'}
$sourceCommit=(& $git -C $rd rev-parse HEAD).Trim()
$sourceBlob=(& $git -C $rd rev-parse 'HEAD:R/GA99.py').Trim()
if($sourceBlob -ne 'bd7b68a9fe697c96d87a10f92ddba82fc776a1be'){throw ('GA99_SOURCE_BLOB_MISMATCH='+$sourceBlob)}
$scan=Join-Path $rd 'R\GA99.py';$ga=Join-Path $rd 'R\GA90.py'
$inputRoot=Join-Path $work 'INPUT'
$ga90dir=Join-Path $inputRoot 'O90C_261231_135318'
$ga98dir=Join-Path $inputRoot 'O98C_261231_174159'
New-Item -ItemType Directory -Force -Path $ga90dir,$ga98dir|Out-Null
$w=Join-Path $ga90dir '03_field_writes.csv'
$c=Join-Path $ga90dir '02_field_clusters.csv'
$win=Join-Path $ga90dir '08_ptr_windows.csv'
$p98=Join-Path $ga98dir '01_writer_candidates.csv'
$downloads=@(
 @{url='https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research/'+$ga90Commit+'/R/O90C_261231_135318/03_field_writes.csv';path=$w;blob='38b0ba33396431e85dda9b8dfd7324a9037dd67d'},
 @{url='https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research/'+$ga90Commit+'/R/O90C_261231_135318/02_field_clusters.csv';path=$c;blob='12b7949a87e635a88aefa31dd6b43fcf245dddbf'},
 @{url='https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research/'+$ga90Commit+'/R/O90C_261231_135318/08_ptr_windows.csv';path=$win;blob='a8290344d454692ebb71e6140aea42e7962b59a6'},
 @{url='https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research/'+$ga98Commit+'/R/O98C_261231_174159/01_writer_candidates.csv';path=$p98;blob='0c77e6289c221a11ea78117c9e45452978a00843'}
)
$verified=0
foreach($d in $downloads){
 Invoke-WebRequest -UseBasicParsing -Uri $d.url -OutFile $d.path
 $actual=(& $git -C $rd hash-object $d.path).Trim()
 if($actual -ne $d.blob){throw ('INPUT_BLOB_MISMATCH='+$d.path+' EXPECTED='+$d.blob+' ACTUAL='+$actual)}
 $verified++
}
foreach($q in @($scan,$ga,$w,$c,$win,$p98)){if(!(Test-Path -LiteralPath $q -PathType Leaf)){throw ('SOURCE_FILE_MISSING='+$q)}}
Write-Host ('GA90_INPUT_COMMIT='+$ga90Commit)
Write-Host ('GA98_INPUT_COMMIT='+$ga98Commit)
Write-Host ('INPUT_BLOBS_VERIFIED='+$verified)
$diskBlob=(& $git -C $rd hash-object $scan).Trim()
if($diskBlob -ne $sourceBlob){throw ('GA99_DISK_BLOB_MISMATCH='+$diskBlob)}
Write-Host ('SOURCE_COMMIT='+$sourceCommit)
Write-Host ('GA99_SOURCE_BLOB='+$sourceBlob)
& $py -B -c "import ast,sys,capstone;ast.parse(open(sys.argv[1],encoding='utf-8').read());print('PY_SYNTAX=True CAPSTONE='+capstone.__version__)" $scan
if($LASTEXITCODE -ne 0){throw 'PYTHON_SYNTAX_OR_DEPENDENCY'}
& $py -B $scan --dll $dll --meta $meta --prior-writes $w --prior-clusters $c --prior-windows $win --prior-ga98 (Split-Path -Parent $p98) --out $out
if($LASTEXITCODE -ne 0){throw 'GA99_SCAN_FAILED'}
if((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant() -ne $dsha){throw 'DLL_CHANGED_DURING_SCAN'}
if((Get-FileHash -LiteralPath $meta -Algorithm SHA256).Hash.ToLowerInvariant() -ne $msha){throw 'META_CHANGED_DURING_SCAN'}
$names=@('00.txt','01_candidate_field_writes.csv','02_candidate_field_access.csv','03_narrow_direct_callers.csv','04_static_pointer_windows.csv','05_method_indices.csv','06_focus_disasm.txt','07_candidate_store_contexts.txt','08_ga98_candidate_comparison.csv','09_notes.txt')
$files=@(Get-ChildItem -LiteralPath $out -File)
if($files.Count -ne $names.Count){throw ('REPORT_COUNT='+$files.Count)}
foreach($n in $names){if(!(Test-Path -LiteralPath (Join-Path $out $n) -PathType Leaf)){throw ('REPORT_MISSING='+$n)}}
if(@($files|Where-Object{$_.Length -gt 100000000}).Count){throw 'FILE_OVER_100MB'}
$folder='R/O99C_'+$tag;$dest=Join-Path $rd ($folder -replace '/','\')
New-Item -ItemType Directory -Force -Path $dest|Out-Null
foreach($n in $names){Copy-Item -LiteralPath (Join-Path $out $n) -Destination (Join-Path $dest $n)}
& $git -C $rd config core.longpaths true
& $git -C $rd config user.name 'voidboys322-debug'
& $git -C $rd config user.email 'voidboys322@gmail.com'
$branch='ga99c-'+$tag
& $git -C $rd switch -c $branch
if($LASTEXITCODE -ne 0){throw 'BRANCH_CREATE_FAILED'}
& $git -C $rd add --sparse -f -- $folder
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
$staged=@(& $git -C $rd diff --cached --name-only)
if($staged.Count -ne $names.Count){$staged;throw 'STAGED_COUNT_MISMATCH'}
& $git -C $rd commit -m 'Publish GA99 generation mode and budget constructor lineage'
if($LASTEXITCODE -ne 0){throw 'COMMIT_FAILED'}
$local=(& $git -C $rd rev-parse HEAD).Trim()
if(@(& $git -C $rd status --porcelain).Count){& $git -C $rd status --short;throw 'WORKTREE_DIRTY'}
for($i=1;$i -le 3;$i++){
 & $git -C $rd -c http.version=HTTP/1.1 -c http.postBuffer=524288000 push origin ('HEAD:refs/heads/'+$branch)
 if($LASTEXITCODE -eq 0){break};if($i -eq 3){throw 'PUSH_FAILED'}
}
& $git -C $rd fetch --quiet --depth=1 origin $branch
if($LASTEXITCODE -ne 0){throw 'FETCH_FAILED'}
$remote=(& $git -C $rd rev-parse FETCH_HEAD).Trim()
if($remote -ne $local){throw 'HASH_MISMATCH'}
$readback=0
foreach($n in $names){
 $path=$folder+'/'+$n;$lh=(& $git -C $rd rev-parse ('HEAD:'+ $path)).Trim();$rh=(& $git -C $rd rev-parse ('FETCH_HEAD:'+ $path)).Trim()
 if(!$lh -or !$rh -or $lh -ne $rh){throw ('READBACK_MISMATCH='+$n)};$readback++
}
if(@(& $git -C $rd status --porcelain).Count){throw 'WORKTREE_FINAL_DIRTY'}
$summary=Get-Content -LiteralPath (Join-Path $out '00.txt') -Raw
$writes=@(Import-Csv -LiteralPath (Join-Path $out '01_candidate_field_writes.csv'))
$calls=@(Import-Csv -LiteralPath (Join-Path $out '03_narrow_direct_callers.csv'))
$clip=@('ANIIMO GA99 - RECORTE PARA ANALISE','BRANCH='+$branch,'COMMIT='+$local,'HASH_MATCH=True','READBACK='+$readback,
 'REPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder,'','===== SUMMARY =====',$summary.Trim(),
 '','===== CANDIDATE FIELD WRITES =====')
$clip+=($writes|Format-Table -AutoSize|Out-String -Width 220).Trim()
$clip+=('===== NARROW DIRECT CALLERS =====')
$clip+=($calls|Format-Table -AutoSize|Out-String -Width 180).Trim()
$clipText=$clip -join [Environment]::NewLine
if($clipText.Length -gt 18000){$clipText=$clipText.Substring(0,18000)+[Environment]::NewLine+'[RECORTE; ARQUIVOS COMPLETOS NO GITHUB]'}
$ok=$false
try{Set-Clipboard -Value $clipText;$v=Get-Clipboard -Raw;if($v.TrimEnd() -eq $clipText.TrimEnd()){$ok=$true}}catch{}
if(!$ok){try{$clipText|& "$env:SystemRoot\System32\clip.exe";$v=Get-Clipboard -Raw;if($v.TrimEnd() -eq $clipText.TrimEnd()){$ok=$true}}catch{}}
Write-Host ('SOURCE_COMMIT='+$sourceCommit)
Write-Host ('BRANCH='+$branch);Write-Host ('COMMIT='+$local);Write-Host 'HASH_MATCH=True'
Write-Host ('READBACK='+$readback);Write-Host ('REPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$folder)
Write-Host 'READ_ONLY=True';Write-Host ('CLIPBOARD_VERIFY='+$ok.ToString().ToUpperInvariant());Write-Host 'GA99C_COMPLETE=True'
if(!$ok){throw 'CLIPBOARD_VERIFY_FAILED'}
