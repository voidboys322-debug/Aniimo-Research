$ErrorActionPreference='Stop'
$repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$git=(Get-Command git.exe -ErrorAction Stop).Source
$tag=Get-Date -Format 'yyMMdd_HHmmss'
$work=Join-Path $env:TEMP ('BAS_'+$tag)
$dest=Join-Path $work 'PUB'
$srcRoot=Join-Path $work 'SRC'
New-Item -ItemType Directory -Force -Path $work,$srcRoot | Out-Null
$defs=@(
 @{Name='GA59';Branch='ga59c-261230_100341';Commit='cd138a2296ba5be78e7d7d88ad53f536d63714ef';Folder='R/O59C_261230_100341'},
 @{Name='GA60';Branch='ga60c-261230_102344';Commit='0799a6d287998b9f191161b8416fe7d320698e5d';Folder='R/O60C_261230_102344'},
 @{Name='GA61';Branch='ga61c-261230_131231';Commit='2e1132db6a9e8f0f6eb1fef10ff67151cc78500e';Folder='R/O61C_261230_131231'}
)
& $git clone --depth 1 --filter=blob:none --sparse --single-branch --branch 'ga66-callback-evidence-filter' $repo $dest
if($LASTEXITCODE -ne 0){throw 'DEST_CLONE_FAILED'}
& $git -C $dest config core.longpaths true
$bundleRel='R/BASE_'+$tag
$bundle=Join-Path $dest ($bundleRel -replace '/','\')
New-Item -ItemType Directory -Force -Path $bundle | Out-Null
$manifest=New-Object 'System.Collections.Generic.List[object]'
$index=New-Object 'System.Collections.Generic.List[string]'
$index.Add('ANIIMO - BASELINE HISTORICO GA59-GA61')
$index.Add('Criado em '+(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
$index.Add('Fonte: branches e commits originais do Aniimo-Research.')
$index.Add('Este pacote apenas consolida relatórios já publicados; não contém GameAssembly, metadata, arquivos UAB nem dados de memória do processo.')
$index.Add('')
foreach($def in $defs){
 $sd=Join-Path $srcRoot $def.Name
 & $git clone --depth 1 --filter=blob:none --sparse --single-branch --branch $def.Branch $repo $sd
 if($LASTEXITCODE -ne 0){throw ('SOURCE_CLONE_FAILED='+$def.Name)}
 $got=(& $git -C $sd rev-parse HEAD).Trim()
 if($got -ne $def.Commit){throw ('SOURCE_COMMIT_MISMATCH='+$def.Name+';'+$got)}
 & $git -C $sd config core.longpaths true
 $pattern='/'+$def.Folder+'/*'
 & $git -C $sd sparse-checkout set --no-cone $pattern
 if($LASTEXITCODE -ne 0){throw ('SOURCE_SPARSE_FAILED='+$def.Name)}
 $srcFolder=Join-Path $sd ($def.Folder -replace '/','\')
 if(!(Test-Path -LiteralPath $srcFolder -PathType Container)){throw ('SOURCE_REPORT_FOLDER_MISSING='+$def.Name)}
 $dstFolder=Join-Path $bundle $def.Name
 New-Item -ItemType Directory -Force -Path $dstFolder | Out-Null
 $sourceFiles=@(Get-ChildItem -LiteralPath $srcFolder -File -Recurse)
 if($sourceFiles.Count -lt 10){throw ('SOURCE_REPORT_INCOMPLETE='+$def.Name)}
 foreach($sf in $sourceFiles){
  if($sf.Length -gt 100000000){throw ('SOURCE_FILE_OVER_100MB='+$sf.Name)}
  $to=Join-Path $dstFolder $sf.Name
  Copy-Item -LiteralPath $sf.FullName -Destination $to
  $h=(Get-FileHash -LiteralPath $to -Algorithm SHA256).Hash.ToLowerInvariant()
  $manifest.Add([pscustomobject]@{group=$def.Name;source_branch=$def.Branch;source_commit=$def.Commit;source_path=($def.Folder+'/'+$sf.Name);file=$sf.Name;bytes=$sf.Length;sha256=$h})
 }
 $summary=Get-Content -LiteralPath (Join-Path $dstFolder '00.txt') -Raw
 $index.Add('===== '+$def.Name+' =====')
 $index.Add('BRANCH='+$def.Branch)
 $index.Add('COMMIT='+$def.Commit)
 $index.Add('FILES='+$sourceFiles.Count)
 $index.Add($summary.Trim())
 $index.Add('')
 Write-Host ($def.Name+'_FILES='+$sourceFiles.Count)
}
$index.Add('===== LEITURA CONSOLIDADA =====')
$index.Add('GA59-GA61 usam o mesmo GameAssembly SHA256 2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936 e metadata SHA256 a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5.')
$index.Add('A trilha confirmada tem getter XRenderVegetationDensity em RVA 0x2201400, helper escritor candidato em 0x25E52D0 e produtor da grade em 0x1EECCD0.')
$index.Add('O produtor 0x1EECCD0 lê singleton+0x190 e multiplica a entrada da grade. O helper 0x25E52D0 grava singleton+0x190 após chamar um callback carregado de objeto+0x100 com contexto em objeto+0x108.')
$index.Add('Os relatórios GA60/GA61 registram 361 chamadas ao getter, 260 funções chamadoras, zero chamadas diretas ao writer, zero xrefs RIP-relative para os três slots de ponteiro e três hits em tabelas de ponteiros.')
$index.Add('Os campos +0x1F0/+0x1F4/+0x1F8 são escalas separadas. +0x1C4 é enum de modo distinto. Não tratar esses campos como densidade global.')
$index.Add('O vínculo final com a grama estática visível ainda não foi provado. GA62/GA63/GA64/GA65 tiveram falhas de scanner ou excesso de falsos candidatos; não existem relatórios completos dessas execuções nesta consolidação.')
$index.Add('Próximo passo: usar os relatórios e disassemblies GA59-GA61 como baseline para interpretar o GA66; validar separadamente callbacks genéricos e callbacks relacionados à densidade.')
$index.Add('A investigação foi somente leitura; não editar os arquivos originais do jogo/UAB nem acessar/escrever memória do processo.')
[System.IO.File]::WriteAllLines((Join-Path $bundle '00_INDEX.txt'),$index,(New-Object System.Text.UTF8Encoding($false)))
$manifest | Export-Csv -LiteralPath (Join-Path $bundle 'MANIFEST.csv') -NoTypeInformation -Encoding UTF8
& $git -C $dest sparse-checkout set --no-cone '/R/GA66C.ps1' ('/'+$bundleRel+'/*')
if($LASTEXITCODE -ne 0){throw 'DEST_SPARSE_FAILED'}
$all=@(Get-ChildItem -LiteralPath $bundle -File -Recurse)
if($all.Count -lt 35){throw ('BUNDLE_FILE_COUNT='+$all.Count)}
$overs=@($all | Where-Object {$_.Length -gt 100000000})
if($overs.Count){throw 'BUNDLE_FILE_OVER_100MB'}
& $git -C $dest config user.name 'voidboys322-debug'
& $git -C $dest config user.email 'voidboys322@gmail.com'
& $git -C $dest add -- $bundleRel
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
& $git -C $dest commit -m 'Consolidate GA59-GA61 prior evidence'
if($LASTEXITCODE -ne 0){throw 'GIT_COMMIT_FAILED'}
$local=(& $git -C $dest rev-parse HEAD).Trim()
if(@(& $git -C $dest status --porcelain).Count){throw 'WORKTREE_DIRTY'}
$publish='aniimo-base-'+$tag
& $git -C $dest -c http.version=HTTP/1.1 -c http.postBuffer=524288000 -c core.compression=0 push origin ('HEAD:refs/heads/'+$publish)
if($LASTEXITCODE -ne 0){throw 'GIT_PUSH_FAILED'}
& $git -C $dest fetch --depth=1 origin $publish
if($LASTEXITCODE -ne 0){throw 'REMOTE_FETCH_FAILED'}
$remote=(& $git -C $dest rev-parse FETCH_HEAD).Trim()
if($local -ne $remote){throw 'COMMIT_HASH_MISMATCH'}
$verified=0
foreach($file in $all){
 $rel=$file.FullName.Substring($dest.Length+1).Replace('\','/')
 $lh=(& $git -C $dest rev-parse ('HEAD:'+$rel)).Trim()
 $rh=(& $git -C $dest rev-parse ('FETCH_HEAD:'+$rel)).Trim()
 if(!$lh -or !$rh -or $lh -ne $rh){throw ('REMOTE_BLOB_MISMATCH='+$rel)}
 $verified++
}
$reportUrl='https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$local+'/'+$bundleRel
$clip=@(
 'ANIIMO BASELINE GA59-GA61',
 'BRANCH='+$publish,
 'COMMIT='+$local,
 'HASH_MATCH=True',
 'FILES='+$all.Count,
 'READBACK='+$verified,
 'REPORT='+$reportUrl,
 'INDEX='+$reportUrl+'/00_INDEX.txt',
 'MANIFEST='+$reportUrl+'/MANIFEST.csv',
 'READ_ONLY=True',
 'GAME_FILES_INCLUDED=FALSE',
 'UAB_FILES_INCLUDED=FALSE'
) -join [Environment]::NewLine
$clipOK=$false
try{Set-Clipboard -Value $clip -ErrorAction Stop;$check=Get-Clipboard -Raw -ErrorAction Stop;if($check.TrimEnd([char]13,[char]10) -eq $clip.TrimEnd([char]13,[char]10)){$clipOK=$true}}catch{}
if(!$clipOK){try{$clip | & "$env:SystemRoot\System32\clip.exe";$check=Get-Clipboard -Raw -ErrorAction Stop;if($check.TrimEnd([char]13,[char]10) -eq $clip.TrimEnd([char]13,[char]10)){$clipOK=$true}}catch{}}
Write-Host 'ANIIMO_BASELINE_COMPLETE=True'
Write-Host ('BRANCH='+$publish)
Write-Host ('COMMIT='+$local)
Write-Host 'HASH_MATCH=True'
Write-Host ('FILES='+$all.Count)
Write-Host ('READBACK='+$verified)
Write-Host ('REPORT='+$reportUrl)
Write-Host ('CLIPBOARD_READY='+$clipOK.ToString().ToUpperInvariant())
if(!$clipOK){Write-Warning 'Clipboard copy failed; copy the REPORT and COMMIT lines above.'}
