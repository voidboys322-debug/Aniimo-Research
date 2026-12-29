$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12

$Work=Join-Path $env:TEMP 'ANIIMO_COUNTRY_VEGETATION_LINK_AUDIT_20261229'
$FolderRel='ResearchReports/ANIIMO_COUNTRY_VEGETATION_LINK_AUDIT_20261229'
$SourceBranch='aniimo-country-vegetation-link-audit-20261229'
$RepoUrl='https://github.com/voidboys322-debug/Aniimo-Research.git'
$ExpectedNames=@(
'00_REPORT.txt',
'01_COUNTRY_COMPONENT_FULL_TREES.csv',
'02_COUNTRY_STORAGE_ASSETS_FULL_TREES.csv',
'03_COUNTRY_STORAGE_POINTER_XREFS.csv',
'04_COUNTRY_VEGETATION_STRINGS.csv',
'05_ASSETBUNDLE_CONTAINER_ENTRIES.csv',
'06_SCRIPT_CLASS_COUNTS.csv',
'07_FILESYSTEM_VEGETATION_PATHS.csv',
'08_SCAN_ERRORS.csv'
)

if(!(Test-Path -LiteralPath $Work -PathType Container)){throw 'AUDIT_WORK_FOLDER_NOT_FOUND'}
$Candidates=@(Get-ChildItem -LiteralPath $Work -Directory -Filter 'OUTPUT_*' | Sort-Object LastWriteTime -Descending)
$Out=$null
foreach($candidate in $Candidates){
    $candidateFiles=@(Get-ChildItem -LiteralPath $candidate.FullName -File)
    $candidateNames=@($candidateFiles | ForEach-Object {$_.Name})
    $missing=@($ExpectedNames | Where-Object {$candidateNames -notcontains $_})
    $tooLarge=@($candidateFiles | Where-Object {$_.Length -gt 100000000})
    if($candidateFiles.Count -eq $ExpectedNames.Count -and $missing.Count -eq 0 -and $tooLarge.Count -eq 0){
        $Out=$candidate.FullName
        break
    }
}
if(!$Out){throw 'NO_COMPLETE_NINE_FILE_OUTPUT_FOLDER_FOUND'}
$RunTag=(Split-Path $Out -Leaf).Substring(7)
$Files=@(Get-ChildItem -LiteralPath $Out -File | Sort-Object Name)
if($Files.Count -ne 9){throw 'OUTPUT_FILE_COUNT_NOT_NINE'}
$TooLarge=@($Files | Where-Object {$_.Length -gt 100000000})
if($TooLarge.Count){throw 'OUTPUT_FILE_OVER_100MB'}

$GitExe=(Get-Command git.exe -ErrorAction Stop).Source
$GitWork=Join-Path $env:TEMP ('ANIIMO_COUNTRY_VEGETATION_PUBLISH_'+[guid]::NewGuid().ToString('N'))
$RepoOut=Join-Path $GitWork ($FolderRel.Replace('/','\')+'\RESULTS_'+$RunTag)
$PublishBranch='aniimo-country-vegetation-link-run-'+$RunTag
$RunLog=Join-Path $Work ('PUBLISH_RESULT_'+$RunTag+'.txt')
function Write-Log([string]$Message){
    Add-Content -LiteralPath $RunLog -Value $Message -Encoding UTF8
    Write-Host $Message
}

Write-Log ('DATE='+(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Write-Log 'MODE=PUBLISH_EXISTING_SCAN_OUTPUT_ONLY'
Write-Log 'RESCAN=FALSE'
Write-Log 'GAME_FILES_MODIFIED=FALSE'
Write-Log 'GAME_PROCESS_ACCESSED=FALSE'
Write-Log ('REUSED_OUTPUT='+$Out)
Write-Log ('OUTPUT_FILES='+$Files.Count)
Write-Log ('OUTPUT_TOTAL_MB='+[math]::Round((($Files | Measure-Object Length -Sum).Sum/1MB),2))
Write-Log ('GIT_EXECUTABLE='+$GitExe)

& $GitExe clone --depth 1 --filter=blob:none --sparse --single-branch --branch $SourceBranch $RepoUrl $GitWork
if($LASTEXITCODE -ne 0){throw 'GIT_CLONE_FAILED'}
& $GitExe -C $GitWork config core.longpaths true
if($LASTEXITCODE -ne 0){throw 'GIT_LONGPATHS_FAILED'}
& $GitExe -C $GitWork sparse-checkout set --cone $FolderRel
if($LASTEXITCODE -ne 0){throw 'GIT_SPARSE_CHECKOUT_FAILED'}
& $GitExe -C $GitWork config user.name 'voidboys322-debug'
if($LASTEXITCODE -ne 0){throw 'GIT_NAME_FAILED'}
& $GitExe -C $GitWork config user.email 'voidboys322@gmail.com'
if($LASTEXITCODE -ne 0){throw 'GIT_EMAIL_FAILED'}

New-Item -ItemType Directory -Force -Path $RepoOut | Out-Null
foreach($f in $Files){Copy-Item -LiteralPath $f.FullName -Destination $RepoOut -Force}
$RepoFiles=@(Get-ChildItem -LiteralPath $RepoOut -File)
if($RepoFiles.Count -ne 9){throw 'COPIED_FILE_COUNT_MISMATCH'}

& $GitExe -C $GitWork add -- $FolderRel
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
& $GitExe -C $GitWork commit -m 'Publish focused Country of Time vegetation link audit results'
if($LASTEXITCODE -ne 0){throw 'GIT_COMMIT_FAILED'}
$Local=(& $GitExe -C $GitWork rev-parse HEAD).Trim()
if($LASTEXITCODE -ne 0 -or !$Local){throw 'LOCAL_COMMIT_HASH_FAILED'}
$Dirty=@(& $GitExe -C $GitWork status --porcelain)
if($LASTEXITCODE -ne 0){throw 'GIT_STATUS_FAILED'}
if($Dirty.Count -ne 0){throw 'GIT_WORKTREE_DIRTY'}

& $GitExe -C $GitWork push origin ('HEAD:refs/heads/'+$PublishBranch)
if($LASTEXITCODE -ne 0){throw 'GIT_PUSH_FAILED'}
$RemoteLine=@(& $GitExe -C $GitWork ls-remote origin ('refs/heads/'+$PublishBranch))
if($LASTEXITCODE -ne 0 -or $RemoteLine.Count -lt 1){throw 'GIT_LS_REMOTE_FAILED'}
$Remote=($RemoteLine[0] -split '\s+')[0]
Write-Log ('PUBLISH_BRANCH='+$PublishBranch)
Write-Log ('LOCAL_COMMIT='+$Local)
Write-Log ('REMOTE_COMMIT='+$Remote)
Write-Log ('HASH_MATCH='+($Local -eq $Remote))
if($Local -ne $Remote){throw 'REMOTE_HASH_MISMATCH'}

$Readback=Join-Path $Work ('READBACK_'+$RunTag)
New-Item -ItemType Directory -Force -Path $Readback | Out-Null
$Verified=0
foreach($f in $Files){
    $dst=Join-Path $Readback $f.Name
    $url='https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research/'+$Local+'/'+$FolderRel+'/RESULTS_'+$RunTag+'/'+$f.Name
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $dst
    $localHash=(Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
    $remoteHash=(Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash
    if($localHash -ne $remoteHash){throw ('READBACK_HASH_MISMATCH='+$f.Name)}
    $Verified++
}
Write-Log ('READBACK_FILES_VERIFIED='+$Verified)
Write-Log ('READBACK_COMPLETE='+($Verified -eq $Files.Count))
if($Verified -ne $Files.Count){throw 'READBACK_INCOMPLETE'}
Write-Log ('REPORT_URL=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$Local+'/'+$FolderRel+'/RESULTS_'+$RunTag)
Write-Log 'COUNTRY_VEGETATION_LINK_AUDIT=COMPLETE'
Write-Log 'PUBLISH_COMPLETE=TRUE'
try{Get-Content -LiteralPath $RunLog | Set-Clipboard}catch{try{Get-Content -LiteralPath $RunLog | & clip.exe}catch{}}
