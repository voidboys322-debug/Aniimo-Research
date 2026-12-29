$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$GameRoot='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$BundleRoot=Join-Path $GameRoot 'Aniimo_Data\StreamingAssets\cvs\res\uab\win\DefaultPackage'
$Work=Join-Path $env:TEMP 'ANIIMO_COUNTRY_VEGETATION_LINK_AUDIT_20261229'
$SourceBranch='aniimo-country-vegetation-link-audit-20261229'
$AuditCommit='240aa1aaabd937c19f4b3cfe7a39fb3c7a964fb0'
$FolderRel='ResearchReports/ANIIMO_COUNTRY_VEGETATION_LINK_AUDIT_20261229'
$RawBase='https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research'
$RepoUrl='https://github.com/voidboys322-debug/Aniimo-Research.git'
$GitExe=(Get-Command git.exe -ErrorAction Stop).Source
$Python=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
$ExpectedOld=@('00_REPORT.txt','01_COUNTRY_COMPONENT_FULL_TREES.csv','02_COUNTRY_STORAGE_ASSETS_FULL_TREES.csv','03_COUNTRY_STORAGE_POINTER_XREFS.csv','04_COUNTRY_VEGETATION_STRINGS.csv','05_ASSETBUNDLE_CONTAINER_ENTRIES.csv','06_SCRIPT_CLASS_COUNTS.csv','07_FILESYSTEM_VEGETATION_PATHS.csv','08_SCAN_ERRORS.csv')
$OldTag='20261229_004806_683'
$OldOut=Join-Path $Work ('OUTPUT_'+$OldTag)
$OldReadback=Join-Path $Work ('READBACK_'+$OldTag)
$RunTag=Get-Date -Format 'yyyyMMdd_HHmmss_fff'
$Out=Join-Path $Work ('OUTPUT_RAW_'+$RunTag)
$Scanner=Join-Path $Work 'audit_country_raw_vegetation_links.py'
$GitWork=Join-Path $env:TEMP ('ANIIMO_COUNTRY_RAW_VEGETATION_REPO_'+$RunTag)
$RepoOut=Join-Path $GitWork ($FolderRel.Replace('/','\')+'\RESULTS_RAW_'+$RunTag)
$RunLog=Join-Path $Work ('RUN_RAW_AUDIT_'+$RunTag+'.txt')
function Log([string]$s){Add-Content -LiteralPath $RunLog -Value $s -Encoding UTF8;Write-Host $s}
function NormText([string]$p){
    $s=[IO.File]::ReadAllText($p)
    return $s.Replace(([string][char]13+[string][char]10),[string][char]10).Replace([string][char]13,[string][char]10)
}
function Download-Retry([string]$Url,[string]$Destination){
    for($i=1;$i -le 5;$i++){
        try{
            Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Destination
            if(Test-Path -LiteralPath $Destination){return}
        }catch{
            if($i -eq 5){throw}
            Start-Sleep -Seconds (3*$i)
        }
    }
    throw 'DOWNLOAD_FAILED'
}
New-Item -ItemType Directory -Force -Path $Work | Out-Null
Log ('DATE='+(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Log 'MODE=VERIFY_PRIOR_PUBLISH_THEN_SCAN_RAW_COUNTRY_VEGETATION'
Log 'GAME_FILES_MODIFIED=FALSE'
Log 'GAME_PROCESS_ACCESSED=FALSE'
Log ('GIT_EXECUTABLE='+$GitExe)
if(!(Test-Path -LiteralPath $BundleRoot -PathType Container)){throw 'BUNDLE_ROOT_NOT_FOUND'}
if(Get-Process -Name Aniimo -ErrorAction SilentlyContinue){throw 'CLOSE_ANIIMO_BEFORE_AUDIT'}
if(!(Test-Path -LiteralPath $Python)){throw 'PYTHON311_NOT_FOUND'}
& $Python -c "import UnityPy; print(UnityPy.__version__)"
if($LASTEXITCODE -ne 0){throw 'UNITYPY_IMPORT_FAILED'}
if(!(Test-Path -LiteralPath $OldOut -PathType Container)){throw 'PRIOR_SCAN_OUTPUT_NOT_FOUND'}
foreach($n in $ExpectedOld){if(!(Test-Path -LiteralPath (Join-Path $OldOut $n) -PathType Leaf)){throw ('PRIOR_OUTPUT_MISSING='+$n)}}
New-Item -ItemType Directory -Force -Path $OldReadback | Out-Null
$OldVerified=0
foreach($n in $ExpectedOld){
    $dst=Join-Path $OldReadback $n
    Download-Retry ($RawBase+'/'+$AuditCommit+'/'+$FolderRel+'/RESULTS_'+$OldTag+'/'+$n) $dst
    if((NormText (Join-Path $OldOut $n)) -cne (NormText $dst)){throw ('NORMALIZED_READBACK_MISMATCH='+$n)}
    $OldVerified++
}
Log ('PRIOR_READBACK_NORMALIZED_VERIFIED='+$OldVerified)
if($OldVerified -ne 9){throw 'PRIOR_READBACK_INCOMPLETE'}
if(!(Test-Path -LiteralPath (Join-Path $Work 'audit_country_raw_vegetation_links.py'))){
    Download-Retry ($RawBase+'/'+$SourceBranch+'/'+$FolderRel+'/audit_country_raw_vegetation_links.py') $Scanner
}
if((Get-Item $Scanner).Length -lt 8000){throw 'SCANNER_DOWNLOAD_INVALID'}
New-Item -ItemType Directory -Force -Path $Out | Out-Null
& $Python $Scanner --root $BundleRoot --out $Out --prior-report (Join-Path $OldOut '00_REPORT.txt')
$ScanExit=$LASTEXITCODE
Log ('SCANNER_EXIT_CODE='+$ScanExit)
if($ScanExit -ne 0){throw ('SCANNER_FAILED='+$ScanExit)}
$Files=@(Get-ChildItem -LiteralPath $Out -File | Sort-Object Name)
if($Files.Count -lt 10){throw 'EXPECTED_OUTPUT_FILES_MISSING'}
$TooLarge=@($Files | Where-Object {$_.Length -gt 100000000})
if($TooLarge.Count){throw 'OUTPUT_FILE_OVER_100MB'}
$Report=Get-Content -LiteralPath (Join-Path $Out '00_REPORT.txt')
foreach($line in $Report){Log $line}
Log ('OUTPUT_FILES='+$Files.Count)
Log ('OUTPUT_TOTAL_MB='+[math]::Round((($Files|Measure-Object Length -Sum).Sum/1MB),2))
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
if($RepoFiles.Count -ne $Files.Count){throw 'COPIED_FILE_COUNT_MISMATCH'}
& $GitExe -C $GitWork add -- $FolderRel
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
& $GitExe -C $GitWork commit -m 'Publish raw Country of Time vegetation and xchunk audit'
if($LASTEXITCODE -ne 0){throw 'GIT_COMMIT_FAILED'}
$Local=(& $GitExe -C $GitWork rev-parse HEAD).Trim()
$Dirty=@(& $GitExe -C $GitWork status --porcelain)
if($LASTEXITCODE -ne 0 -or $Dirty.Count -ne 0){throw 'GIT_WORKTREE_NOT_CLEAN'}
$PublishBranch='aniimo-country-raw-vegetation-run-'+$RunTag
& $GitExe -C $GitWork push origin ('HEAD:refs/heads/'+$PublishBranch)
if($LASTEXITCODE -ne 0){throw 'GIT_PUSH_FAILED'}
$RemoteLines=@(& $GitExe -C $GitWork ls-remote origin ('refs/heads/'+$PublishBranch))
if($LASTEXITCODE -ne 0 -or $RemoteLines.Count -lt 1){throw 'GIT_LS_REMOTE_FAILED'}
$Remote=($RemoteLines[0] -split '\s+')[0]
Log ('PUBLISH_BRANCH='+$PublishBranch)
Log ('LOCAL_COMMIT='+$Local)
Log ('REMOTE_COMMIT='+$Remote)
Log ('HASH_MATCH='+($Local -eq $Remote))
if($Local -ne $Remote){throw 'REMOTE_HASH_MISMATCH'}
$Readback=Join-Path $Work ('READBACK_RAW_'+$RunTag)
New-Item -ItemType Directory -Force -Path $Readback | Out-Null
$Verified=0
foreach($f in $Files){
    $dst=Join-Path $Readback $f.Name
    Download-Retry ($RawBase+'/'+$Local+'/'+$FolderRel+'/RESULTS_RAW_'+$RunTag+'/'+$f.Name) $dst
    if($f.Extension -eq '.bin'){
        if((Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash){throw ('READBACK_BINARY_HASH_MISMATCH='+$f.Name)}
    }else{
        if((NormText $f.FullName) -cne (NormText $dst)){throw ('READBACK_NORMALIZED_TEXT_MISMATCH='+$f.Name)}
    }
    $Verified++
}
Log ('READBACK_FILES_VERIFIED='+$Verified)
Log ('READBACK_COMPLETE='+($Verified -eq $Files.Count))
if($Verified -ne $Files.Count){throw 'READBACK_INCOMPLETE'}
Log ('REPORT_URL=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$Local+'/'+$FolderRel+'/RESULTS_RAW_'+$RunTag)
Log 'RAW_COUNTRY_VEGETATION_AUDIT=COMPLETE'
Log 'GAME_FILES_MODIFIED=FALSE'
Log 'PUBLISH_COMPLETE=TRUE'
try{Get-Content -LiteralPath $RunLog | Set-Clipboard}catch{try{Get-Content -LiteralPath $RunLog | & clip.exe}catch{}}
