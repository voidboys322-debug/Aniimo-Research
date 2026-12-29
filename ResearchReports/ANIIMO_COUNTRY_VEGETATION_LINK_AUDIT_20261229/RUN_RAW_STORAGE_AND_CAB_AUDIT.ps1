$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$GameRoot='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$BundleRoot=Join-Path $GameRoot 'Aniimo_Data\StreamingAssets\cvs\res\uab\win\DefaultPackage'
$Work=Join-Path $env:TEMP 'ANIIMO_COUNTRY_VEGETATION_LINK_AUDIT_20261229'
$FolderRel='ResearchReports/ANIIMO_COUNTRY_VEGETATION_LINK_AUDIT_20261229'
$SourceBranch='aniimo-country-vegetation-link-audit-20261229'
$RawBase='https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research'
$RepoUrl='https://github.com/voidboys322-debug/Aniimo-Research.git'
$GitExe=(Get-Command git.exe -ErrorAction Stop).Source
$Python=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
$RunTag=Get-Date -Format 'yyyyMMdd_HHmmss_fff'
$Out=Join-Path $Work ('OUTPUT_STORAGE_CAB_'+$RunTag)
$Scanner=Join-Path $Work 'extract_raw_storage_and_reference_list.py'
$GitWork=Join-Path $env:TEMP ('ANIIMO_COUNTRY_STORAGE_CAB_REPO_'+$RunTag)
$RepoOut=Join-Path $GitWork ($FolderRel.Replace('/','\')+'\RESULTS_STORAGE_CAB_'+$RunTag)
$RunLog=Join-Path $Work ('RUN_STORAGE_CAB_'+$RunTag+'.txt')
function Log([string]$s){Add-Content -LiteralPath $RunLog -Value $s -Encoding UTF8;Write-Host $s}
New-Item -ItemType Directory -Force -Path $Work | Out-Null
Log ('DATE='+(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Log 'MODE=READ_ONLY_STORAGE_PAYLOAD_AND_REFERENCE_LIST_CAB_AUDIT'
Log 'GAME_FILES_MODIFIED=FALSE'
Log 'GAME_PROCESS_ACCESSED=FALSE'
if(!(Test-Path -LiteralPath $BundleRoot -PathType Container)){throw 'BUNDLE_ROOT_NOT_FOUND'}
if(Get-Process -Name Aniimo -ErrorAction SilentlyContinue){throw 'CLOSE_ANIIMO_BEFORE_AUDIT'}
if(!(Test-Path -LiteralPath $Python)){throw 'PYTHON311_NOT_FOUND'}
& $Python -c "import UnityPy; print(UnityPy.__version__)"
if($LASTEXITCODE -ne 0){throw 'UNITYPY_IMPORT_FAILED'}
$SourceCommit='4045dd2130123cef764387446cb491cb234ea3ab'
$ScannerUrl=$RawBase+'/'+$SourceCommit+'/'+$FolderRel+'/extract_raw_storage_and_reference_list.py'
$Downloaded=$false
for($i=1;$i -le 5;$i++){
    try{
        Invoke-WebRequest -UseBasicParsing -Uri $ScannerUrl -OutFile $Scanner
        if((Test-Path $Scanner) -and (Get-Item $Scanner).Length -gt 10000){$Downloaded=$true;break}
    }catch{
        if($i -eq 5){throw}
        Start-Sleep -Seconds (3*$i)
    }
}
if(!$Downloaded){throw 'SCANNER_DOWNLOAD_FAILED'}
New-Item -ItemType Directory -Force -Path $Out | Out-Null
& $Python $Scanner --root $BundleRoot --out $Out
$Exit=$LASTEXITCODE
Log ('SCANNER_EXIT_CODE='+$Exit)
if($Exit -ne 0){throw 'SCANNER_FAILED'}
$Files=@(Get-ChildItem -LiteralPath $Out -File | Sort-Object Name)
if($Files.Count -lt 7){throw 'EXPECTED_OUTPUTS_MISSING'}
$TooLarge=@($Files|Where-Object {$_.Length -gt 100000000})
if($TooLarge.Count){throw 'OUTPUT_OVER_100MB'}
foreach($line in Get-Content -LiteralPath (Join-Path $Out '00_REPORT.txt')){Log $line}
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
& $GitExe -C $GitWork add -- $FolderRel
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
& $GitExe -C $GitWork commit -m 'Publish storage payload and placement CAB audit'
if($LASTEXITCODE -ne 0){throw 'GIT_COMMIT_FAILED'}
$Local=(& $GitExe -C $GitWork rev-parse HEAD).Trim()
$Dirty=@(& $GitExe -C $GitWork status --porcelain)
if($LASTEXITCODE -ne 0 -or $Dirty.Count -ne 0){throw 'GIT_WORKTREE_NOT_CLEAN'}
$PublishBranch='aniimo-country-storage-cab-run-'+$RunTag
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
$Readback=Join-Path $Work ('READBACK_STORAGE_CAB_'+$RunTag)
New-Item -ItemType Directory -Force -Path $Readback | Out-Null
$Verified=0
foreach($f in $Files){
    $dst=Join-Path $Readback $f.Name
    Invoke-WebRequest -UseBasicParsing -Uri ($RawBase+'/'+$Local+'/'+$FolderRel+'/RESULTS_STORAGE_CAB_'+$RunTag+'/'+$f.Name) -OutFile $dst
    if($f.Extension -eq '.bin'){
        if((Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash){throw ('READBACK_BINARY_HASH_MISMATCH='+$f.Name)}
    }else{
        $a=[IO.File]::ReadAllText($f.FullName).Replace(([string][char]13+[string][char]10),[string][char]10).Replace([string][char]13,[string][char]10)
        $b=[IO.File]::ReadAllText($dst).Replace(([string][char]13+[string][char]10),[string][char]10).Replace([string][char]13,[string][char]10)
        if($a -cne $b){throw ('READBACK_TEXT_MISMATCH='+$f.Name)}
    }
    $Verified++
}
Log ('READBACK_FILES_VERIFIED='+$Verified)
Log ('READBACK_COMPLETE='+($Verified -eq $Files.Count))
if($Verified -ne $Files.Count){throw 'READBACK_INCOMPLETE'}
Log ('REPORT_URL=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$Local+'/'+$FolderRel+'/RESULTS_STORAGE_CAB_'+$RunTag)
Log 'STORAGE_CAB_AUDIT_COMPLETE=TRUE'
Log 'GAME_FILES_MODIFIED=FALSE'
Log 'PUBLISH_COMPLETE=TRUE'
try{Get-Content -LiteralPath $RunLog | Set-Clipboard}catch{try{Get-Content -LiteralPath $RunLog | & clip.exe}catch{}}
