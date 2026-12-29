$ErrorActionPreference='Stop'
$GameRoot='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$BundleRoot=Join-Path $GameRoot 'Aniimo_Data\StreamingAssets\cvs\res\uab\win\DefaultPackage'
$RepoUrl='https://github.com/voidboys322-debug/Aniimo-Research.git'
$SourceBranch='aniimo-country-vegetation-link-audit-20261229'
$RawBase='https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research/' + $SourceBranch
$FolderRel='ResearchReports/ANIIMO_COUNTRY_VEGETATION_LINK_AUDIT_20261229'
$Work=Join-Path $env:TEMP 'ANIIMO_COUNTRY_VEGETATION_LINK_AUDIT_20261229'
New-Item -ItemType Directory -Force -Path $Work | Out-Null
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
$Reusable=@(Get-ChildItem -LiteralPath $Work -Directory -Filter 'OUTPUT_*' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Where-Object {
    $candidate=$_.FullName
    $ok=$true
    foreach($name in $ExpectedNames){if(!(Test-Path -LiteralPath (Join-Path $candidate $name) -PathType Leaf)){$ok=$false;break}}
    if($ok){
        $candidateFiles=@(Get-ChildItem -LiteralPath $candidate -File)
        $tooBig=@($candidateFiles|Where-Object {$_.Length -gt 100000000})
        $ok=($candidateFiles.Count -eq $ExpectedNames.Count -and $tooBig.Count -eq 0)
    }
    $ok
})
$ReuseScan=($Reusable.Count -gt 0)
if($ReuseScan){
    $Out=$Reusable[0].FullName
    $RunTag=(Split-Path $Out -Leaf).Substring(7)
}else{
    $RunTag=Get-Date -Format 'yyyyMMdd_HHmmss_fff'
    $Out=Join-Path $Work ('OUTPUT_'+$RunTag)
}
$Script=Join-Path $Work 'inspect_country_vegetation_links.py'
$GitExe=(Get-Command git.exe -ErrorAction Stop).Source
$GitWork=Join-Path $env:TEMP ('ANIIMO_COUNTRY_VEGETATION_LINK_REPO_'+$RunTag)
$RepoOut=Join-Path $GitWork ($FolderRel.Replace('/','\')+'\RESULTS_'+$RunTag)
$RunLog=Join-Path $Work ('RUN_PUBLISH_'+$RunTag+'.txt')
function Log([string]$s){Add-Content -LiteralPath $RunLog -Value $s -Encoding UTF8;Write-Host $s}
function Invoke-Git([string[]]$Arguments,[string]$Failure){
    & $GitExe @Arguments
    if($LASTEXITCODE -ne 0){throw $Failure}
}
function Norm([string]$p){$s=[IO.File]::ReadAllText($p);return $s.Replace(([string][char]13+[string][char]10),[string][char]10).Replace([string][char]13,[string][char]10)}
Log ('DATE='+(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Log 'MODE=READ_ONLY_FOCUSED_COUNTRY_VEGETATION_AUDIT'
Log 'GAME_FILES_MODIFIED=FALSE'
Log 'GAME_PROCESS_ACCESSED=FALSE'
Log 'FULL_14336_BUNDLE_SCAN=FALSE'
Log ('GAME_ROOT='+$GameRoot)
Log ('BUNDLE_ROOT='+$BundleRoot)
Log ('OUTPUT='+$Out)
if(!$ReuseScan){
    if(!(Test-Path -LiteralPath $BundleRoot -PathType Container)){throw 'BUNDLE_ROOT_NOT_FOUND'}
    if(Get-Process -Name Aniimo -ErrorAction SilentlyContinue){throw 'CLOSE_ANIIMO_BEFORE_AUDIT'}
    $Python=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
    if(!(Test-Path -LiteralPath $Python)){throw 'PYTHON311_NOT_FOUND'}
    & $Python -c "import UnityPy; print(UnityPy.__version__)"
    if($LASTEXITCODE -ne 0){throw 'UNITYPY_IMPORT_FAILED'}
}
if($ReuseScan){
    Log 'REUSING_EXISTING_SCAN_OUTPUT=TRUE'
    Log ('REUSED_OUTPUT='+$Out)
}else{
    [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
    $Downloaded=$false
    for($i=1;$i -le 5;$i++){
        try{
            Invoke-WebRequest -UseBasicParsing -Uri ($RawBase+'/'+$FolderRel+'/inspect_country_vegetation_links.py') -OutFile $Script
            if((Test-Path $Script) -and (Get-Item $Script).Length -gt 5000){$Downloaded=$true;break}
        }catch{
            if($i -eq 5){throw}
            Start-Sleep -Seconds (3*$i)
        }
    }
    if(!$Downloaded){throw 'PYTHON_AUDITOR_DOWNLOAD_FAILED'}
    & $Python $Script --root $BundleRoot --game-root $GameRoot --out $Out
    $ScanExit=$LASTEXITCODE
    Log ('SCANNER_EXIT_CODE='+$ScanExit)
    if($ScanExit -ne 0){throw ('SCANNER_FAILED='+$ScanExit)}
}
$Files=@(Get-ChildItem -LiteralPath $Out -File -Recurse)
$TooLarge=@($Files|Where-Object {$_.Length -gt 100000000})
if($TooLarge.Count){throw 'OUTPUT_FILE_OVER_100MB'}
if($Files.Count -lt 8){throw 'EXPECTED_OUTPUT_FILES_MISSING'}
$Report=Get-Content -LiteralPath (Join-Path $Out '00_REPORT.txt')
foreach($line in $Report){Log $line}
Log ('OUTPUT_FILES='+$Files.Count)
Log ('OUTPUT_TOTAL_MB='+[math]::Round((($Files|Measure-Object Length -Sum).Sum/1MB),2))
Invoke-Git @('clone','--depth','1','--filter=blob:none','--sparse','--single-branch','--branch',$SourceBranch,$RepoUrl,$GitWork) 'GIT_CLONE_FAILED'
Invoke-Git @('-C',$GitWork,'config','core.longpaths','true') 'GIT_LONGPATHS_FAILED'
Invoke-Git @('-C',$GitWork,'sparse-checkout','set','--cone',$FolderRel) 'SPARSE_CHECKOUT_FAILED'
Invoke-Git @('-C',$GitWork,'config','user.name','voidboys322-debug') 'GIT_NAME_FAILED'
Invoke-Git @('-C',$GitWork,'config','user.email','voidboys322@gmail.com') 'GIT_EMAIL_FAILED'
New-Item -ItemType Directory -Force -Path $RepoOut | Out-Null
foreach($f in $Files){Copy-Item -LiteralPath $f.FullName -Destination $RepoOut -Force}
$RepoFiles=@(Get-ChildItem -LiteralPath $RepoOut -File)
if($RepoFiles.Count -ne $Files.Count){throw 'COPIED_FILE_COUNT_MISMATCH'}
Invoke-Git @('-C',$GitWork,'add',$FolderRel) 'GIT_ADD_FAILED'
& $GitExe -C $GitWork commit -m 'Publish focused Country of Time vegetation link audit'
if($LASTEXITCODE -ne 0){throw 'GIT_COMMIT_FAILED'}
$Local=(& $GitExe -C $GitWork rev-parse HEAD).Trim()
$Dirty=@(& $GitExe -C $GitWork status --porcelain)
if($Dirty.Count -ne 0){throw 'GIT_WORKTREE_DIRTY'}
& $GitExe -C $GitWork push origin ('HEAD:refs/heads/aniimo-country-vegetation-link-run-'+$RunTag)
if($LASTEXITCODE -ne 0){throw 'GIT_PUSH_FAILED'}
$RemoteLine=& $GitExe -C $GitWork ls-remote origin ('refs/heads/aniimo-country-vegetation-link-run-'+$RunTag)
if($LASTEXITCODE -ne 0){throw 'GIT_LS_REMOTE_FAILED'}
$Remote=($RemoteLine -split '\s+')[0]
Log ('PUBLISH_BRANCH=aniimo-country-vegetation-link-run-'+$RunTag)
Log ('LOCAL_COMMIT='+$Local)
Log ('REMOTE_COMMIT='+$Remote)
Log ('HASH_MATCH='+($Local -eq $Remote))
if($Local -ne $Remote){throw 'REMOTE_HASH_MISMATCH'}
$Readback=Join-Path $Work ('READBACK_'+$RunTag)
New-Item -ItemType Directory -Force -Path $Readback | Out-Null
$Verified=0
foreach($f in $Files){
    $dst=Join-Path $Readback $f.Name
    $url='https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research/'+$Local+'/'+$FolderRel+'/RESULTS_'+$RunTag+'/'+$f.Name
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $dst
    if((Norm $f.FullName) -cne (Norm $dst)){throw ('READBACK_MISMATCH='+$f.Name)}
    $Verified++
}
Log ('READBACK_FILES_VERIFIED='+$Verified)
Log ('READBACK_COMPLETE='+($Verified -eq $Files.Count))
if($Verified -ne $Files.Count){throw 'READBACK_INCOMPLETE'}
Log ('REPORT_URL=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$Local+'/'+$FolderRel+'/RESULTS_'+$RunTag)
Log 'COUNTRY_VEGETATION_LINK_AUDIT=COMPLETE'
Log 'GAME_FILES_MODIFIED=FALSE'
Log 'PUBLISH_COMPLETE=TRUE'
try{Get-Content -LiteralPath $RunLog|Set-Clipboard}catch{try{Get-Content -LiteralPath $RunLog|& clip.exe}catch{}}
