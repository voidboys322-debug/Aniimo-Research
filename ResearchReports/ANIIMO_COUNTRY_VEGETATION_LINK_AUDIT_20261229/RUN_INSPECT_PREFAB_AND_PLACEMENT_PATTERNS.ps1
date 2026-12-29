$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12

$GameRoot='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$BundleRoot=Join-Path $GameRoot 'Aniimo_Data\StreamingAssets\cvs\res\uab\win\DefaultPackage'
$SearchRoot=Join-Path $GameRoot 'Aniimo_Data\StreamingAssets\cvs\res\uab\win'
$FolderRel='ResearchReports/ANIIMO_COUNTRY_VEGETATION_LINK_AUDIT_20261229'
$SourceBranch='aniimo-country-odin-cab-map-20261229'
$SourceCommit='145639775e16bcfee2adefc2c2bf8c8fb31ce490'
$RawBase='https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research'
$RepoUrl='https://github.com/voidboys322-debug/Aniimo-Research.git'
$Work=Join-Path $env:TEMP 'ANIIMO_FOCUSED_PREFAB_PATTERN_20261229'
$RunTag=Get-Date -Format 'yyyyMMdd_HHmmss_fff'
$Out=Join-Path $Work ('OUTPUT_'+$RunTag)
$Scanner=Join-Path $Work 'inspect_prefab_and_placement_patterns.py'
$GitWork=Join-Path $env:TEMP ('ANIIMO_FOCUSED_PATTERN_REPO_'+$RunTag)
$RepoOut=Join-Path $GitWork ($FolderRel.Replace('/','\')+'\RESULTS_FOCUSED_PATTERN_'+$RunTag)
$RunLog=Join-Path $Work ('RUN_'+$RunTag+'.txt')
$GitExe=(Get-Command git.exe -ErrorAction Stop).Source
$Python=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
function Log([string]$s){Add-Content -LiteralPath $RunLog -Value $s -Encoding UTF8;Write-Host $s}

New-Item -ItemType Directory -Force -Path $Work | Out-Null
Log ('DATE='+(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Log 'MODE=READ_ONLY_FOCUSED_PREFAB_AND_PLACEMENT_PATTERN_INSPECTION'
Log 'GAME_FILES_MODIFIED=FALSE'
Log 'GAME_PROCESS_ACCESSED=FALSE'
if(!(Test-Path -LiteralPath $BundleRoot -PathType Container)){throw 'DEFAULT_PACKAGE_ROOT_NOT_FOUND'}
if(!(Test-Path -LiteralPath $SearchRoot -PathType Container)){throw 'UAB_WIN_SEARCH_ROOT_NOT_FOUND'}
if(Get-Process -Name Aniimo -ErrorAction SilentlyContinue){throw 'CLOSE_ANIIMO_BEFORE_AUDIT'}
if(!(Test-Path -LiteralPath $Python)){throw 'PYTHON311_NOT_FOUND'}
& $Python -c "import UnityPy; print('UNITYPY='+UnityPy.__version__)"
if($LASTEXITCODE -ne 0){throw 'UNITYPY_IMPORT_FAILED'}

$ScannerUrl=$RawBase+'/'+$SourceCommit+'/'+$FolderRel+'/inspect_prefab_and_placement_patterns.py'
$Downloaded=$false
for($i=1;$i -le 5;$i++){
    try{
        Invoke-WebRequest -UseBasicParsing -Uri $ScannerUrl -OutFile $Scanner
        if((Test-Path $Scanner) -and (Get-Item $Scanner).Length -gt 12000){$Downloaded=$true;break}
    }catch{
        if($i -eq 5){throw}
        Start-Sleep -Seconds (3*$i)
    }
}
if(!$Downloaded){throw 'FOCUSED_SCANNER_DOWNLOAD_FAILED'}
& $Python -m py_compile $Scanner
if($LASTEXITCODE -ne 0){throw 'FOCUSED_SCANNER_SYNTAX_FAILED'}

New-Item -ItemType Directory -Force -Path $Out | Out-Null
& $Python $Scanner --bundle-root $BundleRoot --search-root $SearchRoot --out $Out --workers 6
$Exit=$LASTEXITCODE
Log ('SCANNER_EXIT_CODE='+$Exit)
if($Exit -ne 0){throw 'FOCUSED_SCANNER_FAILED'}

$Files=@(Get-ChildItem -LiteralPath $Out -File | Sort-Object Name)
if($Files.Count -lt 7){throw 'EXPECTED_OUTPUTS_MISSING'}
$TooLarge=@($Files|Where-Object {$_.Length -gt 100000000})
if($TooLarge.Count){throw ('OUTPUT_OVER_100MB='+($TooLarge.Name -join ';'))}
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
& $GitExe -C $GitWork commit -m 'Publish focused prefab and placement pattern audit'
if($LASTEXITCODE -ne 0){throw 'GIT_COMMIT_FAILED'}
$Local=(& $GitExe -C $GitWork rev-parse HEAD).Trim()
$Dirty=@(& $GitExe -C $GitWork status --porcelain)
if($LASTEXITCODE -ne 0 -or $Dirty.Count -ne 0){throw 'GIT_WORKTREE_NOT_CLEAN'}

$PublishBranch='aniimo-country-focused-pattern-run-'+$RunTag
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

$Readback=Join-Path $Work ('READBACK_'+$RunTag)
New-Item -ItemType Directory -Force -Path $Readback | Out-Null
$Verified=0
foreach($f in $Files){
    $dst=Join-Path $Readback $f.Name
    Invoke-WebRequest -UseBasicParsing -Uri ($RawBase+'/'+$Local+'/'+$FolderRel+'/RESULTS_FOCUSED_PATTERN_'+$RunTag+'/'+$f.Name) -OutFile $dst
    if($f.Extension -eq '.bin' -or $f.Extension -eq '.json'){
        if((Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash){throw ('READBACK_HASH_MISMATCH='+$f.Name)}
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
Log ('REPORT_URL=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$Local+'/'+$FolderRel+'/RESULTS_FOCUSED_PATTERN_'+$RunTag)
Log 'FOCUSED_PATTERN_AUDIT_COMPLETE=TRUE'
Log 'GAME_FILES_MODIFIED=FALSE'
Log 'PUBLISH_COMPLETE=TRUE'
try{Get-Content -LiteralPath $RunLog | Set-Clipboard}catch{try{Get-Content -LiteralPath $RunLog | & clip.exe}catch{}}
