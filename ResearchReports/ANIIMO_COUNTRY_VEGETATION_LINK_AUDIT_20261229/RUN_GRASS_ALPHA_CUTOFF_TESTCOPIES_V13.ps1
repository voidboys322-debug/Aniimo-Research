$ErrorActionPreference='Stop'
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$GameRoot='E:\Program Files (x86)\Steam\steamapps\common\Aniimo'
$SearchRoot=Join-Path $GameRoot 'Aniimo_Data\StreamingAssets\cvs\res\uab\win'
$Folder='ResearchReports/ANIIMO_COUNTRY_VEGETATION_LINK_AUDIT_20261229'
$CodeCommit='ef61c1fd7b2a91ac26481878656a45e6047811d7'
$V10Commit='6423b3ebf9df9f0f19ad9e9183a6ac009f26d6e9'
$V11Commit='397552f8dac2d52239266c97f0aa64dc06de74f1'
$V10Folder=$Folder+'/RESULTS_GRASS_MESH_MATERIAL_V10_20261229_103531_960'
$V11Folder=$Folder+'/RESULTS_GRASS_SHADER_TEXTURE_GEOMETRY_V11_20261229_104611_638'
$Raw='https://raw.githubusercontent.com/voidboys322-debug/Aniimo-Research'
$Repo='https://github.com/voidboys322-debug/Aniimo-Research.git'
$Work=Join-Path $env:TEMP 'ANIIMO_GRASS_ALPHA_CUTOFF_TESTCOPIES_V13'
$Tag=Get-Date -Format 'yyyyMMdd_HHmmss_fff'
$Out=Join-Path $Work ('OUTPUT_'+$Tag)
$TestCopyRoot=Join-Path 'E:\Aniimo_Lab\TESTCOPY' ('ANIIMO_GRASS_ALPHA_CUTOFF_V13_'+$Tag)
$Scanner=Join-Path $Work 'build_grass_alpha_cutoff_testcopies_v13.py'
$MaterialCsv=Join-Path $Work '01_GRASS_OBJECT_DETAILS.csv'
$MaterialRefs=Join-Path $Work '01_MATERIAL_REFERENCES.csv'
$ResolvedCsv=Join-Path $Work '04_RESOLVED_SHADER_TEXTURE_OBJECTS.csv'
$GitWork=Join-Path $env:TEMP ('ANIIMO_GRASS_ALPHA_CUTOFF_V13_REPO_'+$Tag)
$RepoOut=Join-Path $GitWork ($Folder.Replace('/','\')+'\RESULTS_GRASS_ALPHA_CUTOFF_TESTCOPIES_V13_'+$Tag)
$Git=(Get-Command git.exe -ErrorAction Stop).Source
$Python=Join-Path $env:LOCALAPPDATA 'Programs\Python\Python311\python.exe'
New-Item -ItemType Directory -Force -Path $Work | Out-Null
if(!(Test-Path $SearchRoot -PathType Container)){throw 'UAB_WIN_SEARCH_ROOT_NOT_FOUND'}
if(Get-Process -Name Aniimo -ErrorAction SilentlyContinue){throw 'CLOSE_ANIIMO_BEFORE_TESTCOPY_BUILD'}
if(!(Test-Path $Python)){throw 'PYTHON311_NOT_FOUND'}
& $Python -c "import UnityPy; print('UNITYPY='+UnityPy.__version__)"
if($LASTEXITCODE -ne 0){throw 'UNITYPY_IMPORT_FAILED'}
Invoke-WebRequest -UseBasicParsing -Uri ($Raw+'/'+$CodeCommit+'/'+$Folder+'/build_grass_alpha_cutoff_testcopies_v13.py') -OutFile $Scanner
Invoke-WebRequest -UseBasicParsing -Uri ($Raw+'/'+$V10Commit+'/'+$V10Folder+'/01_GRASS_OBJECT_DETAILS.csv') -OutFile $MaterialCsv
Invoke-WebRequest -UseBasicParsing -Uri ($Raw+'/'+$V11Commit+'/'+$V11Folder+'/01_MATERIAL_REFERENCES.csv') -OutFile $MaterialRefs
Invoke-WebRequest -UseBasicParsing -Uri ($Raw+'/'+$V11Commit+'/'+$V11Folder+'/04_RESOLVED_SHADER_TEXTURE_OBJECTS.csv') -OutFile $ResolvedCsv
if((Get-Item $Scanner).Length -lt 15000){throw 'SCANNER_DOWNLOAD_INVALID'}
if((Get-Item $MaterialCsv).Length -lt 10000){throw 'MATERIAL_INPUT_DOWNLOAD_INVALID'}
if((Get-Item $MaterialRefs).Length -lt 30000){throw 'MATERIAL_REFERENCE_INPUT_INVALID'}
if((Get-Item $ResolvedCsv).Length -lt 100000){throw 'RESOLVED_TEXTURE_INPUT_INVALID'}
& $Python -m py_compile $Scanner
if($LASTEXITCODE -ne 0){throw 'SCANNER_SYNTAX_FAILED'}
New-Item -ItemType Directory -Force -Path $Out,$TestCopyRoot | Out-Null
Write-Host ('DATE='+(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Write-Host 'MODE=READ_ONLY_ORIGINALS_BUILD_SEPARATE_ALPHA_CUTOFF_TESTCOPIES'
Write-Host 'PATCH_SCOPE=_AlphaCutoff_ONLY'
Write-Host 'INSTANCE_DENSITY_MODIFIED=FALSE'
Write-Host 'GAME_FILES_MODIFIED=FALSE'
Write-Host ('TESTCOPY_ROOT='+$TestCopyRoot)
& $Python $Scanner --search-root $SearchRoot --material-csv $MaterialCsv --material-refs-csv $MaterialRefs --resolved-csv $ResolvedCsv --bundle-copy-root $TestCopyRoot --out $Out
if($LASTEXITCODE -ne 0){throw 'ALPHA_CUTOFF_TESTCOPY_BUILD_FAILED'}
$Files=@(Get-ChildItem -LiteralPath $Out -File | Sort-Object Name)
if($Files.Count -ne 6){throw ('EXPECTED_6_REPORT_FILES_FOUND='+$Files.Count)}
if(@($Files|Where-Object {$_.Length -gt 100000000}).Count){throw 'REPORT_OUTPUT_OVER_100MB'}
$Copies=@(Get-ChildItem -LiteralPath $TestCopyRoot -Recurse -File -Filter '*.uab' | Sort-Object FullName)
if($Copies.Count -ne 3){throw ('EXPECTED_3_TESTCOPY_BUNDLES_FOUND='+$Copies.Count)}
if(@($Copies|Where-Object {$_.Length -gt 100000000}).Count){throw 'TESTCOPY_BUNDLE_OVER_100MB'}
$ReportText=Get-Content -LiteralPath (Join-Path $Out '00_REPORT.txt') -Raw
if($ReportText -notmatch 'TESTCOPY_BUNDLES_REOPENED_AND_VERIFIED=3'){throw 'TESTCOPY_REOPEN_VERIFICATION_INCOMPLETE'}
if($ReportText -notmatch 'ORIGINAL_BUNDLE_MODIFIED=FALSE'){throw 'ORIGINAL_BUNDLE_INTEGRITY_NOT_CONFIRMED'}
& $Git clone --depth 1 --filter=blob:none --sparse --single-branch --branch 'aniimo-grass-streamed-mesh-texture-analysis-v12-20261229' $Repo $GitWork
if($LASTEXITCODE -ne 0){throw 'GIT_CLONE_FAILED'}
& $Git -C $GitWork config core.longpaths true
& $Git -C $GitWork sparse-checkout set --cone $Folder
& $Git -C $GitWork config user.name 'voidboys322-debug'
& $Git -C $GitWork config user.email 'voidboys322@gmail.com'
New-Item -ItemType Directory -Force -Path $RepoOut | Out-Null
foreach($f in $Files){Copy-Item -LiteralPath $f.FullName -Destination $RepoOut -Force}
& $Git -C $GitWork add -- $Folder
if($LASTEXITCODE -ne 0){throw 'GIT_ADD_FAILED'}
& $Git -C $GitWork commit -m 'Publish grass alpha cutoff test-copy analysis V13'
if($LASTEXITCODE -ne 0){throw 'GIT_COMMIT_FAILED'}
$Local=(& $Git -C $GitWork rev-parse HEAD).Trim()
if(@(& $Git -C $GitWork status --porcelain).Count){throw 'GIT_WORKTREE_NOT_CLEAN'}
$Publish='aniimo-grass-alpha-cutoff-testcopies-v13-'+$Tag
& $Git -C $GitWork push origin ('HEAD:refs/heads/'+$Publish)
if($LASTEXITCODE -ne 0){throw 'GIT_PUSH_FAILED'}
$RemoteLines=@(& $Git -C $GitWork ls-remote origin ('refs/heads/'+$Publish))
if(!$RemoteLines.Count){throw 'GIT_LS_REMOTE_FAILED'}
$Remote=($RemoteLines[0] -split '\s+')[0]
if($Local -ne $Remote){throw 'REMOTE_HASH_MISMATCH'}
$Readback=Join-Path $Work ('READBACK_'+$Tag)
New-Item -ItemType Directory -Force -Path $Readback | Out-Null
$Verified=0
foreach($f in $Files){
 $dst=Join-Path $Readback $f.Name
 Invoke-WebRequest -UseBasicParsing -Uri ($Raw+'/'+$Local+'/'+$Folder+'/RESULTS_GRASS_ALPHA_CUTOFF_TESTCOPIES_V13_'+$Tag+'/'+$f.Name) -OutFile $dst
 $a=[regex]::Replace([IO.File]::ReadAllText($f.FullName),'\r\n?',[string][char]10)
 $b=[regex]::Replace([IO.File]::ReadAllText($dst),'\r\n?',[string][char]10)
 if($a -cne $b){throw ('READBACK_TEXT_MISMATCH='+$f.Name)}
 $Verified++
}
Write-Host ('PUBLISH_BRANCH='+$Publish)
Write-Host ('LOCAL_COMMIT='+$Local)
Write-Host ('REMOTE_COMMIT='+$Remote)
Write-Host ('HASH_MATCH='+($Local -eq $Remote))
Write-Host ('FILES_PUBLISHED='+$Files.Count)
Write-Host ('READBACK_FILES_VERIFIED='+$Verified)
Write-Host ('TESTCOPY_BUNDLES_CREATED='+$Copies.Count)
Write-Host ('TESTCOPY_ROOT='+$TestCopyRoot)
Write-Host ('REPORT_URL=https://github.com/voidboys322-debug/Aniimo-Research/tree/'+$Local+'/'+$Folder+'/RESULTS_GRASS_ALPHA_CUTOFF_TESTCOPIES_V13_'+$Tag)
Write-Host 'GRASS_ALPHA_CUTOFF_TESTCOPIES_V13_COMPLETE=TRUE'
Write-Host 'ORIGINAL_BUNDLE_MODIFIED=FALSE'
Write-Host 'GAME_FILES_MODIFIED=FALSE'
try{Get-Content -LiteralPath (Join-Path $Out '00_REPORT.txt') | Set-Clipboard}catch{}
