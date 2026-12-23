$ErrorActionPreference="Stop"
$Repo="E:\Aniimo_Lab\GitHubUpload"
$Dir=Join-Path $Repo "ResearchReports\ANIIMO_METADATA_HEADER_DISPATCH_V4_20261222"
$Dll="E:\Program Files (x86)\Steam\steamapps\common\Aniimo\GameAssembly.dll"
$Py="C:\Users\milto\AppData\Local\Programs\Python\Python311\python.exe"
$Cap="C:\Users\milto\Desktop\ANIIMO_METADATA_XREF2_20261222_181313\DEPS"
$Script=Join-Path $Dir "metadata_header_dispatch_v4.py"
function GitRun([string[]]$A){$old=$ErrorActionPreference;$ErrorActionPreference="Continue";$o=& git -C $Repo @A 2>&1;$c=$LASTEXITCODE;$ErrorActionPreference=$old;if($c -ne 0){$o|Out-Host;throw "git $($A -join ' ') falhou: $c"};return $o}
if(!(Test-Path $Dll)){throw "GameAssembly.dll nao encontrado"}
if(!(Test-Path $Py)){throw "Python nao encontrado"}
if(!(Test-Path $Script)){throw "Script V4 nao encontrado"}
GitRun @("fetch","origin")|Out-Host
GitRun @("pull","--ff-only","origin","main")|Out-Host
$staged=& git -C $Repo diff --cached --quiet; if($LASTEXITCODE -ne 0){throw "Indice Git possui alteracoes staged"}
New-Item -ItemType Directory -Force -Path $Dir|Out-Null
$env:PYTHONPATH=$Cap
& $Py $Script $Dll $Dir
if($LASTEXITCODE -ne 0){throw "Analise V4 falhou"}
$large=Get-ChildItem $Dir -File -Recurse|Where-Object{$_.Length -gt 100000000}
if($large){throw "Arquivo acima de 100 MB: $($large.FullName)"}
GitRun @("add","ResearchReports/ANIIMO_METADATA_HEADER_DISPATCH_V4_20261222")|Out-Host
GitRun @("diff","--cached","--stat")|Out-Host
GitRun @("commit","-m","Analyze Aniimo metadata dispatch handlers and call references V4")|Out-Host
GitRun @("push","origin","main")|Out-Host
GitRun @("fetch","origin")|Out-Host
$local=(GitRun @("rev-parse","HEAD")|Select-Object -Last 1).ToString().Trim()
$remote=(GitRun @("rev-parse","origin/main")|Select-Object -Last 1).ToString().Trim()
$summary=Get-Content (Join-Path $Dir "SUMMARY.txt") -Raw
$nl=[Environment]::NewLine
$final="ANIIMO METADATA HEADER DISPATCH V4"+$nl+"PUBLICACAO="+$(if($local -eq $remote){"VERIFICADA"}else{"DIVERGENTE"})+$nl+"LOCAL=$local"+$nl+"REMOTE=$remote"+$nl+"HASH_MATCH=$($local -eq $remote)"+$nl+$summary
$final|clip.exe
$final
