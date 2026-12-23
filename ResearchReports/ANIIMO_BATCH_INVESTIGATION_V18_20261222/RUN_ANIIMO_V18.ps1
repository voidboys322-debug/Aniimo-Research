$ErrorActionPreference="Stop"
$Repo="E:\Aniimo_Lab\GitHubUpload"
$Rel="ResearchReports\ANIIMO_BATCH_INVESTIGATION_V18_20261222"
$Dir=Join-Path $Repo $Rel
$Dll="E:\Program Files (x86)\Steam\steamapps\common\Aniimo\GameAssembly.dll"
$Prev=Join-Path $Repo "ResearchReports\ANIIMO_BATCH_INVESTIGATION_V17_20261222\01_TWO_LAYER_VEGETATION_XREF_V17.txt"
$Py="C:\Users\milto\AppData\Local\Programs\Python\Python311\python.exe"
function GitRun([string[]]$A){$old=$ErrorActionPreference;$ErrorActionPreference="Continue";$o=& git -C $Repo @A 2>&1;$c=$LASTEXITCODE;$ErrorActionPreference=$old;if($c -ne 0){$o|Out-Host;throw "Git falhou: $($A -join ' ') ($c)"};return $o}
foreach($p in @($Repo,$Dll,$Prev,$Py)){if(!(Test-Path $p)){throw "Caminho ausente: $p"}}
GitRun @("fetch","--quiet","origin")|Out-Host;GitRun @("pull","--quiet","--ff-only","origin","main")|Out-Host
& git -C $Repo diff --cached --quiet;if($LASTEXITCODE -ne 0){throw "Indice staged nao esta limpo"}
$status=@(& git -C $Repo status --porcelain --untracked-files=all);$tracked=@($status|Where-Object{$_ -notmatch "^\?\?"})
if($tracked.Count){$tracked|Out-Host;throw "Alteracoes rastreadas detectadas"}
New-Item -ItemType Directory -Force -Path $Dir|Out-Null
& $Py (Join-Path $Dir "aniimo_v18_static_data.py") $Dll $Prev $Dir;if($LASTEXITCODE -ne 0){throw "Analise V18 falhou"}
$files=@(Get-ChildItem $Dir -File -Recurse);$large=@($files|Where-Object{$_.Length -gt 100000000})
if($large.Count){$large|Select FullName,Length|Format-Table|Out-Host;throw "Arquivo acima de 100 MB"}
$total=0;foreach($f in $files){$total+=$f.Length};if($total -gt 100000000){throw "Lote acima de 100 MB"}
GitRun @("add",$Rel)|Out-Host;$staged=@(& git -C $Repo diff --cached --name-only);if(!$staged.Count){throw "Nada preparado"}
GitRun @("commit","-m","Publish Aniimo static class metadata trace V18")|Out-Host
GitRun @("push","--quiet","origin","main")|Out-Host;GitRun @("fetch","--quiet","origin")|Out-Host
$local=(GitRun @("rev-parse","HEAD")|Select-Object -Last 1).ToString().Trim();$remote=(GitRun @("rev-parse","origin/main")|Select-Object -Last 1).ToString().Trim()
$nl=[Environment]::NewLine;$summary=Get-Content (Join-Path $Dir "SUMMARY.txt") -Raw
$final="ANIIMO V18 STATIC DATA TRACE"+$nl+"PUBLICACAO="+$(if($local -eq $remote){"VERIFICADA"}else{"DIVERGENTE"})+$nl+"LOCAL=$local"+$nl+"REMOTE=$remote"+$nl+"HASH_MATCH=$($local -eq $remote)"+$nl+"FILES=$($files.Count)"+$nl+$summary
$final|clip.exe;$final
