$ErrorActionPreference="Stop"
$Repo="E:\Aniimo_Lab\GitHubUpload"
$Dir=Join-Path $Repo "ResearchReports\ANIIMO_METADATA_RESOLVER_HELPERS_V8_20261222"
$Dll="E:\Program Files (x86)\Steam\steamapps\common\Aniimo\GameAssembly.dll"
$Py="C:\Users\milto\AppData\Local\Programs\Python\Python311\python.exe"
$Cap="C:\Users\milto\Desktop\ANIIMO_METADATA_XREF2_20261222_181313\DEPS"
$Script=Join-Path $Dir "metadata_resolver_helpers_v8.py"
function GitRun([string[]]$A){$old=$ErrorActionPreference;$ErrorActionPreference="Continue";$o=& git -C $Repo @A 2>&1;$c=$LASTEXITCODE;$ErrorActionPreference=$old;if($c -ne 0){$o|Out-Host;throw "git $($A -join ' ') falhou: $c"};return $o}
if((!(Test-Path $Dll)) -or (!(Test-Path $Py)) -or (!(Test-Path $Script)) -or (!(Test-Path $Cap))){throw "Arquivo necessario ausente"}
GitRun @("fetch","--quiet","origin")|Out-Host
GitRun @("pull","--quiet","--ff-only","origin","main")|Out-Host
& git -C $Repo diff --cached --quiet;if($LASTEXITCODE -ne 0){throw "Indice Git possui alteracoes staged"}
$status=@(& git -C $Repo status --porcelain --untracked-files=all)
$unexpected=@($status|Where-Object{$_ -notmatch "^\?\? ResearchReports/ANIIMO_METADATA_RESOLVER_HELPERS_V7_20261222/"})
if($unexpected.Count -gt 0){$unexpected|Out-Host;throw "Repositorio possui alteracoes locais fora da saida V7; interrompido para proteger os arquivos"}
New-Item -ItemType Directory -Force -Path $Dir|Out-Null
$env:PYTHONPATH=$Cap
& $Py $Script $Dll $Dir
if($LASTEXITCODE -ne 0){throw "Analise V8 falhou"}
$large=Get-ChildItem $Dir -File -Recurse|Where-Object{$_.Length -gt 100000000};if($large){throw "Arquivo acima de 100 MB"}
GitRun @("add","ResearchReports/ANIIMO_METADATA_RESOLVER_HELPERS_V8_20261222")|Out-Host
$staged=& git -C $Repo diff --cached --name-only
if(!$staged){throw "Nenhum arquivo foi preparado para commit"}
$large=Get-ChildItem $Dir -File -Recurse|Where-Object{$_.Length -gt 100000000};if($large){throw "Arquivo staged acima de 100 MB"}
GitRun @("commit","-m","Trace explicit metadata resolver owners V8")|Out-Host
GitRun @("push","--quiet","origin","main")|Out-Host
GitRun @("fetch","--quiet","origin")|Out-Host
$local=(GitRun @("rev-parse","HEAD")|Select-Object -Last 1).ToString().Trim()
$remote=(GitRun @("rev-parse","origin/main")|Select-Object -Last 1).ToString().Trim()
$nl=[Environment]::NewLine;$summary=Get-Content (Join-Path $Dir "SUMMARY.txt") -Raw
$final="ANIIMO METADATA RESOLVER HELPERS V8"+$nl+"PUBLICACAO="+$(if($local -eq $remote){"VERIFICADA"}else{"DIVERGENTE"})+$nl+"LOCAL=$local"+$nl+"REMOTE=$remote"+$nl+"HASH_MATCH=$($local -eq $remote)"+$nl+$summary
$final|clip.exe;$final
