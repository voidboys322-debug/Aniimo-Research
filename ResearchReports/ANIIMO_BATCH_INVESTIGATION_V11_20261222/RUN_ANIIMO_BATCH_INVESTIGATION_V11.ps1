$ErrorActionPreference="Stop"
$Repo="E:\Aniimo_Lab\GitHubUpload"
$Rel="ResearchReports\ANIIMO_BATCH_INVESTIGATION_V11_20261222"
$Dir=Join-Path $Repo $Rel
$Dll="E:\Program Files (x86)\Steam\steamapps\common\Aniimo\GameAssembly.dll"
$Py="C:\Users\milto\AppData\Local\Programs\Python\Python311\python.exe"
$Cap="C:\Users\milto\Desktop\ANIIMO_METADATA_XREF2_20261222_181313\DEPS"
$Script=Join-Path $Dir "aniimo_batch_investigation_v11.py"
function GitRun([string[]]$A){
 $old=$ErrorActionPreference
 $ErrorActionPreference="Continue"
 $o=& git -C $Repo @A 2>&1
 $c=$LASTEXITCODE
 $ErrorActionPreference=$old
 if($c -ne 0){$o|Out-Host;throw "Git falhou: $($A -join ' ') ($c)"}
 return $o
}
foreach($p in @($Repo,$Dll,$Py,$Cap)){if(!(Test-Path $p)){throw "Caminho ausente: $p"}}
GitRun @("fetch","--quiet","origin")|Out-Host
GitRun @("pull","--quiet","--ff-only","origin","main")|Out-Host
& git -C $Repo diff --cached --quiet
if($LASTEXITCODE -ne 0){throw "Indice Git staged nao esta limpo"}
$status=@(& git -C $Repo status --porcelain --untracked-files=all)
$tracked=@($status|Where-Object{$_ -notmatch "^\?\?"})
if($tracked.Count -gt 0){$tracked|Out-Host;throw "Alteracoes rastreadas detectadas; interrompido"}
New-Item -ItemType Directory -Force -Path $Dir|Out-Null
$env:PYTHONPATH=$Cap
& $Py $Script $Dll $Dir $Repo
if($LASTEXITCODE -ne 0){throw "Analise V11 falhou"}
$files=@(Get-ChildItem $Dir -File -Recurse)
$large=@($files|Where-Object{$_.Length -gt 100000000})
if($large.Count -gt 0){$large|Select-Object FullName,Length|Format-Table|Out-Host;throw "Arquivo acima de 100 MB"}
$totalBytes=0
foreach($f in $files){$totalBytes+=$f.Length}
if($totalBytes -gt 100000000){throw "Lote acima de 100 MB; interrompido"}
GitRun @("add",$Rel)|Out-Host
$staged=@(& git -C $Repo diff --cached --name-only)
if($staged.Count -eq 0){throw "Nenhum arquivo preparado"}
GitRun @("commit","-m","Publish consolidated Aniimo investigation V11")|Out-Host
GitRun @("push","--quiet","origin","main")|Out-Host
GitRun @("fetch","--quiet","origin")|Out-Host
$local=(GitRun @("rev-parse","HEAD")|Select-Object -Last 1).ToString().Trim()
$remote=(GitRun @("rev-parse","origin/main")|Select-Object -Last 1).ToString().Trim()
$nl=[Environment]::NewLine
$summary=Get-Content (Join-Path $Dir "SUMMARY.txt") -Raw
$final="ANIIMO BATCH INVESTIGATION V11"+$nl+"PUBLICACAO="+$(if($local -eq $remote){"VERIFICADA"}else{"DIVERGENTE"})+$nl+"LOCAL=$local"+$nl+"REMOTE=$remote"+$nl+"HASH_MATCH=$($local -eq $remote)"+$nl+"FILES=$($files.Count)"+$nl+$summary
$final|clip.exe
$final
