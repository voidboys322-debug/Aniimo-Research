$ErrorActionPreference="Stop"
$Repo="E:\Aniimo_Lab\GitHubUpload"
$Rel="ResearchReports\ANIIMO_BATCH_INVESTIGATION_V20_20261222"
$Dir=Join-Path $Repo $Rel
$Game="E:\Program Files (x86)\Steam\steamapps\common\Aniimo"
$Dll=Join-Path $Game "GameAssembly.dll"
$Metadata=Join-Path $Game "Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat"
$Py="C:\Users\milto\AppData\Local\Programs\Python\Python311\python.exe"
$Cap="C:\Users\milto\Desktop\ANIIMO_METADATA_XREF2_20261222_181313\DEPS"
function GitRun([string[]]$A){
 $old=$ErrorActionPreference;$ErrorActionPreference="Continue"
 $o=& git -C $Repo @A 2>&1;$c=$LASTEXITCODE;$ErrorActionPreference=$old
 if($c -ne 0){$o|Out-Host;throw "Git falhou: $($A -join ' ') ($c)"}
 return $o
}
foreach($p in @($Repo,$Game,$Dll,$Metadata,$Py,$Cap)){if(!(Test-Path $p)){throw "Caminho ausente: $p"}}
GitRun @("fetch","--quiet","origin")|Out-Host
GitRun @("pull","--quiet","--ff-only","origin","main")|Out-Host
& git -C $Repo diff --cached --quiet
if($LASTEXITCODE -ne 0){throw "Indice staged nao esta limpo"}
$status=@(& git -C $Repo status --porcelain --untracked-files=all)
$tracked=@($status|Where-Object{$_ -notmatch "^\?\?"})
if($tracked.Count){$tracked|Out-Host;throw "Alteracoes rastreadas preexistentes detectadas"}
New-Item -ItemType Directory -Force -Path $Dir|Out-Null
$env:PYTHONPATH=$Cap
Write-Host "ANIIMO V20: iniciando investigacao integrada (somente leitura)."
& $Py (Join-Path $Dir "aniimo_v20_integrated.py") $Dll $Metadata $Repo $Dir
if($LASTEXITCODE -ne 0){throw "Investigacao Python V20 falhou com codigo $LASTEXITCODE"}
$files=@(Get-ChildItem $Dir -File -Recurse)
$large=@($files|Where-Object{$_.Length -gt 100000000})
if($large.Count){$large|Select-Object FullName,Length|Format-Table|Out-Host;throw "Arquivo individual acima de 100 MB"}
$total=0;foreach($f in $files){$total+=$f.Length}
if($total -gt 100000000){throw "Lote V20 acima de 100 MB; nada sera publicado"}
GitRun @("add",$Rel)|Out-Host
$staged=@(& git -C $Repo diff --cached --name-only)
if(!$staged.Count){throw "Nenhum arquivo V20 preparado para commit"}
GitRun @("commit","-m","Publish Aniimo integrated native and shader investigation V20")|Out-Host
GitRun @("push","--quiet","origin","main")|Out-Host
GitRun @("fetch","--quiet","origin")|Out-Host
$local=(GitRun @("rev-parse","HEAD")|Select-Object -Last 1).ToString().Trim()
$remote=(GitRun @("rev-parse","origin/main")|Select-Object -Last 1).ToString().Trim()
$nl=[Environment]::NewLine
$summary=Get-Content (Join-Path $Dir "SUMMARY.txt") -Raw
$final="ANIIMO V20 INTEGRATED INVESTIGATION"+$nl+
 "PUBLICACAO="+$(if($local -eq $remote){"VERIFICADA"}else{"DIVERGENTE"})+$nl+
 "LOCAL=$local"+$nl+"REMOTE=$remote"+$nl+"HASH_MATCH=$($local -eq $remote)"+$nl+
 "FILES=$($files.Count)"+$nl+"TOTAL_BYTES=$total"+$nl+$summary
$final|clip.exe
$final
