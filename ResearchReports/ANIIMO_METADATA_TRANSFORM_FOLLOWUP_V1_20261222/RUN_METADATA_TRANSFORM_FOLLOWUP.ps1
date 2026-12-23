$ErrorActionPreference="Stop"
$Repo="E:\Aniimo_Lab\GitHubUpload"
$Folder="ResearchReports\ANIIMO_METADATA_TRANSFORM_FOLLOWUP_V1_20261222"
$Out=Join-Path $Repo $Folder
$Py="C:\Users\milto\AppData\Local\Programs\Python\Python311\python.exe"
$Deps="C:\Users\milto\Desktop\ANIIMO_METADATA_XREF2_20261222_181313\DEPS"
$Dll="E:\Program Files (x86)\Steam\steamapps\common\Aniimo\GameAssembly.dll"
$Script=Join-Path $Out "metadata_transform_followup.py"
function G([string[]]$a){$old=$ErrorActionPreference;try{$ErrorActionPreference="Continue";$o=@(& git -C $Repo @a 2>&1);$ec=$LASTEXITCODE}finally{$ErrorActionPreference=$old};if($ec -ne 0){throw ("Git exit "+$ec+": "+($o -join "`n"))};return ($o|ForEach-Object{"$_"}) -join "`n"}
try{
 if(!(Test-Path (Join-Path $Repo ".git")) -or !(Test-Path $Dll) -or !(Test-Path $Py) -or !(Test-Path $Deps)){throw "Repositorio, DLL, Python ou Capstone ausente."}
 if((G @("branch","--show-current")).Trim() -ne "main"){throw "Branch precisa ser main."}
 G @("fetch","origin")|Write-Host
 $ab=(G @("rev-list","--left-right","--count","HEAD...origin/main")).Trim()-split "\s+"
 if([int]$ab[0] -gt 0){throw "Commits locais nao publicados; cancelado."}
 if([int]$ab[1] -gt 0){G @("pull","--ff-only","origin","main")|Write-Host}
 if(!(Test-Path $Script)){throw "Script nao encontrado; atualize main."}
 $env:ANIIMO_GAMEASSEMBLY=$Dll;$env:ANIIMO_OUTPUT=$Out
 if($env:PYTHONPATH){$env:PYTHONPATH="$Deps;$env:PYTHONPATH"}else{$env:PYTHONPATH=$Deps}
 & $Py $Script
 if($LASTEXITCODE -ne 0){throw "Python exit=$LASTEXITCODE"}
 $big=Get-ChildItem $Out -File -Recurse|Where-Object{$_.Length -gt 100000000};if($big){throw "Arquivo acima de 100 MB; push cancelado."}
 $pre=G @("diff","--cached","--name-only");if($pre.Trim()){throw "Index staged preexistente; commit cancelado."}
 G @("add","--",$Folder)|Write-Host
 $staged=G @("diff","--cached","--name-only","--",$Folder);if($staged.Trim()){G @("commit","-m","Trace Aniimo metadata transform dependencies")|Write-Host}
 G @("push","origin","main")|Write-Host
 $local=(G @("rev-parse","HEAD")).Trim();$remote=((G @("ls-remote","origin","refs/heads/main"))-split "\s+")[0]
 if($local -ne $remote){throw "Hash local/remoto divergente."}
 $url="https://github.com/voidboys322-debug/Aniimo-Research/tree/main/$($Folder -replace '\\','/')"
 $s=@("ANIIMO METADATA TRANSFORM FOLLOW-UP","PUBLICACAO=VERIFICADA","LOCAL=$local","REMOTE=$remote","HASH_MATCH=TRUE","REPORT=$url") -join "`n"
 Write-Host $s -ForegroundColor Green;$s|& clip.exe
}catch{Write-Host ("ERRO: "+$_.Exception.Message) -ForegroundColor Red}
