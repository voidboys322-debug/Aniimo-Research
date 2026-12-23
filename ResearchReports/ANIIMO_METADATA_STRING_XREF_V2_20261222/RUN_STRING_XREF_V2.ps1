$ErrorActionPreference = "Stop"
$Repo = "E:\Aniimo_Lab\GitHubUpload"
$Folder = "ResearchReports\ANIIMO_METADATA_STRING_XREF_V2_20261222"
$Out = Join-Path $Repo $Folder
$Py = "C:\Users\milto\AppData\Local\Programs\Python\Python311\python.exe"
$Deps = "C:\Users\milto\Desktop\ANIIMO_METADATA_XREF2_20261222_181313\DEPS"
$Dll = "E:\Program Files (x86)\Steam\steamapps\common\Aniimo\GameAssembly.dll"
$Script = Join-Path $Out "string_xref_v2.py"
function G([string[]]$a) {
  $old=$ErrorActionPreference
  try { $ErrorActionPreference="Continue"; $o=@(& git -C $Repo @a 2>&1); $ec=$LASTEXITCODE }
  finally { $ErrorActionPreference=$old }
  if($ec -ne 0){ throw ("Git exit "+$ec+": "+($o -join "`n")) }
  return ($o | ForEach-Object { "$_" }) -join "`n"
}
try {
  if(!(Test-Path $Script) -or !(Test-Path $Dll) -or !(Test-Path $Py) -or !(Test-Path $Deps)){throw "Arquivo, jogo, Python ou Capstone nao encontrado."}
  Write-Host "=== GIT FETCH / FAST-FORWARD ===" -ForegroundColor Cyan
  G @("fetch","origin") | Write-Host
  $ab=(G @("rev-list","--left-right","--count","HEAD...origin/main")).Trim() -split "\s+"
  if([int]$ab[0] -gt 0 -and [int]$ab[1] -gt 0){throw "Historico local/remoto divergente; cancelado."}
  if([int]$ab[1] -gt 0){G @("pull","--ff-only","origin","main") | Write-Host}
  $env:ANIIMO_GAMEASSEMBLY=$Dll
  $env:ANIIMO_OUTPUT=$Out
  $env:PYTHONPATH="$Deps;$env:PYTHONPATH"
  Write-Host "=== EXECUTANDO V2: mmap + uma funcao por vez ===" -ForegroundColor Cyan
  & $Py $Script
  if($LASTEXITCODE -ne 0){throw "Python exit code $LASTEXITCODE"}
  $big=Get-ChildItem $Out -File -Recurse | Where-Object {$_.Length -gt 100000000}
  if($big){throw "Arquivo maior que 100 MB; push cancelado."}
  G @("add","--",$Folder) | Write-Host
  $staged=G @("diff","--cached","--name-only","--",$Folder)
  if($staged.Trim()){G @("commit","-m","Add memory-efficient Aniimo string xref V2") | Write-Host}
  G @("push","origin","main") | Write-Host
  $local=(G @("rev-parse","HEAD")).Trim()
  $remote=((G @("ls-remote","origin","refs/heads/main")) -split "\s+")[0]
  if($local -ne $remote){throw "Hash local/remoto diferente."}
  $summary="ANIIMO STRING XREF V2`nPUBLICACAO=VERIFICADA`nLOCAL=$local`nREMOTE=$remote`nHASH_MATCH=TRUE`nREPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/main/$Folder"
  Write-Host $summary -ForegroundColor Green
  $summary | & clip.exe
} catch { Write-Host ("ERRO: "+$_.Exception.Message) -ForegroundColor Red; Write-Host "Push forcado nao utilizado." }
