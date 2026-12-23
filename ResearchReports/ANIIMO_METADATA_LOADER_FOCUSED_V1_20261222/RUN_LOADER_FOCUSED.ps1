$ErrorActionPreference = "Stop"
$Repo = "E:\Aniimo_Lab\GitHubUpload"
$Folder = "ResearchReports\ANIIMO_METADATA_LOADER_FOCUSED_V1_20261222"
$Out = Join-Path $Repo $Folder
$Py = "C:\Users\milto\AppData\Local\Programs\Python\Python311\python.exe"
$Deps = "C:\Users\milto\Desktop\ANIIMO_METADATA_XREF2_20261222_181313\DEPS"
$Dll = "E:\Program Files (x86)\Steam\steamapps\common\Aniimo\GameAssembly.dll"
$Script = Join-Path $Out "loader_focus.py"
function G([string[]]$a) {
  $old=$ErrorActionPreference
  try { $ErrorActionPreference="Continue"; $o=@(& git -C $Repo @a 2>&1); $ec=$LASTEXITCODE }
  finally { $ErrorActionPreference=$old }
  if($ec -ne 0){throw ("Git exit "+$ec+": "+($o -join [Environment]::NewLine))}
  return ($o | ForEach-Object { "$_" }) -join [Environment]::NewLine
}
try {
  if(!(Test-Path (Join-Path $Repo ".git")) -or !(Test-Path $Dll) -or !(Test-Path $Py) -or !(Test-Path $Deps)){throw "Repositorio, jogo, Python ou Capstone nao encontrado."}
  if((G @("branch","--show-current")).Trim() -ne "main"){throw "Branch local nao e main."}
  G @("fetch","origin") | Write-Host
  $ab=(G @("rev-list","--left-right","--count","HEAD...origin/main")).Trim() -split "\s+"
  if([int]$ab[0] -gt 0){throw "Ha commits locais nao publicados; cancelado para nao enviar alteracoes alheias."}
  if([int]$ab[1] -gt 0){G @("pull","--ff-only","origin","main") | Write-Host}
  if(!(Test-Path $Script)){throw "loader_focus.py nao encontrado apos sincronizacao."}
  $env:ANIIMO_GAMEASSEMBLY=$Dll
  $env:ANIIMO_OUTPUT=$Out
  if($env:PYTHONPATH){$env:PYTHONPATH="$Deps;$env:PYTHONPATH"}else{$env:PYTHONPATH=$Deps}
  Write-Host "=== EXECUTAR LOADER FOCUSED ===" -ForegroundColor Cyan
  & $Py $Script
  if($LASTEXITCODE -ne 0){throw "Python exit code $LASTEXITCODE"}
  $big=Get-ChildItem $Out -File -Recurse | Where-Object {$_.Length -gt 100000000}
  if($big){throw "Arquivo acima de 100 MB; push cancelado."}
  G @("add","--",$Folder) | Write-Host
  $staged=G @("diff","--cached","--name-only","--",$Folder)
  if($staged.Trim()){G @("commit","-m","Add focused Aniimo metadata loader disassembly") | Write-Host}
  else{Write-Host "Nenhuma alteracao nova para commit."}
  G @("push","origin","main") | Write-Host
  $local=(G @("rev-parse","HEAD")).Trim()
  $remote=((G @("ls-remote","origin","refs/heads/main")) -split "\s+")[0]
  if($local -ne $remote){throw "Hash local/remoto diferente."}
  $summary=@("ANIIMO METADATA LOADER FOCUSED","PUBLICACAO=VERIFICADA","LOCAL=$local","REMOTE=$remote","HASH_MATCH=TRUE","REPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/main/$($Folder -replace '\\','/')")
  $summary=$summary -join [Environment]::NewLine
  Write-Host $summary -ForegroundColor Green
  $summary | & clip.exe
} catch {Write-Host ("ERRO: "+$_.Exception.Message) -ForegroundColor Red}
