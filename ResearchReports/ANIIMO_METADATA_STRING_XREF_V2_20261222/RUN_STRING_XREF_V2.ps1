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
  if(!(Test-Path (Join-Path $Repo ".git"))){throw "Repositorio local nao encontrado."}
  if(!(Test-Path $Dll) -or !(Test-Path $Py) -or !(Test-Path $Deps)){throw "Jogo, Python ou Capstone nao encontrado."}

  $branch=(G @("branch","--show-current")).Trim()
  if($branch -ne "main"){throw "A branch local deve ser main; atual: $branch"}

  Write-Host "=== GIT FETCH / FAST-FORWARD ===" -ForegroundColor Cyan
  G @("fetch","origin") | Write-Host
  $ab=(G @("rev-list","--left-right","--count","HEAD...origin/main")).Trim() -split "\s+"
  $ahead=[int]$ab[0]; $behind=[int]$ab[1]
  if($ahead -gt 0){throw "Ha commits locais ainda nao publicados. A execucao foi cancelada para nao enviar commits alheios junto com esta analise."}
  if($behind -gt 0){G @("pull","--ff-only","origin","main") | Write-Host}

  # O teste do script ocorre depois do pull, pois ele pode existir apenas no GitHub.
  if(!(Test-Path $Script)){throw "string_xref_v2.py nao apareceu apos sincronizar o repositorio."}

  $env:ANIIMO_GAMEASSEMBLY=$Dll
  $env:ANIIMO_OUTPUT=$Out
  if($env:PYTHONPATH){$env:PYTHONPATH="$Deps;$env:PYTHONPATH"}else{$env:PYTHONPATH=$Deps}

  Write-Host "=== EXECUTANDO V2: mmap + uma funcao por vez ===" -ForegroundColor Cyan
  & $Py $Script
  if($LASTEXITCODE -ne 0){throw "Python exit code $LASTEXITCODE"}

  $big=Get-ChildItem $Out -File -Recurse | Where-Object {$_.Length -gt 100000000}
  if($big){throw "Arquivo maior que 100 MB; push cancelado."}

  Write-Host "=== COMMIT E PUSH ===" -ForegroundColor Cyan
  G @("add","--",$Folder) | Write-Host
  $staged=G @("diff","--cached","--name-only","--",$Folder)
  if($staged.Trim()){G @("commit","-m","Add memory-efficient Aniimo string xref V2") | Write-Host}
  else{Write-Host "Nenhuma alteracao nova para commit."}

  G @("push","origin","main") | Write-Host
  $local=(G @("rev-parse","HEAD")).Trim()
  $remote=((G @("ls-remote","origin","refs/heads/main")) -split "\s+")[0]
  if($local -ne $remote){throw "Hash local/remoto diferente."}

  $summary="ANIIMO STRING XREF V2`nPUBLICACAO=VERIFICADA`nLOCAL=$local`nREMOTE=$remote`nHASH_MATCH=TRUE`nREPORT=https://github.com/voidboys322-debug/Aniimo-Research/tree/main/$Folder"
  Write-Host $summary -ForegroundColor Green
  $summary | & clip.exe
}
catch {
  Write-Host ("ERRO: "+$_.Exception.Message) -ForegroundColor Red
  Write-Host "Push forcado nao utilizado."
}
