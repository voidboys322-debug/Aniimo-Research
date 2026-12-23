$ErrorActionPreference = "Stop"
$Repo = "E:\Aniimo_Lab\GitHubUpload"
$Game = "E:\Program Files (x86)\Steam\steamapps\common\Aniimo"
$Python = "C:\Users\milto\AppData\Local\Programs\Python\Python311\python.exe"
$Script = Join-Path $Repo "ResearchReports\ANIIMO_BATCH_INVESTIGATION_V21_20261223\aniimo_v21_property_map.py"
$Dll = Join-Path $Game "GameAssembly.dll"
$Metadata = Join-Path $Game "Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat"
$Stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$Out = Join-Path $Repo "ResearchReports\ANIIMO_BATCH_INVESTIGATION_V21_20261223\RUN_$Stamp"
function Fail($m) { Write-Host "ERRO: $m" -ForegroundColor Red; throw $m }
if (!(Test-Path $Repo)) { Fail "Repositorio local nao encontrado." }
if (!(Test-Path $Python)) { Fail "Python 3.11 nao encontrado." }
if (!(Test-Path $Script)) { Fail "Script V21 nao encontrado." }
if (!(Test-Path $Dll)) { Fail "GameAssembly.dll nao encontrado." }
if (!(Test-Path $Metadata)) { Fail "global-metadata.dat nao encontrado." }
$V20 = Join-Path $Repo "ResearchReports\ANIIMO_BATCH_INVESTIGATION_V20_20261222\01_INTEGRATED_NATIVE_XREF_V20.txt"
if (!(Test-Path $V20)) { Fail "Relatorio V20 nao encontrado. Sincronize o repositorio." }
# Permite alteracoes NAO preparadas em outros arquivos, mas nunca inclui-las no commit V21.
# Se houver algo no index (staged), para por seguranca.
git -C $Repo diff --cached --quiet
if ($LASTEXITCODE -eq 1) { Fail "Existem alteracoes staged no Git. Faça commit ou unstaging delas antes de executar V21." }
if ($LASTEXITCODE -ne 0) { Fail "Falha ao verificar o index do Git." }
$Status = git -C $Repo status --porcelain
if ($LASTEXITCODE -ne 0) { Fail "Falha ao consultar Git." }
Write-Host "Aviso: alteracoes locais nao staged serao preservadas e nao entrarao no commit V21."

$HeadBefore = (git -C $Repo rev-parse HEAD).Trim()
$RemoteBefore = (git -C $Repo ls-remote origin refs/heads/main).Split()[0]
if ($HeadBefore -ne $RemoteBefore) { Fail "HEAD local e remoto divergem. Execute fetch/pull --ff-only antes." }
New-Item -ItemType Directory -Force -Path $Out | Out-Null
Write-Host "V21: correlacao de IDs de propriedades, cinco tabelas SetFloat, nomes de reflection e ocorrencias estaticas."
& $Python $Script $Dll $Metadata $Repo $Out
if ($LASTEXITCODE -ne 0) { Fail "Analise Python falhou." }
$Files = Get-ChildItem $Out -File -Recurse
$TooBig = $Files | Where-Object { $_.Length -ge 100000000 }
if ($TooBig) { Fail "Arquivo excede limite de 100.000.000 bytes." }
git -C $Repo add -- $Out
if ($LASTEXITCODE -ne 0) { Fail "git add falhou." }
$Staged = git -C $Repo diff --cached --name-only
if (!$Staged) { Fail "Nenhum arquivo de relatorio foi preparado." }
git -C $Repo -c core.quotePath=false commit --only -m "Publish Aniimo property ID correlation V21" -- $Out
if ($LASTEXITCODE -ne 0) { Fail "git commit falhou." }
git -C $Repo push origin main
if ($LASTEXITCODE -ne 0) { Fail "git push falhou. Nao foi confirmada a publicacao." }
git -C $Repo fetch origin
if ($LASTEXITCODE -ne 0) { Fail "git fetch de verificacao falhou." }
$Local = (git -C $Repo rev-parse HEAD).Trim()
$Remote = (git -C $Repo rev-parse origin/main).Trim()
$Match = ($Local -eq $Remote)
if (!$Match) { Fail "Hash local/remoto divergente apos push." }
$Summary = Get-Content (Join-Path $Out "SUMMARY.txt") -Raw
$Final = @"
ANIIMO V21 PROPERTY ID CORRELATION
PUBLICACAO=VERIFICADA
LOCAL=$Local
REMOTE=$Remote
HASH_MATCH=$Match
FILES=$($Files.Count)
$Summary
"@
Write-Host $Final
$Final | & "$env:SystemRoot\System32\clip.exe"
Write-Host "Resumo copiado para a area de transferencia."
