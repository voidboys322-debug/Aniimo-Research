$ErrorActionPreference = "Stop"
$Repo = "E:\Aniimo_Lab\GitHubUpload"
$Game = "E:\Program Files (x86)\Steam\steamapps\common\Aniimo"
$Python = "C:\Users\milto\AppData\Local\Programs\Python\Python311\python.exe"
$Script = Join-Path $Repo "ResearchReports\ANIIMO_BATCH_INVESTIGATION_V23_20261223\aniimo_v23_stringliteral_decoder.py"
$Dll = Join-Path $Game "GameAssembly.dll"
$Metadata = Join-Path $Game "Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat"
$PlayerLog = Join-Path $env:USERPROFILE "AppData\LocalLow\Aniimo\Aniimo\Player.log"
$Stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$Out = Join-Path $Repo "ResearchReports\ANIIMO_BATCH_INVESTIGATION_V23_20261223\RUN_$Stamp"
function Fail($m) { Write-Host "ERRO: $m" -ForegroundColor Red; throw $m }
foreach ($p in @($Repo,$Python,$Script,$Dll,$Metadata)) { if (!(Test-Path $p)) { Fail "Caminho obrigatorio nao encontrado: $p" } }
$V20 = Join-Path $Repo "ResearchReports\ANIIMO_BATCH_INVESTIGATION_V20_20261222\01_INTEGRATED_NATIVE_XREF_V20.txt"
if (!(Test-Path $V20)) { Fail "Relatorio V20 nao encontrado. Sincronize o repositorio." }
git -C $Repo diff --cached --quiet
if ($LASTEXITCODE -eq 1) { Fail "Existem alteracoes staged no Git. Faça commit ou unstaging antes do V23." }
if ($LASTEXITCODE -ne 0) { Fail "Falha ao verificar o index do Git." }
$HeadBefore = (git -C $Repo rev-parse HEAD).Trim()
$RemoteBefore = (git -C $Repo ls-remote origin refs/heads/main).Split()[0]
if ($HeadBefore -ne $RemoteBefore) { Fail "HEAD local e remoto divergem. Execute fetch/pull --ff-only antes." }
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$LogArg = ""
if (Test-Path $PlayerLog) { $LogArg = $PlayerLog }
Write-Host "V23: decodificar tokens IL2CPP StringLiteral, localizar tabela/dados metadata, mapear cinco nomes, varrer janela .data e referências aos slots."
& $Python $Script $Dll $Metadata $Repo $Out $LogArg
if ($LASTEXITCODE -ne 0) { Fail "Analise Python falhou." }
$Files = Get-ChildItem $Out -File -Recurse
$TooBig = $Files | Where-Object { $_.Length -ge 100000000 }
if ($TooBig) { Fail "Arquivo excede limite de 100.000.000 bytes." }
git -C $Repo add -- $Out
if ($LASTEXITCODE -ne 0) { Fail "git add falhou." }
git -C $Repo -c core.quotePath=false commit --only -m "Publish Aniimo IL2CPP StringLiteral resolution V23" -- $Out
if ($LASTEXITCODE -ne 0) { Fail "git commit falhou." }
git -C $Repo push origin main
if ($LASTEXITCODE -ne 0) { Fail "git push falhou. Publicacao nao confirmada." }
git -C $Repo fetch origin
if ($LASTEXITCODE -ne 0) { Fail "git fetch de verificacao falhou." }
$Local = (git -C $Repo rev-parse HEAD).Trim()
$Remote = (git -C $Repo rev-parse origin/main).Trim()
$Match = ($Local -eq $Remote)
if (!$Match) { Fail "Hash local/remoto divergente apos push." }
$Summary = Get-Content (Join-Path $Out "SUMMARY.txt") -Raw
$Final = @"
ANIIMO V23 IL2CPP STRINGLITERAL RESOLUTION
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
