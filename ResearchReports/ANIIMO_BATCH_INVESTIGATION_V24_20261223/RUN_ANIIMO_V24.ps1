$ErrorActionPreference = "Stop"
$Repo = "E:\Aniimo_Lab\GitHubUpload"
$Game = "E:\Program Files (x86)\Steam\steamapps\common\Aniimo"
$Python = "C:\Users\milto\AppData\Local\Programs\Python\Python311\python.exe"
$Script = Join-Path $Repo "ResearchReports\ANIIMO_BATCH_INVESTIGATION_V24_20261223\aniimo_v24_metadata_usage_live_trace.py"
$Dll = Join-Path $Game "GameAssembly.dll"
$Metadata = Join-Path $Game "Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat"
$Stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$Out = Join-Path $Repo "ResearchReports\ANIIMO_BATCH_INVESTIGATION_V24_20261223\RUN_$Stamp"
function Fail($m) { Write-Host "ERRO: $m" -ForegroundColor Red; throw $m }
foreach ($p in @($Repo,$Python,$Script,$Dll,$Metadata)) { if (!(Test-Path $p)) { Fail "Caminho obrigatorio nao encontrado: $p" } }
# Preserve unrelated local changes. Synchronize only when HEAD can fast-forward.
git -C $Repo fetch origin
if ($LASTEXITCODE -ne 0) { Fail "git fetch falhou." }
$HeadNow = (git -C $Repo rev-parse HEAD).Trim()
$RemoteNow = (git -C $Repo rev-parse origin/main).Trim()
if ($LASTEXITCODE -ne 0) { Fail "Falha ao consultar hashes Git." }
if ($HeadNow -ne $RemoteNow) {
    git -C $Repo merge-base --is-ancestor HEAD origin/main
    if ($LASTEXITCODE -ne 0) { Fail "HEAD local diverge de origin/main; nao farei merge ou reset automatico." }
    git -C $Repo pull --ff-only origin main
    if ($LASTEXITCODE -ne 0) { Fail "git pull --ff-only falhou. Alteracoes locais foram preservadas." }
}
# No global git add/commit: only the timestamped V24 output path is staged
# and passed to git commit --only below. Unrelated staged/unstaged files stay untouched.
$HeadBefore = (git -C $Repo rev-parse HEAD).Trim()
$RemoteBefore = (git -C $Repo ls-remote origin refs/heads/main).Split()[0]
if ($HeadBefore -ne $RemoteBefore) { Fail "HEAD local e remoto divergem antes da analise." }
$DllHash = (Get-FileHash $Dll -Algorithm SHA256).Hash.ToLower()
$MetaHash = (Get-FileHash $Metadata -Algorithm SHA256).Hash.ToLower()
if ($DllHash -ne "74504bbf1935d68c1d534387350cfc8a162c9d94451f5fad2aaafda8b54cd242") { Fail "GameAssembly.dll nao corresponde a versao validada." }
if ($MetaHash -ne "213773df1df2feaba74e75252a5823a3fa3a26e161ed6798935054ce9e60ddff") { Fail "global-metadata.dat nao corresponde a versao validada." }
$Pids = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match "Aniimo" } | Select-Object -ExpandProperty Id)
$PidArg = $Pids -join ","
New-Item -ItemType Directory -Force -Path $Out | Out-Null
Write-Host "V24: varrer todos os 39 slots StringLiteral, reconstruir clusters de ponteiros .rdata->.data e tentar ler strings em memoria."
if ($Pids.Count -gt 0) { Write-Host "Processos Aniimo detectados: $PidArg (leitura de memoria somente)." }
else { Write-Host "Aniimo nao esta aberto; a analise estatica sera executada e a leitura em memoria sera marcada como indisponivel." }
& $Python $Script $Dll $Metadata $Out $PidArg
if ($LASTEXITCODE -ne 0) { Fail "Analise Python falhou." }
$Files = Get-ChildItem $Out -File -Recurse
$TooBig = $Files | Where-Object { $_.Length -ge 100000000 }
if ($TooBig) { Fail "Arquivo excede limite de 100.000.000 bytes." }
git -C $Repo add -- $Out
if ($LASTEXITCODE -ne 0) { Fail "git add falhou." }
git -C $Repo -c core.quotePath=false commit --only -m "Publish Aniimo metadata usage and live string trace V24" -- $Out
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
ANIIMO V24 METADATA USAGE POINTER / LIVE STRING TRACE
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
