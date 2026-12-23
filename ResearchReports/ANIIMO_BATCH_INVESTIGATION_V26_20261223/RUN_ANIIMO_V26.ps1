$ErrorActionPreference = "Stop"
$Repo = "E:\Aniimo_Lab\GitHubUpload"
$Game = "E:\Program Files (x86)\Steam\steamapps\common\Aniimo"
$Python = "C:\Users\milto\AppData\Local\Programs\Python\Python311\python.exe"
$Base = Join-Path $Repo "ResearchReports\ANIIMO_BATCH_INVESTIGATION_V26_20261223"
$Script = Join-Path $Base "aniimo_v26_full_native_string_xref.py"
$Dll = Join-Path $Game "GameAssembly.dll"
$Metadata = Join-Path $Game "Aniimo_Data\il2cpp_data\Metadata\global-metadata.dat"
$V25 = Join-Path $Repo "ResearchReports\ANIIMO_BATCH_INVESTIGATION_V25_20261223\RUN_20261223_005122\01_WHOLE_DATA_STRINGLITERAL_LIVE_MAP_V25.txt"
$V20 = Join-Path $Repo "ResearchReports\ANIIMO_BATCH_INVESTIGATION_V20_20261222\01_INTEGRATED_NATIVE_XREF_V20.txt"
$Stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$Out = Join-Path $Base "RUN_$Stamp"
function Fail($m) { Write-Host "ERRO: $m" -ForegroundColor Red; throw $m }
foreach ($p in @($Repo,$Python,$Script,$Dll,$Metadata,$V25,$V20)) { if (!(Test-Path $p)) { Fail "Caminho obrigatorio nao encontrado: $p" } }
git -C $Repo fetch origin
if ($LASTEXITCODE -ne 0) { Fail "git fetch falhou." }
$HeadNow = (git -C $Repo rev-parse HEAD).Trim()
$RemoteNow = (git -C $Repo rev-parse origin/main).Trim()
if ($HeadNow -ne $RemoteNow) {
    git -C $Repo merge-base --is-ancestor HEAD origin/main
    if ($LASTEXITCODE -ne 0) { Fail "HEAD local diverge de origin/main; nao farei merge ou reset automatico." }
    git -C $Repo pull --ff-only origin main
    if ($LASTEXITCODE -ne 0) { Fail "git pull --ff-only falhou; alteracoes locais preservadas." }
}
$HeadBefore = (git -C $Repo rev-parse HEAD).Trim()
$RemoteBefore = (git -C $Repo ls-remote origin refs/heads/main).Split()[0]
if ($HeadBefore -ne $RemoteBefore) { Fail "HEAD local e remoto divergem antes da analise." }
$DllHash = (Get-FileHash $Dll -Algorithm SHA256).Hash.ToLower()
$MetaHash = (Get-FileHash $Metadata -Algorithm SHA256).Hash.ToLower()
if ($DllHash -ne "74504bbf1935d68c1d534387350cfc8a162c9d94451f5fad2aaafda8b54cd242") { Fail "GameAssembly.dll nao corresponde a versao validada." }
if ($MetaHash -ne "213773df1df2feaba74e75252a5823a3fa3a26e161ed6798935054ce9e60ddff") { Fail "global-metadata.dat nao corresponde a versao validada." }
Write-Host "Validando sintaxe Python da V26..."
& $Python -c "import ast,sys; ast.parse(open(sys.argv[1], 'rb').read().decode('utf-8'))" $Script
if ($LASTEXITCODE -ne 0) { Fail "Sintaxe Python da V26 invalida." }
New-Item -ItemType Directory -Force -Path $Out | Out-Null
Write-Host "V26: varredura nativa completa das 383 mil funcoes; cruzamento de todas as strings V25, slots de ComputeShader e wrappers."
& $Python $Script $Dll $Metadata $V25 $V20 $Out
if ($LASTEXITCODE -ne 0) { Fail "Analise Python falhou." }
$Files = Get-ChildItem $Out -File -Recurse
$TooBig = $Files | Where-Object { $_.Length -ge 100000000 }
if ($TooBig) { Fail "Arquivo excede limite de 100.000.000 bytes." }
git -C $Repo add -- $Out
if ($LASTEXITCODE -ne 0) { Fail "git add falhou." }
git -C $Repo -c core.quotePath=false commit --only -m "Publish Aniimo full native StringLiteral xrefs V26" -- $Out
if ($LASTEXITCODE -ne 0) { Fail "git commit falhou." }
git -C $Repo push origin main
if ($LASTEXITCODE -ne 0) { Fail "git push falhou; publicacao nao confirmada." }
git -C $Repo fetch origin
if ($LASTEXITCODE -ne 0) { Fail "git fetch de verificacao falhou." }
$Local = (git -C $Repo rev-parse HEAD).Trim()
$Remote = (git -C $Repo rev-parse origin/main).Trim()
$Match = ($Local -eq $Remote)
if (!$Match) { Fail "Hash local/remoto divergente apos push." }
$Summary = Get-Content (Join-Path $Out "SUMMARY.txt") -Raw
$Final = @"
ANIIMO V26 FULL NATIVE STRINGLITERAL / VEGETATION XREF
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
