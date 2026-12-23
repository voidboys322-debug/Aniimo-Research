$ErrorActionPreference = "Stop"
$Repo = "E:\Aniimo_Lab\GitHubUpload"
$Game = "E:\Program Files (x86)\Steam\steamapps\common\Aniimo"
$Python = "C:\Users\milto\AppData\Local\Programs\Python\Python311\python.exe"
$Base = Join-Path $Repo "ResearchReports\ANIIMO_BATCH_INVESTIGATION_V27_20261223"
$Script = Join-Path $Base "aniimo_v27_exact_api_vegetation_callers.py"
$Dll = Join-Path $Game "GameAssembly.dll"
$V26Base = Join-Path $Repo "ResearchReports\ANIIMO_BATCH_INVESTIGATION_V26_20261223\RUN_20261223_005909"
$V26Report = Join-Path $V26Base "01_FULL_NATIVE_STRING_XREF_AND_VEGETATION_CALLERS_V26.txt"
$V26Csv = Join-Path $V26Base "02_SEMANTIC_STRING_NATIVE_XREFS_V26.csv"
$V26Summary = Join-Path $V26Base "SUMMARY.txt"
$V20 = Join-Path $Repo "ResearchReports\ANIIMO_BATCH_INVESTIGATION_V20_20261222\01_INTEGRATED_NATIVE_XREF_V20.txt"
$Stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$Out = Join-Path $Base "RUN_$Stamp"
function Fail($m) { Write-Host "ERRO: $m" -ForegroundColor Red; throw $m }
foreach ($p in @($Repo,$Python,$Script,$Dll,$V26Report,$V26Csv,$V26Summary,$V20)) {
    if (!(Test-Path $p)) { Fail "Caminho obrigatorio nao encontrado: $p" }
}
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
if ($DllHash -ne "74504bbf1935d68c1d534387350cfc8a162c9d94451f5fad2aaafda8b54cd242") { Fail "GameAssembly.dll nao corresponde a versao validada." }
Write-Host "Validando sintaxe Python da V27..."
& $Python -c "import ast,sys; ast.parse(open(sys.argv[1], 'rb').read().decode('utf-8'))" $Script
if ($LASTEXITCODE -ne 0) { Fail "Sintaxe Python da V27 invalida." }
New-Item -ItemType Directory -Force -Path $Out | Out-Null
Write-Host "V27: varredura nativa de APIs Unity, method slots e wrappers, seguida de desmontagem direcionada de vegetacao."
& $Python $Script $Dll $V26Report $V26Csv $V26Summary $V20 $Out
if ($LASTEXITCODE -ne 0) { Fail "Analise Python V27 falhou." }
$Files = Get-ChildItem $Out -File -Recurse
$TooBig = $Files | Where-Object { $_.Length -ge 100000000 }
if ($TooBig) { Fail "Arquivo excede limite de 100.000.000 bytes." }
git -C $Repo add -- $Out
if ($LASTEXITCODE -ne 0) { Fail "git add falhou." }
git -C $Repo -c core.quotePath=false commit --only -m "Publish Aniimo exact Unity API and vegetation caller crosswalk V27" -- $Out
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
ANIIMO V27 EXACT UNITY API / VEGETATION CALLER CROSSWALK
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
