$ErrorActionPreference = "Stop"
$Repo = "E:\Aniimo_Lab\GitHubUpload"
$Game = "E:\Program Files (x86)\Steam\steamapps\common\Aniimo"
$Python = "C:\Users\milto\AppData\Local\Programs\Python\Python311\python.exe"
$Base = Join-Path $Repo "ResearchReports\ANIIMO_BATCH_INVESTIGATION_V29_20261223"
$Script = Join-Path $Base "aniimo_v29_assetbundle_callgraph.py"
$Dll = Join-Path $Game "GameAssembly.dll"
$V28Run = Join-Path $Repo "ResearchReports\ANIIMO_BATCH_INVESTIGATION_V28_20261223\RUN_20261223_014602"
$Resolver = Join-Path $V28Run "03_ICALL_SIGNATURE_RESOLUTION_V28.csv"
$Custom = Join-Path $V28Run "06_CUSTOM_CACHE_RELOAD_XREFS_V28.csv"
$V26Csv = Join-Path $Repo "ResearchReports\ANIIMO_BATCH_INVESTIGATION_V26_20261223\RUN_20261223_005909\02_SEMANTIC_STRING_NATIVE_XREFS_V26.csv"
$Stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$Out = Join-Path $Base "RUN_$Stamp"
function Fail($m) { Write-Host "ERRO: $m" -ForegroundColor Red; throw $m }
foreach ($p in @($Repo,$Python,$Script,$Dll,$Resolver,$Custom,$V26Csv)) {
    if (!(Test-Path $p)) { Fail "Caminho obrigatorio nao encontrado: $p" }
}
git -C $Repo fetch origin
if ($LASTEXITCODE -ne 0) { Fail "git fetch falhou." }
$HeadNow = (git -C $Repo rev-parse HEAD).Trim()
$RemoteNow = (git -C $Repo rev-parse origin/main).Trim()
if ($HeadNow -ne $RemoteNow) {
    git -C $Repo merge-base --is-ancestor HEAD origin/main
    if ($LASTEXITCODE -ne 0) { Fail "HEAD local diverge de origin/main; nenhuma alteracao foi descartada." }
    git -C $Repo pull --ff-only origin main
    if ($LASTEXITCODE -ne 0) { Fail "git pull --ff-only falhou." }
}
$HeadBefore = (git -C $Repo rev-parse HEAD).Trim()
$RemoteBefore = (git -C $Repo ls-remote origin refs/heads/main).Split()[0]
if ($HeadBefore -ne $RemoteBefore) { Fail "HEAD local e remoto divergem antes da analise." }
$DllHash = (Get-FileHash $Dll -Algorithm SHA256).Hash.ToLower()
if ($DllHash -ne "74504bbf1935d68c1d534387350cfc8a162c9d94451f5fad2aaafda8b54cd242") { Fail "GameAssembly.dll nao corresponde a versao investigada." }
Write-Host "Validando sintaxe, compilacao e dependencia Capstone..."
& $Python -c "import ast,sys,capstone; p=sys.argv[1]; s=open(p,'rb').read().decode('utf-8'); ast.parse(s,filename=p); compile(s,p,'exec'); print('PYTHON_SYNTAX=PASS CAPSTONE='+capstone.__version__)" $Script
if ($LASTEXITCODE -ne 0) { Fail "Preflight Python falhou." }
New-Item -ItemType Directory -Force -Path $Out | Out-Null
Write-Host "V29: varrendo chamadas diretas, referencias RIP e slots de ponteiros para APIs de unload/reload."
& $Python $Script $Dll $Resolver $Custom $V26Csv $Out
if ($LASTEXITCODE -ne 0) { Fail "Analise Python V29 falhou." }
$Files = Get-ChildItem $Out -File -Recurse
$TooBig = $Files | Where-Object { $_.Length -ge 100000000 }
if ($TooBig) { Fail "Arquivo excede limite de 100.000.000 bytes." }
git -C $Repo add -- $Out
if ($LASTEXITCODE -ne 0) { Fail "git add falhou." }
git -C $Repo -c core.quotePath=false commit --only -m "Publish Aniimo V29 asset unload and reload call graph" -- $Out
if ($LASTEXITCODE -ne 0) { Fail "git commit falhou." }
git -C $Repo push origin main
if ($LASTEXITCODE -ne 0) { Fail "git push falhou; publicacao nao confirmada." }
git -C $Repo fetch origin
if ($LASTEXITCODE -ne 0) { Fail "git fetch de verificacao falhou." }
$Local = (git -C $Repo rev-parse HEAD).Trim()
$Remote = (git -C $Repo rev-parse origin/main).Trim()
if ($Local -ne $Remote) { Fail "Hash local/remoto divergente apos push." }
$Summary = Get-Content (Join-Path $Out "SUMMARY.txt") -Raw
$Final = @"
ANIIMO V29 ASSETBUNDLE UNLOAD/RELOAD CALL GRAPH
PUBLICACAO=VERIFICADA
LOCAL=$Local
REMOTE=$Remote
HASH_MATCH=True
FILES=$($Files.Count)
$Summary
"@
Write-Host $Final
$Final | & "$env:SystemRoot\System32\clip.exe"
Write-Host "Resumo copiado para a area de transferencia."
