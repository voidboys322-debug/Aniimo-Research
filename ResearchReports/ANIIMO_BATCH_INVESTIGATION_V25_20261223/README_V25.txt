ANIIMO V25 - WHOLE .DATA STRINGLITERAL LIVE MAP

OBJETIVO
A V24 conseguiu resolver 39 strings em tempo real, mas os cinco tokens inicialmente estudados eram:
_WhiteClip, _Slope, _Toe, _Shoulder e _BlackClip.
Esses cinco nomes pertencem a uma rotina de ComputeShader.SetFloat não identificada como vegetação. A V25 amplia a busca para toda a seção .data do GameAssembly.dll.

O QUE FAZ
1. Valida os SHA-256 conhecidos de GameAssembly.dll e global-metadata.dat.
2. Varre toda a seção .data em busca de QWORDs cujo tipo IL2CPP MetadataUsage seja 5 (StringLiteral).
3. Cruza cada célula com ponteiros VA64 em .rdata e com referências RIP_READ/RIP_ADDRESS do relatório nativo V20.
4. Com Aniimo aberto, lê a seção .data em memória e resolve cada célula como objeto System.String IL2CPP.
5. Procura nomes ligados a Density, Grass, Vegetation, Foliage, Terrain, Instance, Generate, Wind e Cull.
6. Cruza células com as funções nativas do V20 e destaca owners que fazem chamada direta ao wrapper RVA 0x4451050 (Shader.PropertyToID -> ComputeShader.SetFloat).

SEGURANÇA
Leitura apenas. Usa OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ) e ReadProcessMemory. Não escreve na memória do jogo, não altera DLL, metadata ou assets. Só cria arquivos de relatório dentro desta pasta.
O script não presume que cada token tipo 5 seja válido: só aceita strings depois de validar ponteiro, comprimento e texto UTF-16 imprimível.

EXECUÇÃO
1. Abra Aniimo e entre no mundo, aguardando a cena carregar.
2. Atualize o repositório e execute no PowerShell 5.1:

$Repo="E:\Aniimo_Lab\GitHubUpload"
git -C $Repo fetch origin
git -C $Repo pull --ff-only origin main
& "$Repo\ResearchReports\ANIIMO_BATCH_INVESTIGATION_V25_20261223\RUN_ANIIMO_V25.ps1"

O runner publica apenas a pasta RUN_* nova com git commit --only, mantém outras alterações locais sem descartá-las, verifica limite de 100.000.000 bytes por arquivo, faz push e confirma igualdade do hash local/remoto. O resumo final é copiado com clip.exe.

INTERPRETAÇÃO
DENSITY_STRING_MATCHES > 0: foram recuperados nomes de literais contendo "density".
GRASS_OR_VEGETATION_STRING_MATCHES > 0: foram recuperados nomes contendo grass/vegetation/foliage/blade/leaf/plant.
SETFLOAT_STRING_CALLER_FUNCTIONS: funções com referências a células de literal e chamada direta ao wrapper string-based SetFloat.
Ausência de resultados não prova ausência de controle; nesse caso será necessário ampliar a análise das chamadas SetFloat/SetFloatArray e dos demais pontos de binding do compute shader.

SHA256 esperados:
GameAssembly.dll 74504bbf1935d68c1d534387350cfc8a162c9d94451f5fad2aaafda8b54cd242
global-metadata.dat 213773df1df2feaba74e75252a5823a3fa3a26e161ed6798935054ce9e60ddff
