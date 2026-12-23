ANIIMO V26 - FULL NATIVE STRINGLITERAL / VEGETATION CALLER XREF

OBJETIVO
A V25 recuperou 53.429 strings em 53.615 células IL2CPP StringLiteral da seção .data. O conjunto de referências nativas V20 só cobria 13 dessas células, nenhuma com nome semântico de vegetação. A V26 faz uma varredura nova de todo o código nativo para todas as células, sem depender da lista de alvos limitada da V20.

ENTRADAS
- GameAssembly.dll e global-metadata.dat com SHA-256 fixos.
- Relatório V25 RUN_20261223_005122, que contém o snapshot de strings já decodificadas em memória e os endereços das células.
- Relatório de xrefs V20 para localizar os method slots conhecidos de ComputeShader e Vegetation.

ANÁLISE
1. Revalida hashes e cada token V25 contra o GameAssembly.dll atual.
2. Lê .pdata e reconstrói as funções x64.
3. Monta alvos com todas as 53.615 células .data, ponteiros .rdata para essas células, method slots conhecidos e wrappers de ComputeShader.
4. Desmonta todas as funções e encontra RIP_READ/RIP_ADDRESS/RIP_WRITE e chamadas diretas a esses alvos.
5. Associa os xrefs às strings já resolvidas, agrupa funções que usam nomes de vegetação/densidade e as que também referenciam method slots de ComputeShader.
6. Produz CSV de xrefs semânticos e desmontagem das funções candidatas.

IMPORTANTE
- A V25 demonstrou que os cinco tokens inicialmente investigados eram _WhiteClip, _Slope, _Toe, _Shoulder e _BlackClip, associados a uma rotina de imagem/EXR.
- A V26 não presume que nomes com "Grass" ou "Density" sejam controles reais. A associação só é considerada forte quando existe uma referência nativa para a célula e evidência de conexão com ComputeShader ou com o fluxo de vegetação.
- O código ainda pode usar tabelas indiretas/dinâmicas; ausência de RIP xref direto não prova ausência de uso.
- Leitura estática do GameAssembly e dos relatórios; nenhum arquivo do jogo ou memória de processo é modificado.
- Capstone 5.x deve estar disponível no Python 3.11 informado.

EXECUÇÃO
O jogo não precisa estar aberto: a V26 reutiliza o snapshot de strings V25 já recuperado enquanto Aniimo estava aberto.
PowerShell 5.1:

$Repo="E:\Aniimo_Lab\GitHubUpload"
git -C $Repo fetch origin
git -C $Repo pull --ff-only origin main
& "$Repo\ResearchReports\ANIIMO_BATCH_INVESTIGATION_V26_20261223\RUN_ANIIMO_V26.ps1"

O runner verifica hashes, estado/sincronização Git, limite de 100.000.000 bytes por arquivo, publica somente RUN_* e compara HEAD local/remoto. O resumo é copiado com clip.exe.
