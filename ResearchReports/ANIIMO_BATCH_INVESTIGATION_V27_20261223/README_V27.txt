ANIIMO RESEARCH — V27
Exact Unity API / vegetation caller crosswalk
================================================

Objetivo
--------
Resolver as identidades exatas das APIs Unity referenciadas pelo codigo nativo,
em especial chamadas de ComputeShader, QualitySettings, Terrain e rotinas de
Vegetation Culling. Em seguida, desmontar os proprietarios de strings de
vegetacao/grama recuperados na V25/V26.

O que a V27 faz
---------------
1. Confere o SHA-256 da GameAssembly.dll antes de iniciar.
2. Reutiliza os artefatos publicados da V20 e V26.
3. Reconstroi a tabela .pdata e confirma a quantidade de funcoes nativas.
4. Extrai do mapa V20 os enderecos de ICalls Unity, method slots e wrappers
   relacionados a ComputeShader, QualitySettings, Terrain e Vegetation.
5. Varre as funcoes nativas em busca de referencias RIP-relative a esses alvos
   e chamadas diretas aos wrappers conhecidos.
6. Usa a lista de JOINT_OWNER da V26 e proprietarios de strings com nomes
   relevantes para gerar desmontagem direcionada.
7. Anota as instrucoes com strings V26, method slots, nomes de ICall e wrappers,
   permitindo comparar propriedade, chamada nativa e fluxo de parametros.
8. Publica TXT, CSV e resumo. A leitura da DLL e dos relatorios e somente leitura.

Arquivos produzidos
-------------------
01_EXACT_UNITY_API_CALLER_CROSSWALK_V27.txt
  Mapa de APIs Unity, method slots, wrappers e referencias nativas.

02_VEGETATION_OWNER_DISASSEMBLY_V27.txt
  Desmontagem das funcoes proprietarias de strings de vegetacao/grama e dos
  proprietarios conjuntos identificados na V26.

03_EXACT_UNITY_API_NATIVE_XREFS_V27.csv
  Referencias nativas em formato tabular, com alvo, funcao, instrucao e API.

SUMMARY.txt
  Contagens, hashes, caminhos e lista resumida dos proprietarios conjuntos.

Entradas obrigatorias
---------------------
GameAssembly.dll — build previamente validada.
V26 report + CSV + SUMMARY — RUN_20261223_005909.
V20 integrated native xref — 01_INTEGRATED_NATIVE_XREF_V20.txt.

Seguranca e limites
-------------------
- Nao modifica GameAssembly.dll, global-metadata.dat ou arquivos do jogo.
- Nao abre nem escreve na memoria do processo Aniimo.
- Nao altera configuracoes do Windows, Steam ou do jogo.
- Nao necessita que Aniimo esteja em execucao.
- Uma referencia de string, method slot ou wrapper nao e tratada isoladamente
  como prova de que um valor controla a densidade da grama.
- Runner compativel com Windows PowerShell 5.1.
- Verifica limite de 100.000.000 bytes por arquivo e confirma hashes local/remoto.
