ANIIMO RESEARCH — V28
IL2CPP icall signature / cached pointer trace
================================================

Objetivo
--------
A V27 demonstrou que alguns proprietarios de propriedades (por exemplo,
GenerateCount) resolvem Shader.PropertyToID(System.String): o nome da
propriedade e convertido em ID. O slot que recebeu o ponteiro da funcao de
resolucao nao deve ser confundido com SetFloat/SetInt/SetVector.

A V28 resolve a assinatura textual de cada chamada a il2cpp_resolve_icall,
identifica a celula global onde o ponteiro retornado e armazenado e procura
todas as referencias a essas celulas no codigo nativo. Tambem registra
chamadas diretas aos wrappers conhecidos.

Etapas
------
1. Varre as funcoes .pdata e encontra chamadas ao resolver IL2CPP.
2. Recupera a assinatura C# passada em RCX por LEA RIP-relative.
3. Identifica a celula RIP-relative que recebe o ponteiro retornado.
4. Procura em todas as funcoes os acessos a cada celula de cache e registra
   quando o ponteiro carregado e seguido por uma chamada indireta.
5. Cruza os proprietarios com as strings de shader/vegetacao decodificadas
   na V26, priorizando os proprietarios conjuntos e strings de maior sinal.
6. Registra chamadas diretas aos wrappers ComputeShader e Vegetation ja
   identificados nas investigacoes anteriores.
7. Publica os relatorios e valida os hashes local/remoto.

Arquivos produzidos
-------------------
01_ICALL_SIGNATURE_AND_CACHE_MAP_V28.txt
  Assinaturas exatas, enderecos das celulas de cache e quantidade de usos.

02_VEGETATION_ICALL_AND_CACHE_USAGE_V28.txt
  Desmontagem dos proprietarios de strings de grama/vegetacao com assinatura
  do resolver, celula de cache e referencias/chamadas indiretas anotadas.

03_ICALL_SIGNATURE_RESOLUTION_V28.csv
  Um registro por chamada ao resolver com assinatura, celula e chamada indireta.

04_ICALL_CACHE_CELL_NATIVE_USES_V28.csv
  Referencias nativas as celulas de cache e chamadas indiretas subsequentes.

05_DIRECT_WRAPPER_CALLS_V28.csv
  Chamadas diretas aos wrappers conhecidos.

SUMMARY.txt
  Contagens, hashes, tempos e caminhos de saida.

Entradas obrigatorias
---------------------
GameAssembly.dll — SHA-256 previamente validado.
V26 CSV + SUMMARY — RUN_20261223_005909.
V20 integrated native xref — 01_INTEGRATED_NATIVE_XREF_V20.txt.
V27 SUMMARY — RUN_20261223_011241.

Seguranca
---------
- Leitura estatica da GameAssembly.dll e dos relatorios publicados.
- Nao abre nem escreve na memoria do processo Aniimo.
- Nao modifica arquivos do jogo, configuracoes, Steam ou Windows.
- Nao requer que o jogo esteja aberto.
- Runner compativel com Windows PowerShell 5.1.
- Arquivos acima de 100.000.000 bytes impedem a publicacao.
- Commit/push apenas da nova pasta de resultados, sem force push.
