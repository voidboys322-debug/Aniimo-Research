# Aniimo V28 — leitura consolidada do último resultado

Data: 2026-12-23  
Execução analisada: `RUN_20261223_014602`  
DLL SHA-256: `74504bbf1935d68c1d534387350cfc8a162c9d94451f5fad2aaafda8b54cd242`

## Resultado da varredura

- 383.875 funções / 22.566.937 instruções em cada passagem.
- 0 erros de decodificação nas duas passagens.
- 54.892 locais de resolução ICall; 4.897 assinaturas/células.
- 109.597 referências a células ICall.
- 57 rótulos customizados de cache/recurso; 50 xrefs nativos em 30 donos.
- 5 chamadas diretas a wrappers ComputeShader, todas no dono `0x1C49BE0`.
- Análise estática e somente leitura; nenhuma operação de unload/reload foi executada.

## Achado de vegetação confirmado

O dono `0x1EE4BD0` é um caminho real de compute shader para compressão de instâncias/folhas. O fluxo resolve e chama indiretamente `ComputeShader.FindKernel`, `SetInt`, `SetVector_Injected` e `Dispatch`, associado aos kernels:

- `GroupInstanceCompress`
- `SortInstanceCompress`
- `GenerateLeafAABBCompress`

Esse é o achado mais concreto de execução de compute relacionado à vegetação nesta V28.

Correção importante de classificação: os donos `0x1F0AB20` (SegmentGrass / GenerateCount) e `0x1EC5480` (vegetation culling) resolvem `Shader.PropertyToID(System.String)`. Isso inicializa IDs de propriedades; não comprova, nesses donos, chamadas de setters ou dispatch do ComputeShader.

As cinco chamadas diretas ao wrapper `ComputeShader.SetFloat(string,float)` pertencem a `0x1C49BE0` e correspondem a propriedades de tone mapping/EXR (`_Slope`, `_Toe`, `_Shoulder`, `_BlackClip`, `_WhiteClip`), não à vegetação.

## Achados de unload e reload

O V28 identificou assinaturas Unity reais no mapa ICall:

- `Resources.UnloadUnusedAssets()`: 4 locais de resolução.
- `ResourcesAPIInternal.UnloadAsset(Object)`: 2.
- `Resources.UnloadAssetImplResourceManager(Object)`: 1.
- `AssetBundle.Unload(Boolean)`: 3.
- `AssetBundle.LoadFromFile`, `LoadFromFileAsync`, `LoadAsset` e `LoadAssetAsync`: locais de resolução também encontrados.

Há uma sequência de carregamento real por `AssetBundle.LoadFromFile` no dono `0x5561790`; a assinatura está resolvida e há chamada indireta registrada. Isso oferece uma trilha concreta para investigar recarga a partir do arquivo existente.

Limite da evidência: resolver uma assinatura e encontrar um callsite não prova que a chamada ocorre no momento desejado, nem identifica por si só o AssetBundle de terreno/grama. `Resources.UnloadUnusedAssets` também não garante substituição de objetos que continuam referenciados. `AssetBundle.Unload(Boolean)` exige entender o argumento e o ciclo de vida dos objetos antes de considerar qualquer uso.

## O que os nomes customizados significam — e o que não significam

- `ClearCacheFiles`, `ClearCacheTree`, `ClearCache`, `ClearResCachePolicies`, `RemoveInstanceToCache`, `PreLoadInstance` e `UnLoadAllRes` aparecem em donos com padrão de registro/ligação de funções (sequências repetidas de helpers). A referência à string não prova que a ação foi executada.
- `ClearCacheFiles` e `ClearCacheTree` não foram demonstrados como caminho de recarga de assets; não devem ser usados.
- `ClearCacheResource:` em `0x5617807` é uma string de log dentro de um loop de processamento; não identifica, isoladamente, uma API segura para chamar.
- As mensagens `ResLoad.UnloadAsset: ... failed` aparecem no dono `0x7662C0`, que tem lógica de lookup/controle de referências e caminhos de erro. É um candidato para rastrear o fluxo de unload customizado, mas os xrefs apontam para logs de falha, não para uma chamada pública comprovada.
- `ForceReleaseCache called before Clear` aparece em `0x1E0CCE0` e `0x21B88D0`, junto de transições de estado/limpeza de campos de objetos. Isso sugere liberação de estado em memória, mas não comprova que seja seguro invocar externamente nem que recarregue arquivos.
- Os xrefs `TerrainHeightCache/NormalCache-FromTerrain/FromVT` estão nos donos `0x1F04E20` e `0x1F06AB0`. São nomes de caches do pipeline de terreno/virtual texture; não são prova de cache persistente em disco.

## Conclusão prática

**Ainda não existe uma rotina customizada de unload + reload comprovadamente segura para usar.** O V28, porém, revelou duas trilhas que merecem o próximo rastreamento:

1. O ciclo Unity `AssetBundle.LoadFromFile` / `AssetBundle.Unload(Boolean)` e o caminho `Resources.UnloadUnusedAssets`, identificando donos, argumentos, referências e dependências do bundle de terreno/vegetação.
2. O fluxo customizado `ResLoad.UnloadAsset` / `ForceReleaseCache`, mapeando seus chamadores, condições de referência e eventuais chamadas de carregamento subsequentes.

Não chamar `ClearCacheFiles`, `ClearCacheTree`, `ClearCacheResource` ou operações de exclusão. Não modificar arquivos originais nem memória do processo. O objetivo continua sendo liberar somente objetos carregados e recarregar os mesmos arquivos já modificados, sem apagar arquivos ou caches persistentes.

## Arquivos-fonte lidos

Todos pertencem a `ResearchReports/ANIIMO_BATCH_INVESTIGATION_V28_20261223/RUN_20261223_014602/`:

- `SUMMARY.txt`
- `01_ICALL_SIGNATURE_AND_CACHE_MAP_V28.txt`
- `02_VEGETATION_ICALL_AND_CACHE_USAGE_V28.txt`
- `03_CACHE_RELOAD_OWNER_DISASSEMBLY_V28.txt`
- `03_ICALL_SIGNATURE_RESOLUTION_V28.csv`
- `04_ICALL_CACHE_CELL_NATIVE_USES_V28.csv`
- `05_DIRECT_WRAPPER_CALLS_V28.csv`
- `06_CUSTOM_CACHE_RELOAD_XREFS_V28.csv`
- `07_CACHE_RELOAD_TARGET_SUMMARY_V28.txt`

