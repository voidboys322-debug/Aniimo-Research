# Aniimo SegmentGrass patch — execução reportada pelo usuário

**Data da execução:** 2026-12-23 02:39:30  
**Script:** `RUN_GRASS_NUKE_DIRECT.ps1`  
**Versão:** `2026-12-23-R2-NATIVE-REPLACEFILEW`  
**Commit do instalador:** `f7f747a8517819e54b9698d3e36caad20c70b9d3`  
**SHA-256 do script baixado:** `CE99B40A797500913CFFE8C28F7BDAF3F8500E38BA83562AFA4E450C74BCCE18`

## Resultado

O usuário reportou no console:

- `SOURCE_PREFLIGHT=PASS (3/3 exact size and SHA-256)`
- `DIRECT_REPLACE_PREFLIGHT=PASS (ReplaceFileW; backup=NULL; no backup created)`
- UnityPy `1.25.4`
- Os três bundles foram preparados, reabertos e passaram a validação (`RELOAD=PASS`).
- `STAGED_OUTPUTS=PASS (3/3 rebuilt, reopened and hash-checked)`
- `INSTALLATION=PASS`
- `BUNDLES_REPLACED=3`
- `AUTOMATIC_BACKUP_CREATED=FALSE`

## Bundles substituídos

| Bundle | Tamanho original | SHA-256 original | SHA-256 após patch | Renomes | Reload |
|---|---:|---|---|---:|---|
| `allshaders_cs_r_0f31810f2733bb60e95915dd855746c0.uab` | 763178 | `018474cbda8f739078aa1a653b8746f215b365e197266c9d7bb52e75567480bc` | `d4a810d87c076f525f077233ef4be21a44996e74713df2e8643b0f6a493942c4` | 4 | PASS |
| `allshaders_cs_l_5c1dae35c80aa8e779cddece14c41dd9.uab` | 624506 | `a4a8946494236540f49d553e53df01aaebb518a9022c5812925d7fd456989283` | `6584ef06ac7bcabdc5504e9817f40ccb1c487e49355ce1aa0e123fd7e828b08a` | 2 | PASS |
| `allshaders_cs_0_50681c9c1ea5fe7f0f5b5d5b16dbbdce.uab` | 1140988 | `2b6fc663f8b412cd318d0dfd1b247420efacd93ecb9339b0193faa15a1ac3d5a` | `abee23fda17198c0431bdd0b6c3e92e536fbf1241cd6dc3cc9c06a80a6790ba4` | 2 | PASS |

## Interpretação e limitações

- O patch altera nomes de parâmetros refletidos nos metadados dos shaders; não altera o bytecode DXBC.
- As validações de reconstrução e reabertura passaram, mas isso não comprova que a grama será suprimida em tempo de execução.
- O efeito visual ainda precisa ser observado no jogo, em um modo de teste permitido pelo próprio jogo.
- Não foi criado backup automático, conforme solicitado pelo usuário.
- O usuário deve manter disponível seu backup externo. Se o jogo acusar falha de integridade, não tentar contornar anti-cheat; fechar o jogo e restaurar os arquivos originais.
- Não foi feita verificação independente do disco local; os hashes e o sucesso de instalação acima são transcritos da saída fornecida pelo usuário.

**Próxima validação:** observar se a grama procedural mudou na mesma área usada como referência, sem entrar em partidas/servidores online com os arquivos modificados.
