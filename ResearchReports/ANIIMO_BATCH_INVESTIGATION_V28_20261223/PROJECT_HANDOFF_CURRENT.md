# Aniimo vegetation / asset reload investigation — current handoff

Updated: 2026-12-23  
Source of truth: this repository, branch `main`. Do not rely on older chat summaries when repository evidence differs.

## Objective and safety boundary

Determine how to make Aniimo release already-loaded vegetation/terrain resources and reload the existing on-disk assets after the user edits those assets to become transparent. The user does **not** want files or persistent caches deleted.

- Static analysis only unless a later step is explicitly approved.
- Never write to the game process or modify original game files.
- Do not invoke broad cache-clearing functions. Names such as `ClearCacheFiles`, `ClearCacheResource`, `ForceReleaseCache`, and `ClearCacheTree` may delete persistent data.
- A string's presence is not proof that its function is called or safe.
- Distinguish releasing in-memory objects from deleting disk cache and from reloading assets.
- Do not claim that an operation is safe until its callers, implementation, and side effects are established.

## Environment / fingerprints

- Repository: `https://github.com/voidboys322-debug/Aniimo-Research`, branch `main`.
- User's local clone: `E:\Aniimo_Lab\GitHubUpload`.
- Game: `E:\Program Files (x86)\Steam\steamapps\common\Aniimo`.
- `GameAssembly.dll` SHA-256: `74504bbf1935d68c1d534387350cfc8a162c9d94451f5fad2aaafda8b54cd242`.
- `global-metadata.dat` SHA-256: `213773df1df2feaba74e75252a5823a3fa3a26e161ed6798935054ce9e60ddff`.
- Unity: 2022.3.62f1; Python 3.11; Capstone 5.x.
- Player log: `C:\Users\milto\AppData\LocalLow\Aniimo\Aniimo\Player.log`.

## Established technical findings

### Vegetation controls are not interchangeable

- `ComputeShader_VegetationCull`: `$Globals` is 48 bytes; `_FadeCurve` offset 0; `_DensityScale` offset 32. Culling shader multiplies fade curve by density scale before pseudo-random visibility test.
- `SegmentGrassInstanceDataGenerator`: kernels `GenerateInstanceDataGlobal` and `GenerateInstanceDataPerFrame`; `$Globals` is 96 bytes; `GenerateCount` offset 92, with color/width/bend/rotation/wind parameters.
- Terrain detail density, VegetationCull `_DensityScale`, and SegmentGrass `GenerateCount` are three separate controls.

### IL2CPP / native analysis

- Full native scan: 383,875 functions; 22,566,937 instructions; zero decode errors.
- V21 RVA/file-offset analysis was invalid; do not use its results.
- V24 live read-only metadata decoding: 39/39 decoded strings; five tone-mapping names (`_Slope`, `_Toe`, `_Shoulder`, `_BlackClip`, `_WhiteClip`), not vegetation.
- V25: 53,615 type-5 metadata slots; 53,429 decoded strings; 261 grass/vegetation string matches; 53 density matches.
- Relevant strings include `XRenderVegetationDensity`, `vegetationDensityScale={0:F3}`, `_FoliageVoxel_GrassParticlesPerVoxel`, `_VegetationScale_*`, `m_EnableVegetation`, `SetVegetationShow`, `SetVegetationVisible`, `VegetationCullCB`, `SegmentGrass`.
- V26 static xref scan: 383,875 functions; 22,566,937 instructions; 1,827 semantic string xrefs; 1,053 semantic string owners; 144 joint owners; 92 high-signal owners.
- Key owners: `0x1EC5480` culling/property identifiers; `0x1ECCD30` instance/index/transform buffers; `0x1EE4BD0` leaf AABB/sort/group compression; `0x1F0AB20` SegmentGrass instance buffers and GenerateCount; `0x52994D0` vegetation scaling distance/maximum scale.
- V27 established that owner `0x1F0AB20` resolves `Shader.PropertyToID(System.String)` for grass-related property names. This is property-ID initialization, not proof of ComputeShader setter invocation. The cached pointer at `0x73CA048` must not be misclassified as a ComputeShader call.
- V27 found five direct calls to wrapper `0x4451050`, all in `0x1C49BE0`; their strings are EXR/tone-mapping properties, not vegetation.
- V28 initial zero resolver counts were caused by incorrect Capstone decode base address. The source was patched and then validated by an automated Python 3.11 GitHub Actions run (`51249677390`), which passed `ast.parse` and `compile` on the exact committed analyzer. The same CI run confirmed two real resolver calls in anchor owner `0x8799C0` and four direct V26 RIP_READ references for the terrain/VT labels. Full binary analysis is still pending. See `V28_PRE_EXECUTION_VALIDATION_20261223.txt`.

### Virtual texture and cache strings

- Terrain/VT labels: `TerrainHeightCache-FromTerrain`, `TerrainNormalCache-FromTerrain`, `TerrainHeightCache-FromVT`, `TerrainNormalCache-FromVT`; owners noted: `0x1F04E20` (FromTerrain), `0x1F06AB0` (FromVT).
- These may describe memory/GPU-side terrain caches, not disk cache.
- Custom resource/cache labels include `UnityAssetTable.UnloadAsset`, `UnityAssetTable.LoadAssetAsync`, `ResLoad.UnloadAsset`, `ClearCacheFiles`, `ClearCacheResource`, `ClearCacheTree`, `ForceReleaseCache`, `ClearResCachePolicies`, `XFilePackManager: UnloadUnusedAssets`, `SetTextureByUrlWithDiskCache`, `RemoveInstanceToCache`, and `PreLoadInstance`.
- V28 tracks 57 custom cache/reload strings. Presence alone does not identify live call paths or side effects.

## Current V28 files and status

- Analyzer: `ResearchReports/ANIIMO_BATCH_INVESTIGATION_V28_20261223/aniimo_v28_icall_signature_cache_trace.py`.
- Runner: `ResearchReports/ANIIMO_BATCH_INVESTIGATION_V28_20261223/RUN_ANIIMO_V28.ps1`.
- Latest pre-validation analyzer blob SHA: `8ddfcee16df608823824d72f03624483427194aa` (source unchanged by the CI/docs commits).
- Analyzer: 404 lines / 26,025 characters; actual Python 3.11.18 syntax and compile validation passed in GitHub Actions run `51249677390`.
- CI workflow: `.github/workflows/aniimo-v28-validation.yml`; latest workflow blob SHA `b0ef759d29e2f57f9a97be125046125609918f60`.
- Validation report: `ResearchReports/ANIIMO_BATCH_INVESTIGATION_V28_20261223/V28_PRE_EXECUTION_VALIDATION_20261223.txt`.
- Static evidence tests passed: V25 target strings 4/4; V26 native RIP_READ xrefs 4/4; V27 resolver calls in owner `0x8799C0` exactly 2.
- The latest full V28 scan output has **not** yet been received. Earlier local runs failed on indentation at lines 216 and 236; both fixes are now covered by CI syntax validation.
- The analyzer/runner are unchanged by the CI/docs additions. The local runner performs a fast-forward sync, hash-checks GameAssembly.dll, parses Python syntax again, executes the scan, commits reports, pushes, and verifies local/remote hashes.

## Next actions (perform in one batch where possible)

1. Have the user run the existing V28 runner exactly once from the local clone; it automatically fast-forwards from `origin/main`, checks the binary hash, syntax-checks Python 3.11, analyzes, publishes reports, and verifies local/remote commit hashes.
2. Read the newly published V28 `SUMMARY.txt`, `01_ICALL_SIGNATURE_AND_CACHE_MAP_V28.txt`, `02_VEGETATION_ICALL_AND_CACHE_USAGE_V28.txt`, `03_CACHE_RELOAD_OWNER_DISASSEMBLY_V28.txt`, `07_CACHE_RELOAD_TARGET_SUMMARY_V28.txt`, and CSV files directly from `main`.
3. Prioritize native callers and indirect invocation sites for unload/load/cache methods. Classify each path as in-memory release, asset reload, cache-policy mutation, or persistent disk mutation. Identify narrow safe reload options; do not execute them.
4. Keep the user's central requirement: reload modified existing files without deleting them or persistent cache contents.

## User workflow preferences

- Keep chat responses short; put technical detail, logs, scripts, and reports in this repository and read/verify them there.
- Batch the maximum useful analysis into one pass. Avoid repeated small script cycles.
- PowerShell scripts must be single-paste, PowerShell 5.1 compatible, preflight Python syntax, and copy final output using `clip.exe` (not `Set-Clipboard`).
- Keep original game files untouched. No file above 100,000,000 bytes in Git. Verify remote publication and hashes.
