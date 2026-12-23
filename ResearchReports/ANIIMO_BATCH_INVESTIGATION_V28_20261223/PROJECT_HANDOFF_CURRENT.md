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
- V28 initial zero resolver counts were caused by an incorrect Capstone decode base address. The corrected analyzer passed Python 3.11 CI (`51249677390`) and the full local scan completed in `RUN_20261223_014602`: 54,892 resolver sites, 4,897 signatures/cache cells, 109,597 cache-reference rows, 50 custom cache/reload string xrefs in 30 owners, and zero decode errors. The result was reread from GitHub and summarized in `V28_RESULT_REVIEW_20261223.md`. The strongest vegetation compute path is owner `0x1EE4BD0` (FindKernel / SetInt / SetVector_Injected / Dispatch for `GroupInstanceCompress`, `SortInstanceCompress`, `GenerateLeafAABBCompress`).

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
- Latest full scan: `RUN_20261223_014602`; summary and detailed outputs are in the repository. Review: `V28_RESULT_REVIEW_20261223.md`.
- V28 also resolved Unity API wrappers for AssetBundle unload/load and Resources unload methods. Their owner RVAs are in `03_ICALL_SIGNATURE_RESOLUTION_V28.csv`. A resolved ICall inside a managed wrapper does not prove that wrapper is used for vegetation; V29 traces callers and method-pointer references.

## V29 focused unload/reload call graph

- Analyzer: `ResearchReports/ANIIMO_BATCH_INVESTIGATION_V29_20261223/aniimo_v29_assetbundle_callgraph.py` (blob `3ef6d13cfe3ad22c40f5e254c0aa80f0309e03ea`).
- Runner: `ResearchReports/ANIIMO_BATCH_INVESTIGATION_V29_20261223/RUN_ANIIMO_V29.ps1` (blob `bd8f562582f0955061527bf82eecc01218fb94b2`).
- CI workflow: `.github/workflows/aniimo-v29-validation.yml`; successful run `51251232413`.
- CI output: Python 3.11.18 syntax/compile passed; 9 API labels and 21 API-owner rows parsed; 29 custom xrefs parsed; all 7 selected V26 vegetation owners confirmed. See `V29_PRE_EXECUTION_VALIDATION_20261223.txt`.
- V29 scans direct calls to AssetBundle/Resources/custom-cache/vegetation method owners, RIP-relative references to target function entries, and absolute QWORD pointer slots in `.rdata` / `.data`. It emits targeted disassembly plus direct-caller context.
- The CI validates syntax and evidence parsing only. The full scan needs the user's local GameAssembly.dll and has not run yet.
- Expected reports: `01_TARGET_METHOD_OWNERS_V29.csv`, `02_DIRECT_CALL_GRAPH_V29.csv`, `03_RIP_FUNCTION_REFERENCES_V29.csv`, `04_METHOD_POINTER_SLOTS_V29.csv`, `05_CUSTOM_TARGET_XREFS_V29.csv`, `06_TARGET_AND_CALLER_DISASSEMBLY_V29.txt`, and `SUMMARY.txt`.

## Next actions (perform in one batch where possible)

1. Run `ResearchReports\ANIIMO_BATCH_INVESTIGATION_V29_20261223\RUN_ANIIMO_V29.ps1` once from the local clone. It syncs main, verifies the DLL hash, validates Python/Capstone, scans and publishes reports.
2. Read all V29 reports from `main`; distinguish direct calls from pointer references and method-table entries.
3. Determine whether any caller chain connects vegetation/terrain loading to AssetBundle unload/reload or Resources unload. Do not infer a chain if no direct evidence exists.
4. Preserve the requirement: reload edited existing assets without deleting original files or persistent disk caches. Do not execute unload/reload calls.

## User workflow preferences

- Keep chat responses short; put technical detail, logs, scripts, and reports in this repository and read/verify them there.
- Batch the maximum useful analysis into one pass. Avoid repeated small script cycles.
- PowerShell scripts must be single-paste, PowerShell 5.1 compatible, preflight Python syntax, and copy final output using `clip.exe` (not `Set-Clipboard`).
- Keep original game files untouched. No file above 100,000,000 bytes in Git. Verify remote publication and hashes.
