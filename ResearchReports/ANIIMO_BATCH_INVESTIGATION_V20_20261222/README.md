# Aniimo V20 — Integrated investigation

This replaces the separate V19/V20-sized follow-up steps with one consolidated local run.

## Run

```powershell
$Repo="E:\Aniimo_Lab\GitHubUpload"
git -C $Repo fetch origin
git -C $Repo pull --ff-only origin main
& "$Repo\ResearchReports\ANIIMO_BATCH_INVESTIGATION_V20_20261222\RUN_ANIIMO_V20.ps1"
```

## What the single run does

1. Reuses V15, V17, V18, V11 and V13 reports; it does not repeat their individual workflows.
2. Builds one expanded target set from wrapper pointers, method-slot tables, relevant strings, prior xrefs and V17 owner functions.
3. Extracts method-slot-adjacent function/data pointers and the five qword data cells passed as RDX immediately before the five direct ComputeShader.SetFloat wrapper calls in caller RVA 0x1C49BE0.
4. Runs one full disassembly/xref pass over the GameAssembly function table, distinguishing RIP address/read/write references and direct calls/jumps.
5. Reads the values/windows around the method-slot tables, caller data cells and property-ID cells; disassembles key callers, writers and wrappers.
6. Parses extracted compute-shader kernel reflections, constant buffers, shader-property JSON, HLSL/assembly text, the asset index and selected small binary assets.
7. Searches relevant ASCII strings in GameAssembly and global-metadata, inventories vegetation/grass/terrain/shader-related game filenames, and reads relevant lines from Player.log when that optional file exists.

## Reports

- 01_INTEGRATED_NATIVE_XREF_V20.txt — combined native references, method-slot data, SetFloat property-ID cells and relevant function disassembly.
- 02_SHADER_ASSET_REFLECTION_V20.txt — compute-kernel reflection, constant-buffer parameters and extracted shader evidence.
- 03_METADATA_AND_RESOURCE_MAP_V20.txt — DLL/metadata identity, relevant strings and game resource filenames.
- SUMMARY.txt — counts and validation markers.

All game inputs are opened read-only. The runner verifies per-file and batch sizes below 100,000,000 bytes, stages only this V20 folder, pushes to main, fetches again and compares local and remote commit hashes.

## Interpretation guardrails

- VegetationCull.$Globals._DensityScale is a confirmed shader parameter at byte offset 32.
- Terrain detail density APIs and SegmentGrassInstanceDataGenerator.GenerateCount are separate candidates.
- The V20 scan is intended to resolve whether one of the five SetFloat property-ID cells maps to _DensityScale; it does not assume that mapping in advance.
