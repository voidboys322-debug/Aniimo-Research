# Aniimo Batch Investigation V11

One local run produces four independent reports plus a summary:
1. Metadata parser/resolver call graph, with two direct-call layers and a 220-owner cap.
2. PE section/import inventory and focused ASCII strings for metadata, memory mapping, cryptography/compression and vegetation.
3. Vegetation shader evidence, including prior extracted HLSL in the known local folder and the repository shader research report.
4. Cross-correlation, evidence boundaries and prioritized next targets.

Read-only: never patches GameAssembly.dll, global-metadata.dat or bundles. Requires Python 3.11, Capstone and the local GitHub clone. The PowerShell 5.1 runner preserves unrelated untracked files, blocks tracked modifications, checks per-file and total batch size against 100,000,000 bytes, commits only this report folder, pushes, verifies local/remote HEAD equality and copies the summary using clip.exe.
