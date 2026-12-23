ANIIMO V23 - IL2CPP STRINGLITERAL RESOLUTION
===========================================

NEW FINDING
-----------
The five values 0xA001xxxx have the top-three-bit metadata usage type 5:
Il2CppMetadataUsageStringLiteral. They are encoded IL2CPP StringLiteral
usage tokens, not Shader.PropertyToID hashes and not runtime string pointers.

For the five values:
- 0xA00126BD
- 0xA0012B77
- 0xA0012615
- 0xA0010539
- 0xA0012FE7

The decoded string-literal index depends on metadata version:
- Pre-v27: low 29 bits.
- v27+: low bit is the uninitialized metadata marker; clear it and shift
  right one to obtain the string-literal index.

V23 tests both modes when the metadata header does not expose a conventional
version field. It validates table/data bounds and UTF-8 strings instead of
assuming an index interpretation.

WHY V22 SAW NO TOKEN IN METADATA
-------------------------------
The encoded usage token lives in GameAssembly.dll's writable .data slot.
The actual text is stored indirectly in global-metadata.dat's StringLiteral
table and StringLiteral data block. The standard IL2CPP resolver constructs
or retrieves an Il2CppString for the decoded index. V23 separately checks
whether these exact .data cells appear as metadata-usage destination pointers.

EXECUTION
---------
In PowerShell 5.1:
  $Repo="E:\Aniimo_Lab\GitHubUpload"
  git -C $Repo fetch origin
  git -C $Repo pull --ff-only origin main
  & "$Repo\ResearchReports\ANIIMO_BATCH_INVESTIGATION_V23_20261223\RUN_ANIIMO_V23.ps1"

The runner validates the exact DLL/metadata hashes, scans only the relevant
GameAssembly function and data region, finds candidate metadata literal
tables, reports references to the five metadata destination cells, publishes
only the new output folder, verifies remote/local hashes, and copies summary
using clip.exe.

READ ONLY
---------
GameAssembly.dll, global-metadata.dat, asset bundles, and Player.log are
opened read-only. Only the timestamped report folder is written.
