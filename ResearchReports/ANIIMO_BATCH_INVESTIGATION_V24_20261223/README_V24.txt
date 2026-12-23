ANIIMO V24 - METADATA USAGE POINTER TABLE + LIVE STRING SLOTS
==============================================================

Purpose
-------
V23 found 39 encoded type-5 (StringLiteral) tokens in the same .data
neighborhood, but only tested pointer references for five focus cells.
V24 expands the pointer search to every aligned type-5 qword slot in that
region, groups .rdata -> .data pointers, and checks whether a pointer run
has a reference to its start (possible registration structure).

Most useful addition: optional read-only process memory inspection.
If Aniimo is already open, the PowerShell runner detects its PID and the
Python script locates GameAssembly.dll in that process. It reads the 39
slot qwords using PROCESS_VM_READ and, when a slot contains a plausible
Il2CppString pointer, tests the standard x64 object layout:
  length at object + 0x10
  UTF-16 characters at object + 0x14

No OpenProcess write permission is requested and no WriteProcessMemory
or other memory-writing API is called.

Run
---
Recommended: open Aniimo and enter a loaded scene first, then run in
PowerShell 5.1:

  $Repo="E:\Aniimo_Lab\GitHubUpload"
  git -C $Repo fetch origin
  git -C $Repo pull --ff-only origin main
  & "$Repo\ResearchReports\ANIIMO_BATCH_INVESTIGATION_V24_20261223\RUN_ANIIMO_V24.ps1"

If Aniimo is closed, V24 still performs the static scan; live string rows
will be unavailable. Run again with the game open to attempt live reads.

Integrity and safety
--------------------
Exact known SHA-256 values are enforced for GameAssembly.dll and
global-metadata.dat. Input game files and process memory are read-only.
Only a timestamped report directory is written. All report files must
remain below 100,000,000 bytes. The runner publishes only its output folder,
fetches origin/main, verifies local/remote commit equality, and copies the
final summary through clip.exe.
