# Aniimo V17 — two-layer vegetation xref trace

Corrects V16's address-layer limitation. Reads the V15 non-executable pointer map and scans both each pointer cell's DATA_RVA and its TARGET address, plus the three exact vegetation/terrain strings. It records RIP-relative data references and direct CALL/JMP targets across GameAssembly.dll functions. Excludes .pdata pointer records. Read-only against game files.

Run in Windows PowerShell 5.1 after pulling main:
```powershell
$Repo="E:\Aniimo_Lab\GitHubUpload"
git -C $Repo fetch origin
git -C $Repo pull --ff-only origin main
& "$Repo\ResearchReports\ANIIMO_BATCH_INVESTIGATION_V17_20261222\RUN_ANIIMO_V17.ps1"
```

Requires the same Python 3.11 / Capstone setup as V15/V16. The runner checks Git state, per-file and batch size (<100,000,000 bytes), publishes, verifies local/remote commit equality, and copies the summary using clip.exe.
