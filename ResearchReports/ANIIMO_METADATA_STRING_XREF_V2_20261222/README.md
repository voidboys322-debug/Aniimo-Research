Aniimo String XREF V2

V1 retained Capstone instruction objects for every function in a global function_cache. V2 uses a read-only mmap, disassembles one function at a time, stores only formatted context for matched references, releases instruction objects between functions, and writes periodic progress to PROGRESS.txt.

Run RUN_STRING_XREF_V2.ps1 in Windows PowerShell 5.1. It syncs the local repository, runs the analysis, enforces the 100 MB per-file limit, pushes results, and verifies local/remote HEAD equality. Game files are read-only.
