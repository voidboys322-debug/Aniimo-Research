Focused Aniimo metadata-loader investigation.

Targets include the metadata initializer at RVA 0x519570, header initializer at 0x55CBE0, mapping helpers, and dynamic API resolver candidates. The script parses the PE import table to label IAT calls, extracts RIP-relative string references, and records call-site neighborhoods. It uses mmap and processes one function at a time.

Run RUN_LOADER_FOCUSED.ps1 in Windows PowerShell 5.1. The runner performs a guarded fast-forward sync, runs the analysis, checks the 100 MB/file limit, commits and pushes only this report folder, and verifies local/remote HEAD equality. The game binary is read-only.
