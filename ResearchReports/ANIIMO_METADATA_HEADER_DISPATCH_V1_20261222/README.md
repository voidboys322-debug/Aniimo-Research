# Aniimo Metadata Header Dispatch Trace

This read-only investigation traces the metadata header dispatch routine and the two type handlers it calls, then locates executable references to selected metadata global structures. It does not modify the game installation.

Run RUN_METADATA_HEADER_DISPATCH.ps1 in Windows PowerShell 5.1 after syncing main. The runner uses the existing local GameAssembly.dll, Python 3.11 and Capstone dependency folder, writes reports, checks file-size limits, commits only this folder, pushes, verifies local/remote HEAD, and copies a concise result to clipboard.
