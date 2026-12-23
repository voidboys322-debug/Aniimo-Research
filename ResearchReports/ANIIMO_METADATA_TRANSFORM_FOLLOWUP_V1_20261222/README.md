# Aniimo Metadata Transform Follow-up

Purpose: extend the metadata-loader helper trace beyond split .pdata boundaries and inspect callers/dependencies of allocation, comparison, and hash-table helpers.

## Run
Execute RUN_METADATA_TRANSFORM_FOLLOWUP.ps1 in Windows PowerShell 5.1 after syncing the repository. The runner analyzes the local GameAssembly.dll read-only, writes compact reports in this folder, commits only this folder, pushes to main, verifies local/remote HEAD equality, and copies a concise result to the clipboard.

## Safety
- Reads GameAssembly.dll only; never modifies game files.
- Requires Python 3.11 and the existing Capstone dependency folder.
- Refuses staged changes and files over 100,000,000 bytes.
- Uses fast-forward-only synchronization and does not force push.

## Targets
Examines RVAs 0x58E9D0, 0x56BE70, 0x56BC30, 0x56BA50, 0x56C330 and supporting routines 0x57CAD0, 0x58E0F0, 0x58E160, 0x510960, 0x5109E0, 0x56C0A0, 0x56BF70, 0x56C160, 0x5BD760 and 0x5B63D0. It also decodes an extended window after 0x58E9D0 because the first .pdata range ended before its conditional branch target.
