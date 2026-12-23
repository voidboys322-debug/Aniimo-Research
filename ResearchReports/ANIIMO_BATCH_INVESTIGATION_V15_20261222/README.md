# Aniimo V15 — Parallel Callgraph and Data Xrefs

Replaces the sequential V14 scan. A Windows-safe ProcessPoolExecutor scans the complete PE exception function table in parallel (up to 8 workers). At the same time, a separate thread searches non-executable PE sections for pointers to the V13 wrapper functions and wrapper-derived method/global slots.

The run also derives RIP-relative data references from all V13 wrappers, locates relevant vegetation/density strings in ASCII and UTF-16LE, finds code references to those data RVAs, and disassembles the highest-ranked matching owner functions with their outgoing direct calls.

All work is read-only against GameAssembly.dll. The PowerShell runner validates Git state and the 100 MB per-file/total-batch limits, publishes the report, verifies local/remote commit equality, and copies the concise summary to the clipboard.
