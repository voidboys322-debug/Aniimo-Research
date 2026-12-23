# Aniimo V14 — Caller and Pointer Xrefs

Scans the PE function table for direct calls and RIP-relative references to the 26 V13 wrapper/function entry RVAs. Also searches non-executable PE sections for 64-bit VA and 32-bit RVA pointer candidates. Data-section hits are heuristic only and are not proof of invocation.

Read-only. The runner validates repository state and 100 MB file limits, publishes the report, verifies local/remote commit equality, and copies the summary to the clipboard.
