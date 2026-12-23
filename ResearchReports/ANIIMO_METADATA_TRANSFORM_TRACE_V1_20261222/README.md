# Aniimo Metadata Transform Trace V1

Focused static analysis of five helper routines called by the metadata header initializer at RVA 0x55CBE0: 0x58E9D0, 0x56BE70, 0x56BC30, 0x56BA50, and 0x56C330.

The script identifies direct E8 callers from the PE .text section, resolves their containing functions using .pdata, disassembles the five targets, and records bounded call-site context for each caller. It uses mmap and does not modify game files.

Run RUN_TRANSFORM_TRACE.ps1 in Windows PowerShell 5.1. The runner synchronizes with fast-forward only, refuses to publish unrelated local commits, enforces the 100,000,000-byte per-file ceiling, and verifies local/remote HEAD after push.
