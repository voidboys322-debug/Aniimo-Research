# Aniimo V16 — Vegetation Pointer Consumer Trace

Consumes the V15 report and extracts runtime-relevant pointer slots for vegetation-culling, terrain-density and compute-shader wrappers. Excludes .pdata exception metadata from pointer-slot candidates. Scans all PE functions in parallel for RIP-relative references to those slot addresses and selected exact class/property-name strings. Explicitly identifies indirect CALL/JMP instructions that reference a slot, ranks caller functions by indirect dispatch evidence, and disassembles up to 500 owners.

Read-only against the game. Requires the V15 report locally. PowerShell runner validates repository state and file-size limits, publishes, verifies local/remote commit hashes, and copies summary to clipboard.
