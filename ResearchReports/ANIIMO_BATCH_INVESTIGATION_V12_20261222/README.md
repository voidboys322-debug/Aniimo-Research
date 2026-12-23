# Aniimo V12 — Full Function Xref

Performs a bounded Capstone disassembly pass over the PE exception-function table (all valid function entries, with a 128 KiB maximum per function). Records only RIP-relative references to selected Unity method-name strings and direct calls to selected metadata helpers. This is designed to find native code that references the Zstd decompression method, ComputeShader.SetFloat, Material/PropertyBlock.SetFloat, Terrain detail-density setters, and reverse callers of typed metadata/copy/cache functions.

The scan is read-only and does not modify game files. It writes a compact xref report and summary. Runtime usage is not proven by a method-name string xref alone; interpret results as native registration/metadata/code references and inspect the owners before concluding a method is called.
