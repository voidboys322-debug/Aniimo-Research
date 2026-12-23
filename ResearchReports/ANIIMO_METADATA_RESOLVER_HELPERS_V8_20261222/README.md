# Aniimo metadata resolver helpers V8

Read-only Capstone disassembly of the explicit 15 resolver/helper targets and 10 parser/loader roots. Unlike V7, this version does not expand the report with owners inferred from raw E8 byte-pattern hits, which can match bytes inside unrelated instructions/data and explode into tens of thousands of false-positive owners. It records exact direct calls only after instruction decoding. The runner checks repository cleanliness, enforces the 100,000,000-byte per-file limit, pushes, verifies local/remote HEAD equality, and copies the summary with clip.exe.
