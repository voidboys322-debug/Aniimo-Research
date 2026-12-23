# Aniimo metadata resolver helpers V10

Read-only Capstone follow-up focused on parser, stream/buffer and typed-reference helpers identified in V9. It disassembles selected helper owners and their exact direct-call target owners (one additional call-graph layer), without scanning raw E8 bytes. Output is capped at 160 unique owners. The PowerShell 5.1 runner preserves unrelated untracked files, blocks tracked modifications, enforces the 100,000,000-byte file limit, publishes only this folder, verifies local/remote HEAD equality, and copies the concise summary with clip.exe.
