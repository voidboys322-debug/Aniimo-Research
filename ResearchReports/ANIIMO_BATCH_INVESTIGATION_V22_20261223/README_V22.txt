ANIIMO V22 - CORRECTED PROPERTY TRACE
====================================

PURPOSE
-------
V22 corrects the RVA-to-file-offset error in V21 and performs one focused
static trace of the five ComputeShader.SetFloat calls in GameAssembly.dll.

IMPORTANT CORRECTION
-------------------
The five data locations in V20 are RVAs, not raw file offsets. For example:
  RVA 0x6FCB228 -> FILE 0x6FC8C28
V21 read the DLL using the RVA as a file offset. Its token values, occurrence
count, and hash/name matches must therefore not be treated as valid evidence.

CALL ORDER IN NATIVE FUNCTION 0x1C49BE0
--------------------------------------
1. RVA 0x6FCB2A8
2. RVA 0x6FCB2B8
3. RVA 0x6FCB2C8
4. RVA 0x6FCB2D8
5. RVA 0x6FCB228

EXPECTED ZERO-EXTENDED QWORD VALUES FROM V20
-------------------------------------------
Each 64-bit slot contains one tagged 32-bit value followed by a zero DWORD.
The next tagged value is in the following 8-byte slot, not in the upper
half of the same QWORD.
0x6FCB2A8: 0x00000000A00126BD (padding DWORD = 0)
0x6FCB2B8: 0x00000000A0012B77 (padding DWORD = 0)
0x6FCB2C8: 0x00000000A0012615 (padding DWORD = 0)
0x6FCB2D8: 0x00000000A0010539 (padding DWORD = 0)
0x6FCB228: 0x00000000A0012FE7 (padding DWORD = 0)

The wrapper at RVA 0x4451050 receives a full QWORD in RDX and passes it
unchanged in RCX to a first dynamically resolved helper. The helper's EAX
return is copied into EBX. The wrapper then resolves the internal call
UnityEngine.ComputeShader.SetFloat(System.Int32,System.Single), places that
helper return in EDX, preserves XMM2 as the float argument, and tail-jumps
to SetFloat. Neither original DWORD can therefore be called the final
property nameID. V22 reports the helper method-name string so its behavior
can be identified before assigning names to the five parameters.

EXECUTION
---------
Requirements:
- Python 3.11
- Capstone 5.x installed in the existing DEPS directory
- The exact GameAssembly.dll and global-metadata.dat versions validated by SHA-256

In PowerShell 5.1:
  $Repo="E:\Aniimo_Lab\GitHubUpload"
  git -C $Repo fetch origin
  git -C $Repo pull --ff-only origin main
  & "$Repo\ResearchReports\ANIIMO_BATCH_INVESTIGATION_V22_20261223\RUN_ANIIMO_V22.ps1"

The runner creates one timestamped output folder, checks file-size limits,
publishes only that output folder, verifies local/remote commit hashes, and
copies the final summary using clip.exe. Unstaged changes elsewhere in the
repository are not added to the V22 commit; staged changes block execution.

READ-ONLY GUARANTEE
-------------------
GameAssembly.dll, global-metadata.dat, asset bundles, and Player.log are read
only. V22 writes only its timestamped report folder inside the research repo.

INTERPRETATION
--------------
Low-16 hash candidates are not property-name proof because collisions are
possible. A property is identified only when its argument flow and the
matching shader/resource reflection agree.

Keep these systems separate:
- VegetationCull._DensityScale ($Globals byte offset 32)
- Unity Terrain detail density
- SegmentGrassInstanceDataGenerator.GenerateCount
