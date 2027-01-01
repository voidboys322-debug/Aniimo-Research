#!/usr/bin/env python3
"""GA110: helper semantics and indirect property-registry lineage. Static read-only."""
import argparse
import csv
import hashlib
import struct
from pathlib import Path

import GA90 as g
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import (
    X86_OP_IMM, X86_OP_MEM, X86_REG_RIP, X86_INS_CALL, X86_INS_JMP
)

BASE = 0x180000000
DLL_SHA = "2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA = "a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"

FOCUS = {
    0x17a7ad5: "FoliageVoxel property-ID registry candidate",
    0x17a7a00: "generator object initializer candidate",
    0x17a80b0: "generation dispatcher",
    0x17a8260: "generation callback",
    0x17a82e0: "mode-1 voxel builder",
    0x17a8750: "spatial sampler",
    0x17a8c10: "generation count gate",
    0x17a8d70: "generation fallback",
    0x17a9120: "GrowDensity route A",
    0x17a93a0: "GrowDensity route B",
}
HELPERS = {
    0x22d45b0: "property value application candidate",
    0x22d6e70: "property lookup candidate",
    0x22d34b0: "property operation/check candidate",
    0x2d5b30: "property/resource resolution candidate",
    0x6594e0: "float-to-integer conversion candidate",
    0x22d7750: "material/property operation candidate",
    0x22d8810: "vector/count operation candidate",
    0x22d85f0: "vector/count operation candidate",
    0x65e500: "scalar conversion/helper candidate",
}
PROPERTIES = {
    0x6ff2520: "_Blossom_GrowRange",
    0x6ff2558: "_Blossom_GrowGroupCount",
    0x6ff2570: "_GrowGroupCount",
    0x6ff2578: "_GrowDensity",
    0x6ff2580: "_GrowRange",
    0x6ff2588: "_FoliageVoxel_GrassParticlesPerVoxel",
    0x6ff2590: "_FoliageVoxel_FlowerParticlesPerVoxel",
    0x6ff2610: "_FoliageVoxel_VoxelCount",
}
TARGETS = {**FOCUS, **HELPERS}
TARGET_VALUES = {BASE + rva: rva for rva in TARGETS}
MAX_FILE = 100_000_000

def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()

def csvout(path, fields, rows):
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)

def code_section(secs, rva):
    for s in secs:
        if s["va"] <= rva < s["va"] + max(s["vs"], s["rs"]):
            return s["name"]
    return ""

def capture_context(insns, idx, before=10, after=3):
    out = []
    for j in range(max(0, idx-before), min(len(insns), idx+after+1)):
        x = insns[j]
        out.append((">>" if j == idx else "  ") + " %08X %-8s %s" %
                   (x.address-BASE, x.mnemonic, x.op_str))
    return "\n".join(out)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dll", required=True)
    ap.add_argument("--meta", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    dll, meta, out = Path(a.dll), Path(a.meta), Path(a.out)
    out.mkdir(parents=True, exist_ok=True)

    ds, ms = sha(dll), sha(meta)
    if ds != DLL_SHA:
        raise SystemExit("GAMEASSEMBLY_HASH_CHANGED=" + ds)
    if ms != META_SHA:
        raise SystemExit("METADATA_HASH_CHANGED=" + ms)

    f, m, secs, off, secname, imagebase = g.parse_pe(dll)
    if imagebase != BASE:
        raise SystemExit("IMAGE_BASE_MISMATCH")
    funcs, starts = g.pdata_functions(m, secs, off)
    sm = g.scripts_module(m, secs, off, secname)
    lookup, byidx, _ = g.method_map(m, sm, funcs, starts)

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    helper_map = []
    helper_disasm = []
    helper_owner_by_target = {}
    for target, role in HELPERS.items():
        owner = g.owner(target, funcs, starts)
        helper_owner_by_target[target] = owner
        if owner is not None:
            end, fileoff = funcs[owner]
            raw = m[fileoff:fileoff + end-owner]
            mode = "PDATA_OWNER"
            owner_size = end-owner
            method_indices = ",".join(map(str, lookup.get(owner, [])))
            base_rva = owner
        else:
            fileoff = off(target)
            if fileoff is None:
                raw = b""
            else:
                raw = m[fileoff:min(len(m), fileoff + 0x900)]
            mode = "RAW_BOUNDED"
            owner_size = 0
            method_indices = ""
            base_rva = target
        insns = list(md.disasm(raw, BASE + base_rva))
        if owner is None:
            stop = next((i+1 for i, x in enumerate(insns)
                         if x.mnemonic.lower() in ("ret", "retf", "int3", "ud2")), min(len(insns), 160))
            insns = insns[:stop]
        target_idx = next((i for i, x in enumerate(insns) if x.address-BASE == target), None)
        helper_map.append({
            "helper_rva": hex(target), "role": role, "section": secname(target),
            "owner_rva": hex(owner) if owner is not None else "",
            "owner_method_indices": method_indices, "owner_size": owner_size,
            "capture_mode": mode, "captured_instructions": len(insns),
            "target_offset_in_capture": hex(target-base_rva),
            "target_instruction_found": str(target_idx is not None).lower(),
        })
        helper_disasm.append("\n" + "="*88 + "\nHELPER_RVA=" + hex(target) +
                             " ROLE=" + role + " MODE=" + mode +
                             " OWNER=" + (hex(owner) if owner is not None else "NONE"))
        for i, x in enumerate(insns):
            mark = " <TARGET>" if x.address-BASE == target else ""
            helper_disasm.append("%08X %-8s %s%s" %
                                 (x.address-BASE, x.mnemonic, x.op_str, mark))

    # Find aligned static pointer cells containing exact addresses of focus/helper routines.
    static_pointer_rows = []
    pointer_cells = {}
    for s in secs:
        if s["name"] not in (".rdata", ".data"):
            continue
        lo = (s["raw"] + 7) & ~7
        hi = min(len(m), s["raw"] + s["rs"])
        for p in range(lo, hi-7, 8):
            value = struct.unpack_from("<Q", m, p)[0]
            target = TARGET_VALUES.get(value)
            if target is None:
                continue
            cell = s["va"] + p - s["raw"]
            pointer_cells[cell] = target
            static_pointer_rows.append({
                "section": s["name"], "cell_rva": hex(cell),
                "cell_va": hex(BASE+cell), "value": hex(value),
                "target_rva": hex(target), "target_role": TARGETS[target],
            })

    property_cell_set = set(PROPERTIES)
    pointer_cell_set = set(pointer_cells)
    code_cell_refs = []
    code_target_refs = []
    target_callers = []
    total_instructions = 0
    scanned_functions = 0
    focus_owner_starts = {g.owner(x, funcs, starts) for x in FOCUS}
    focus_owner_starts.discard(None)

    for n, (st, (end, fileoff)) in enumerate(sorted(funcs.items()), 1):
        insns = list(md.disasm(m[fileoff:fileoff+end-st], BASE+st))
        total_instructions += len(insns)
        scanned_functions += 1
        methods = ",".join(map(str, lookup.get(st, [])))
        for idx, ins in enumerate(insns):
            for op in ins.operands:
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    cell = ins.address + ins.size + op.mem.disp - BASE
                    if cell in pointer_cell_set:
                        target = pointer_cells[cell]
                        code_cell_refs.append({
                            "function_rva": hex(st), "method_indices": methods,
                            "site_rva": hex(ins.address-BASE), "cell_rva": hex(cell),
                            "target_rva": hex(target), "target_role": TARGETS[target],
                            "instruction": ins.mnemonic + " " + ins.op_str,
                        })
                    if cell in property_cell_set:
                        code_target_refs.append({
                            "ref_type": "PROPERTY_CELL", "function_rva": hex(st),
                            "method_indices": methods, "site_rva": hex(ins.address-BASE),
                            "target_rva": hex(cell), "target_role": PROPERTIES[cell],
                            "instruction": ins.mnemonic + " " + ins.op_str,
                        })
                    if cell in TARGETS:
                        code_target_refs.append({
                            "ref_type": "RIP_CODE_ADDRESS", "function_rva": hex(st),
                            "method_indices": methods, "site_rva": hex(ins.address-BASE),
                            "target_rva": hex(cell), "target_role": TARGETS[cell],
                            "instruction": ins.mnemonic + " " + ins.op_str,
                        })
                elif op.type == X86_OP_IMM:
                    imm = op.imm & 0xffffffffffffffff
                    target = TARGET_VALUES.get(imm)
                    if target is not None:
                        code_target_refs.append({
                            "ref_type": "IMMEDIATE_CODE_ADDRESS", "function_rva": hex(st),
                            "method_indices": methods, "site_rva": hex(ins.address-BASE),
                            "target_rva": hex(target), "target_role": TARGETS[target],
                            "instruction": ins.mnemonic + " " + ins.op_str,
                        })
            if ins.id in (X86_INS_CALL, X86_INS_JMP) and ins.operands and ins.operands[0].type == X86_OP_IMM:
                target_va = ins.operands[0].imm & 0xffffffffffffffff
                target = target_va - BASE
                if target in TARGETS:
                    target_callers.append({
                        "target_rva": hex(target), "target_role": TARGETS[target],
                        "caller_rva": hex(st), "caller_methods": methods,
                        "site_rva": hex(ins.address-BASE),
                        "branch_kind": ins.mnemonic.lower(),
                        "context": capture_context(insns, idx, 9, 3),
                    })
        if n % 30000 == 0:
            print("GA110_SCANNED_PDATA=" + str(n), flush=True)

    summary = [
        "ANIIMO GA110 PROPERTY HELPER SEMANTICS AND INDIRECT REGISTRY LINEAGE (STATIC READ ONLY)",
        "GAMEASSEMBLY_SHA256=" + ds,
        "METADATA_SHA256=" + ms,
        "P_DATA_FUNCTIONS=" + str(len(funcs)),
        "ALL_PDATA_FUNCTIONS_SCANNED=" + str(scanned_functions),
        "TOTAL_DECODED_INSTRUCTIONS=" + str(total_instructions),
        "SCRIPTS_METHOD_COUNT=" + str(sm["count"]),
        "SCRIPTS_METHOD_OWNERS=" + str(len(lookup)),
        "FOCUS_TARGETS=" + str(len(FOCUS)),
        "HELPER_TARGETS=" + str(len(HELPERS)),
        "HELPER_TARGETS_WITH_PDATA_OWNER=" + str(sum(1 for x in helper_map if x["owner_rva"])),
        "STATIC_POINTER_CELLS_TO_TARGETS=" + str(len(static_pointer_rows)),
        "CODE_REFERENCES_TO_STATIC_POINTER_CELLS=" + str(len(code_cell_refs)),
        "DIRECT_CALL_OR_JUMP_TARGET_ROWS=" + str(len(target_callers)),
        "DIRECT_OR_RIP_TARGET_REFERENCE_ROWS=" + str(len(code_target_refs)),
        "PROCESS_MEMORY_ACCESSED=FALSE",
        "PROCESS_MEMORY_WRITTEN=FALSE",
        "GAME_FILES_MODIFIED=FALSE",
        "UAB_FILES_MODIFIED=FALSE",
        "READ_ONLY=True",
        "REPORT_FILES=8",
    ]
    (out/"00.txt").write_text("\n".join(summary)+"\n", encoding="utf-8")
    csvout(out/"01_helper_map.csv",
           ["helper_rva","role","section","owner_rva","owner_method_indices","owner_size",
            "capture_mode","captured_instructions","target_offset_in_capture","target_instruction_found"],
           helper_map)
    (out/"02_helper_disasm.txt").write_text("\n".join(helper_disasm)+"\n", encoding="utf-8")
    csvout(out/"03_target_callers.csv",
           ["target_rva","target_role","caller_rva","caller_methods","site_rva","branch_kind","context"],
           target_callers)
    csvout(out/"04_static_pointer_cells.csv",
           ["section","cell_rva","cell_va","value","target_rva","target_role"],
           static_pointer_rows)
    csvout(out/"05_code_cell_refs.csv",
           ["function_rva","method_indices","site_rva","cell_rva","target_rva","target_role","instruction"],
           code_cell_refs)
    csvout(out/"06_code_target_refs.csv",
           ["ref_type","function_rva","method_indices","site_rva","target_rva","target_role","instruction"],
           code_target_refs)
    (out/"07_notes.txt").write_text("\n".join([
        "GA110 STATIC READ-ONLY NOTES",
        "The helper disassembly is captured from a PDATA owner when available; otherwise a bounded raw decode starts at the requested RVA and stops at a return/trap or instruction limit.",
        "A helper's function name is not inferred from its RVA. The role labels remain hypotheses until its instructions establish behavior.",
        "The registry function 0x17A7AD5 is checked for direct calls, direct jumps, static function-pointer cells, and code references to those cells.",
        "Property-cell references and code-address references are distinct categories. A reference to a property ID cell can be registration/metadata setup rather than a runtime read of its value.",
        "The scan includes all PDATA functions, not only Scripts method owners. Static pointer cells are scanned in aligned .rdata/.data QWORDs.",
        "No process memory is accessed or written. The two game binaries are opened read-only and SHA-256 checked."
    ])+"\n", encoding="utf-8")
    for p in out.iterdir():
        if p.is_file() and p.stat().st_size >= MAX_FILE:
            raise SystemExit("FILE_OVER_100MB=" + p.name)
    print("\n".join(summary), flush=True)
    print("===== HELPER MAP =====", flush=True)
    for x in helper_map:
        print(",".join([x["helper_rva"], x["owner_rva"], x["capture_mode"],
                        x["target_instruction_found"], x["role"]]), flush=True)
    print("===== CALLS TO FOLIAGE REGISTRY =====", flush=True)
    for x in target_callers:
        if x["target_rva"] == hex(0x17a7ad5):
            print(x["caller_rva"] + "," + x["site_rva"] + "," + x["branch_kind"], flush=True)
    print("===== STATIC POINTERS TO FOLIAGE REGISTRY =====", flush=True)
    for x in static_pointer_rows:
        if x["target_rva"] == hex(0x17a7ad5):
            print(x["section"] + "," + x["cell_rva"] + "," + x["value"], flush=True)
    print("===== CODE REFS TO STATIC TARGET POINTER CELLS =====", flush=True)
    for x in code_cell_refs:
        print(",".join([x["function_rva"], x["site_rva"], x["cell_rva"], x["target_rva"]]), flush=True)
    m.close()
    f.close()

if __name__ == "__main__":
    main()
