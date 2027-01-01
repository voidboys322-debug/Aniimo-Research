#!/usr/bin/env python3
"""GA111: trace split helper continuations, Foliage registry control flow, and data-table xrefs."""
import argparse
import csv
import hashlib
import struct
from bisect import bisect_right
from pathlib import Path

import GA90 as g
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

BASE = 0x180000000
DLL_SHA = "2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA = "a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
MAX_FILE = 100_000_000

FOCUS = {
    0x17a7aa0: "Foliage registry dispatch wrapper / branch source",
    0x17a7ad5: "FoliageVoxel property-ID registry fragment",
    0x17a7a00: "generator object initializer",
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
    0x22d45b0: "property value update / enqueue candidate",
    0x22d6e70: "property lookup",
    0x22d34b0: "property/resource validity check",
    0x2d5b30: "resource/property resolution",
    0x6594e0: "float conversion",
    0x22d7750: "material/property update candidate",
    0x22d8810: "vector record append/update",
    0x22d85f0: "vector/scalar record append/update",
    0x65e500: "scalar conversion",
}
CALLEES = {
    0x22d4260: "property descriptor/value preparation",
    0x329fda0: "downstream property application",
    0x1c0a70: "property/resource update continuation",
    0x32e24d0: "material property application",
    0x22d7cd0: "vector descriptor preparation",
    0xc55060: "vector record overflow/append path",
    0x32e5af0: "vector notification/application",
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
TARGETS = {**FOCUS, **HELPERS, **CALLEES}
TRACKED_RVAS = set(TARGETS)
ROOTS_FOR_BRANCH_FOLLOW = set(FOCUS) | set(HELPERS)
ROOTS_FOR_BRANCH_FOLLOW |= {0x22d4260, 0x329fda0, 0x1c0a70, 0x32e24d0,
                            0x22d7cd0, 0xc55060, 0x32e5af0}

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

def is_image_rva(rva, secs):
    return any(s["va"] <= rva < s["va"] + max(s["vs"], s["rs"]) for s in secs)

def ins_text(ins):
    return ins.mnemonic + " " + ins.op_str

def context(insns, idx, before=7, after=3):
    out = []
    for j in range(max(0, idx-before), min(len(insns), idx+after+1)):
        x = insns[j]
        out.append((">>" if j == idx else "  ") + " %08X %-8s %s" %
                   (x.address-BASE, x.mnemonic, x.op_str))
    return "\n".join(out)

def decode_owner(target, funcs, starts, m, off, md):
    owner = g.owner(target, funcs, starts)
    if owner is not None:
        end, fileoff = funcs[owner]
        raw = m[fileoff:fileoff + end-owner]
        insns = list(md.disasm(raw, BASE+owner))
        return owner, end-owner, "PDATA_OWNER", insns
    fo = off(target)
    if fo is None:
        return None, 0, "NO_FILE_MAPPING", []
    raw = m[fo:min(len(m), fo+0x1000)]
    insns = []
    for x in md.disasm(raw, BASE+target):
        insns.append(x)
        if len(insns) >= 180 or x.mnemonic.lower() in ("ret", "retf", "int3", "ud2"):
            break
    return None, len(raw), "RAW_BOUNDED", insns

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
        raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
    if ms != META_SHA:
        raise SystemExit("METADATA_HASH_CHANGED="+ms)
    f, m, secs, off, secname, imagebase = g.parse_pe(dll)
    if imagebase != BASE:
        raise SystemExit("IMAGE_BASE_MISMATCH")
    funcs, starts = g.pdata_functions(m, secs, off)
    sm = g.scripts_module(m, secs, off, secname)
    lookup, byidx, _ = g.method_map(m, sm, funcs, starts)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True

    # Exact function/fragment ownership for all named routines.
    function_map = []
    targets_by_owner = {}
    for target, role in TARGETS.items():
        owner = g.owner(target, funcs, starts)
        function_map.append({
            "target_rva": hex(target), "role": role, "section": secname(target),
            "owner_rva": hex(owner) if owner is not None else "",
            "target_is_pdata_start": str(target in funcs).lower(),
            "owner_method_indices": ",".join(map(str, lookup.get(owner, []))) if owner is not None else "",
            "owner_size": funcs[owner][0]-owner if owner is not None else 0,
        })
        if owner is not None:
            targets_by_owner.setdefault(owner, []).append((target, role))

    # Decode each root's owning PDATA function and discover split cold continuations.
    selected_targets = set(TARGETS)
    root_branch_edges = []
    root_call_edges = []
    selected_targets |= {0x22d6fc1, 0x2d5c5a, 0x659525, 0x65e545}
    for root in sorted(ROOTS_FOR_BRANCH_FOLLOW):
        owner, size, mode, insns = decode_owner(root, funcs, starts, m, off, md)
        for idx, ins in enumerate(insns):
            if ins.group(CS_GRP_JUMP) and ins.operands and ins.operands[0].type == X86_OP_IMM:
                dest = ins.operands[0].imm - BASE
                if is_image_rva(dest, secs):
                    root_branch_edges.append({
                        "source_target_rva": hex(root), "source_owner_rva": hex(owner) if owner is not None else "",
                        "instruction_rva": hex(ins.address-BASE), "branch_kind": ins.mnemonic.lower(),
                        "destination_rva": hex(dest), "destination_owner_rva":
                        hex(g.owner(dest, funcs, starts)) if g.owner(dest, funcs, starts) is not None else "",
                        "destination_role": TARGETS.get(dest, "branch continuation / other code"),
                        "context": context(insns, idx, 5, 2),
                    })
                    if dest not in TRACKED_RVAS and root in ROOTS_FOR_BRANCH_FOLLOW:
                        selected_targets.add(dest)
            if ins.group(CS_GRP_CALL) and ins.operands and ins.operands[0].type == X86_OP_IMM:
                dest = ins.operands[0].imm - BASE
                if is_image_rva(dest, secs):
                    root_call_edges.append({
                        "source_target_rva": hex(root), "source_owner_rva": hex(owner) if owner is not None else "",
                        "instruction_rva": hex(ins.address-BASE), "destination_rva": hex(dest),
                        "destination_owner_rva":
                        hex(g.owner(dest, funcs, starts)) if g.owner(dest, funcs, starts) is not None else "",
                        "destination_role": TARGETS.get(dest, "callee / runtime helper"),
                        "context": context(insns, idx, 5, 2),
                    })

    # Add explicitly identified callees and branch destinations as owner functions.
    owners_to_decode = {}
    for target in selected_targets:
        owner, size, mode, insns = decode_owner(target, funcs, starts, m, off, md)
        key = owner if owner is not None else target
        owners_to_decode.setdefault(key, (target, owner, size, mode, insns))
    if len(owners_to_decode) > 120:
        raise SystemExit("SELECTED_OWNER_LIMIT="+str(len(owners_to_decode)))
    selected_bytes = sum(x[2] for x in owners_to_decode.values())
    if selected_bytes > 40_000_000:
        raise SystemExit("SELECTED_DISASM_BYTES_LIMIT="+str(selected_bytes))

    disasm_lines = []
    continuation_rows = []
    decoded_owner_ranges = []
    for key, (target, owner, size, mode, insns) in sorted(owners_to_decode.items()):
        role = TARGETS.get(target, "branch/call continuation")
        methods = ",".join(map(str, lookup.get(owner, []))) if owner is not None else ""
        disasm_lines.append("\n"+"="*88+"\nTARGET_RVA="+hex(target)+" ROLE="+role+
                            " OWNER="+(hex(owner) if owner is not None else "NONE")+
                            " MODE="+mode+" METHODS="+methods+" SIZE="+str(size))
        decoded_owner_ranges.append((owner, size))
        for idx, ins in enumerate(insns):
            mark = " <TARGET>" if ins.address-BASE == target else ""
            disasm_lines.append("%08X %-8s %s%s" % (ins.address-BASE, ins.mnemonic, ins.op_str, mark))
            if ins.group(CS_GRP_JUMP) and ins.operands and ins.operands[0].type == X86_OP_IMM:
                dest = ins.operands[0].imm - BASE
                if is_image_rva(dest, secs):
                    continuation_rows.append({
                        "source_owner_rva": hex(owner) if owner is not None else "",
                        "source_instruction_rva": hex(ins.address-BASE),
                        "branch_kind": ins.mnemonic.lower(),
                        "destination_rva": hex(dest),
                        "destination_owner_rva": hex(g.owner(dest, funcs, starts)) if g.owner(dest, funcs, starts) is not None else "",
                        "destination_role": TARGETS.get(dest, "branch continuation / other code"),
                    })

    # Re-scan all PDATA functions once: exact code callers, property-cell xrefs,
    # and RIP references into data windows surrounding the static function-pointer cells.
    property_xrefs = []
    target_control_xrefs = []
    total_ins = 0
    data_pointer_rows = []
    pointer_cells = {}
    for s in secs:
        if s["name"] not in (".rdata", ".data"):
            continue
        lo = (s["raw"] + 7) & ~7
        hi = min(len(m), s["raw"] + s["rs"])
        for p in range(lo, hi-7, 8):
            value = struct.unpack_from("<Q", m, p)[0]
            target = value - BASE if BASE <= value < BASE + 0x80000000 else -1
            if target not in TRACKED_RVAS:
                continue
            cell = s["va"] + p - s["raw"]
            pointer_cells[cell] = target
            data_pointer_rows.append({
                "section": s["name"], "cell_rva": hex(cell),
                "value": hex(value), "target_rva": hex(target),
                "target_role": TARGETS[target],
            })
    # Merge local neighborhoods around every pointer cell to catch references to table bases.
    windows = []
    for cell, target in pointer_cells.items():
        lo, hi = max(0, cell-0x80), cell+0x88
        windows.append((lo, hi, cell, target))
    merged = []
    for lo, hi, cell, target in sorted(windows):
        if merged and lo <= merged[-1][1]:
            old = merged[-1]
            merged[-1] = (old[0], max(old[1], hi), old[2]+[(cell,target)])
        else:
            merged.append((lo, hi, [(cell,target)]))
    for n, (st, (end, fileoff)) in enumerate(sorted(funcs.items()), 1):
        insns = md.disasm(m[fileoff:fileoff+end-st], BASE+st)
        for ins in insns:
            total_ins += 1
            for op in ins.operands:
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    cell = ins.address + ins.size + op.mem.disp - BASE
                    if cell in PROPERTIES:
                        property_xrefs.append({
                            "function_rva": hex(st), "methods": ",".join(map(str, lookup.get(st, []))),
                            "instruction_rva": hex(ins.address-BASE), "cell_rva": hex(cell),
                            "property_name": PROPERTIES[cell], "instruction": ins_text(ins),
                        })
                    for lo, hi, members in merged:
                        if lo <= cell < hi:
                            member_text = ";".join(hex(c)+":"+TARGETS[t] for c,t in members)
                            data_pointer_rows.append({
                                "section": "CODE_RIP_XREF", "cell_rva": hex(cell),
                                "value": "", "target_rva": "",
                                "target_role": "near pointer cells: "+member_text,
                            })
                if (ins.group(CS_GRP_CALL) or ins.group(CS_GRP_JUMP)) and op.type == X86_OP_IMM:
                    dest = op.imm - BASE
                    if dest in TRACKED_RVAS:
                        target_control_xrefs.append({
                            "target_rva": hex(dest), "target_role": TARGETS[dest],
                            "caller_rva": hex(st), "caller_methods": ",".join(map(str, lookup.get(st, []))),
                            "instruction_rva": hex(ins.address-BASE), "branch_kind": ins.mnemonic.lower(),
                            "instruction": ins_text(ins),
                        })
        if n % 30000 == 0:
            print("GA111_SCANNED_PDATA="+str(n), flush=True)

    # Keep xref data concise but complete for code/data references.
    xref_rows = data_pointer_rows
    summary = [
        "ANIIMO GA111 SPLIT HELPER CONTINUATIONS / FOLIAGE REGISTRY CONTROL FLOW (STATIC READ ONLY)",
        "GAMEASSEMBLY_SHA256="+ds, "METADATA_SHA256="+ms,
        "P_DATA_FUNCTIONS="+str(len(funcs)),
        "ALL_PDATA_FUNCTIONS_SCANNED="+str(len(funcs)),
        "TOTAL_DECODED_INSTRUCTIONS="+str(total_ins),
        "SCRIPTS_METHOD_COUNT="+str(sm["count"]),
        "SCRIPTS_METHOD_OWNERS="+str(len(lookup)),
        "NAMED_TARGETS="+str(len(TARGETS)),
        "SELECTED_FUNCTION_OWNERS_DECODED="+str(len(owners_to_decode)),
        "SELECTED_DISASM_BYTES="+str(selected_bytes),
        "ROOT_BRANCH_EDGE_ROWS="+str(len(root_branch_edges)),
        "ROOT_DIRECT_CALL_ROWS="+str(len(root_call_edges)),
        "TRACKED_TARGET_CONTROL_XREFS="+str(len(target_control_xrefs)),
        "PROPERTY_CELL_XREF_ROWS="+str(len(property_xrefs)),
        "STATIC_POINTER_CELLS="+str(len(pointer_cells)),
        "CODE_REFERENCES_NEAR_STATIC_POINTER_CELLS="+str(sum(1 for x in xref_rows if x["section"]=="CODE_RIP_XREF")),
        "PROCESS_MEMORY_ACCESSED=FALSE", "PROCESS_MEMORY_WRITTEN=FALSE",
        "GAME_FILES_MODIFIED=FALSE", "UAB_FILES_MODIFIED=FALSE",
        "READ_ONLY=True", "REPORT_FILES=10",
    ]
    (out/"00.txt").write_text("\n".join(summary)+"\n", encoding="utf-8")
    csvout(out/"01_function_map.csv",
           ["target_rva","role","section","owner_rva","target_is_pdata_start","owner_method_indices","owner_size"],
           function_map)
    csvout(out/"02_control_flow_edges.csv",
           ["source_target_rva","source_owner_rva","instruction_rva","branch_kind","destination_rva","destination_owner_rva","destination_role","context"],
           root_branch_edges)
    csvout(out/"03_direct_calls.csv",
           ["source_target_rva","source_owner_rva","instruction_rva","destination_rva","destination_owner_rva","destination_role","context"],
           root_call_edges)
    csvout(out/"04_target_xrefs.csv",
           ["target_rva","target_role","caller_rva","caller_methods","instruction_rva","branch_kind","instruction"],
           target_control_xrefs)
    csvout(out/"05_static_pointer_and_data_xrefs.csv",
           ["section","cell_rva","value","target_rva","target_role"], xref_rows)
    csvout(out/"06_property_cell_xrefs.csv",
           ["function_rva","methods","instruction_rva","cell_rva","property_name","instruction"],
           property_xrefs)
    (out/"07_selected_disasm.txt").write_text("\n".join(disasm_lines)+"\n", encoding="utf-8")
    csvout(out/"08_continuations.csv",
           ["source_owner_rva","source_instruction_rva","branch_kind","destination_rva","destination_owner_rva","destination_role"],
           continuation_rows)
    (out/"09_notes.txt").write_text("\n".join([
        "GA111 STATIC READ-ONLY NOTES",
        "The GA110 helpers 0x22D6E70, 0x2D5B30, 0x6594E0 and 0x65E500 have very short PDATA fragments. GA111 follows their direct branch destinations to other PDATA owners or bounded raw code.",
        "The FoliageVoxel registry fragment 0x17A7AD5 is checked against calls, unconditional jumps, conditional jumps, static function pointer cells, and RIP references near pointer tables.",
        "No direct caller is not interpreted as unreachable: indirect calls, virtual dispatch and data-driven callbacks may remain.",
        "RIP references within +/-0x80 of a static pointer cell are reported as possible table-base references; these are proximity evidence only, not proof that the target pointer is consumed.",
        "Property identifiers in .rdata/.data are tracked separately from property values and from generated instance counts.",
        "The full disassembly includes the named functions, their PDATA owners, selected branch continuations and known direct callees.",
        "No process memory is accessed. GameAssembly.dll and global-metadata.dat are opened read-only and SHA-256 checked."
    ])+"\n", encoding="utf-8")
    for p in out.iterdir():
        if p.is_file() and p.stat().st_size >= MAX_FILE:
            raise SystemExit("FILE_OVER_100MB="+p.name)
    print("\n".join(summary), flush=True)
    print("===== FOLIAGE REGISTRY CONTROL XREFS =====", flush=True)
    for x in target_control_xrefs:
        if x["target_rva"] == hex(0x17a7ad5):
            print(",".join([x["caller_rva"], x["instruction_rva"], x["branch_kind"], x["caller_methods"]]), flush=True)
    print("===== REGISTRY BRANCH DESTINATIONS =====", flush=True)
    for x in root_branch_edges:
        if x["destination_rva"] == hex(0x17a7ad5) or x["source_target_rva"] == hex(0x17a7aa0):
            print(",".join([x["source_target_rva"],x["instruction_rva"],x["branch_kind"],x["destination_rva"],x["destination_owner_rva"]]), flush=True)
    print("===== HELPER CONTINUATIONS =====", flush=True)
    for x in continuation_rows:
        if x["destination_rva"] in ("0x22d6fc1","0x2d5c5a","0x659525","0x65e545"):
            print(",".join([x["source_owner_rva"],x["source_instruction_rva"],x["branch_kind"],x["destination_rva"],x["destination_owner_rva"]]), flush=True)
    print("===== PROPERTY CELL XREFS =====", flush=True)
    for x in property_xrefs:
        print(",".join([x["function_rva"],x["instruction_rva"],x["cell_rva"],x["property_name"]]), flush=True)
    m.close()
    f.close()

if __name__ == "__main__":
    main()
