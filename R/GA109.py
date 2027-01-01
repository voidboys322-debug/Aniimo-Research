#!/usr/bin/env python3
"""GA109: focused static trace of FoliageVoxel and GrowDensity consumers. Read-only."""
import argparse
import csv
import hashlib
import struct
from pathlib import Path

import GA90 as g
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP, X86_INS_CALL

BASE = 0x180000000
DLL_SHA = "2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA = "a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"

PROPERTIES = {
    0x6ff2520: ("_Blossom_GrowRange", 0xA00105B9, 33500),
    0x6ff2558: ("_Blossom_GrowGroupCount", 0xA00105B7, 33499),
    0x6ff2570: ("_GrowGroupCount", 0xA0011537, 35483),
    0x6ff2578: ("_GrowDensity", 0xA0011535, 35482),
    0x6ff2580: ("_GrowRange", 0xA0011543, 35489),
    0x6ff2588: ("_FoliageVoxel_GrassParticlesPerVoxel", 0xA00111C1, 35040),
    0x6ff2590: ("_FoliageVoxel_FlowerParticlesPerVoxel", 0xA00111BF, 35039),
    0x6ff2610: ("_FoliageVoxel_VoxelCount", 0xA00111C5, 35042),
}
FOCUS = {
    0x17a7a00: "candidate initializer method19540",
    0x17a7ad5: "FoliageVoxel property-reference function",
    0x17a7da0: "position-list helper",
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
    0x22d34b0: "property operation candidate",
    0x22d7750: "material/property operation candidate",
    0x22d8810: "vector/count operation candidate",
    0x22d85f0: "vector/count operation candidate",
    0x2d5b30: "GrowDensity resource/property helper",
    0x6594e0: "float-to-integer conversion candidate",
    0x65e500: "scalar conversion/helper candidate",
    0x22d4260: "property descriptor/value helper",
    0x329fda0: "downstream property application helper",
    0x32e24d0: "downstream material/property helper",
}
FIELD_OFFSETS = (0x18, 0x20, 0x24, 0x28, 0x30, 0x34, 0x38, 0x3c,
                 0x40, 0x48, 0x50, 0x58, 0x5c, 0x60, 0x64, 0x68)
VOLATILE = {
    "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
    "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
}
CALL_TARGETS = set(FOCUS) | set(HELPERS) | {0x22d4260, 0x22d34b0, 0x22d7a20, 0x22d7a20}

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

def canon(name):
    aliases = {
        "eax":"rax","ax":"rax","al":"rax","ah":"rax",
        "ebx":"rbx","bx":"rbx","bl":"rbx","bh":"rbx",
        "ecx":"rcx","cx":"rcx","cl":"rcx","ch":"rcx",
        "edx":"rdx","dx":"rdx","dl":"rdx","dh":"rdx",
        "esi":"rsi","si":"rsi","sil":"rsi",
        "edi":"rdi","di":"rdi","dil":"rdi",
        "ebp":"rbp","bp":"rbp","bpl":"rbp",
        "esp":"rsp","sp":"rsp","spl":"rsp",
        "r8d":"r8","r8w":"r8","r8b":"r8",
        "r9d":"r9","r9w":"r9","r9b":"r9",
        "r10d":"r10","r10w":"r10","r10b":"r10",
        "r11d":"r11","r11w":"r11","r11b":"r11",
        "r12d":"r12","r12w":"r12","r12b":"r12",
        "r13d":"r13","r13w":"r13","r13b":"r13",
        "r14d":"r14","r14w":"r14","r14b":"r14",
        "r15d":"r15","r15w":"r15","r15b":"r15",
    }
    return aliases.get(name, name)

def source(ins, op, state, m, off):
    if op.type == X86_OP_REG:
        name = canon(ins.reg_name(op.reg))
        return state.get(name, "REG:" + name)
    if op.type == X86_OP_IMM:
        return "IMM:" + hex(op.imm & 0xffffffffffffffff)
    if op.type == X86_OP_MEM:
        me = op.mem
        if me.base == X86_REG_RIP:
            cell = ins.address + ins.size + me.disp - BASE
            item = PROPERTIES.get(cell)
            p = off(cell)
            q = struct.unpack_from("<Q", m, p)[0] if p is not None and p + 8 <= len(m) else 0
            suffix = ":" + item[0] if item else ""
            return "RIP_CELL:" + hex(cell) + ":QWORD:" + hex(q) + suffix
        base = ins.reg_name(me.base) if me.base else ""
        index = ins.reg_name(me.index) if me.index else ""
        expr = "[" + base
        if index:
            expr += "+" + index + "*" + str(me.scale)
        if me.disp > 0:
            expr += "+" + hex(me.disp)
        elif me.disp < 0:
            expr += "-" + hex(-me.disp)
        return "MEM:" + expr + "]"
    return "UNKNOWN"

def update(ins, state, m, off):
    if not ins.operands or ins.operands[0].type != X86_OP_REG:
        return
    dst = canon(ins.reg_name(ins.operands[0].reg))
    src = ins.operands[1] if len(ins.operands) > 1 else None
    mn = ins.mnemonic.lower()
    if mn in ("mov", "movss", "movsd", "movaps", "movups", "movd", "movq", "lea") and src is not None:
        state[dst] = source(ins, src, state, m, off)
    elif mn in ("xor", "pxor", "xorps") and len(ins.operands) > 1:
        if ins.operands[1].type == X86_OP_REG and canon(ins.reg_name(ins.operands[1].reg)) == dst:
            state[dst] = "IMM:0"
        else:
            state[dst] = mn + "(" + source(ins, src, state, m, off) + ")"
    else:
        args = [source(ins, x, state, m, off) for x in ins.operands[1:4]]
        state[dst] = mn + "(" + ",".join(args) + ")"

def context(insns, idx, before=14, after=8):
    out = []
    for j in range(max(0, idx-before), min(len(insns), idx+after+1)):
        x = insns[j]
        out.append((">>" if j == idx else "  ") + " %08X %-8s %s" %
                   (x.address-BASE, x.mnemonic, x.op_str))
    return "\n".join(out)

def function_owner(rva, funcs, starts):
    own = g.owner(rva, funcs, starts)
    return own

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dll", required=True)
    ap.add_argument("--meta", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    dll, meta, out = Path(args.dll), Path(args.meta), Path(args.out)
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

    focus_owner = {}
    focus_rows = []
    for target, label in FOCUS.items():
        own = function_owner(target, funcs, starts)
        focus_owner[target] = own
        focus_rows.append({
            "target_rva": hex(target), "label": label,
            "exact_pdata_start": str(target in funcs).lower(),
            "owner_rva": hex(own) if own is not None else "",
            "method_indices": ",".join(map(str, lookup.get(own, []))) if own is not None else "",
            "owner_size": funcs[own][0]-own if own is not None else 0,
            "section": secname(target),
        })
    focus_starts = {x for x in focus_owner.values() if x is not None}
    helper_owner = {}
    for target in HELPERS:
        helper_owner[target] = function_owner(target, funcs, starts)
    helper_starts = {x for x in helper_owner.values() if x is not None}
    disasm_starts = sorted(focus_starts | helper_starts)
    disasm_bytes = sum(funcs[x][0]-x for x in disasm_starts)
    if len(disasm_starts) > 100 or disasm_bytes > 25_000_000:
        raise SystemExit("FOCUS_DISASM_LIMIT_EXCEEDED")

    property_map = []
    for cell, (name, expected, token_index) in PROPERTIES.items():
        p = off(cell)
        actual = struct.unpack_from("<Q", m, p)[0] if p is not None and p+8 <= len(m) else 0
        property_map.append({"cell_rva":hex(cell),"property_name":name,"qword_actual":hex(actual),"qword_expected":hex(expected),"token_index":token_index,"qword_matches":str(actual == expected).lower()})
    prop_rows = []
    helper_calls = []
    call_edges = []
    caller_rows = []
    field_rows = []
    focus_disasm = []
    total_instructions = 0
    target_to_roles = {}
    for target, label in FOCUS.items():
        own = focus_owner[target]
        if own is not None:
            target_to_roles.setdefault(own, []).append("FOCUS:" + label)
    for target, label in HELPERS.items():
        own = helper_owner[target]
        if own is not None:
            target_to_roles.setdefault(own, []).append("HELPER:" + label)

    all_functions = sorted(funcs.items())
    for n, (st, (end, fileoff)) in enumerate(all_functions, 1):
        insns = list(md.disasm(m[fileoff:fileoff+end-st], BASE+st))
        total_instructions += len(insns)
        methods = ",".join(map(str, lookup.get(st, [])))
        is_focus = st in focus_starts
        state = {}
        pending_prop = []
        if is_focus:
            focus_disasm.append("\n" + "="*88 + "\nFUNCTION_RVA=" + hex(st) +
                                " METHODS=" + methods + " SIZE=" + str(end-st) +
                                " ROLE=" + ";".join(target_to_roles.get(st, [])))
            for x in insns:
                focus_disasm.append("%08X %-8s %s" % (x.address-BASE, x.mnemonic, x.op_str))
        for idx, ins in enumerate(insns):
            # Property ID cell references: record the exact instruction and local code context.
            for op in ins.operands:
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    cell = ins.address + ins.size + op.mem.disp - BASE
                    if cell in PROPERTIES:
                        name, expected, token_index = PROPERTIES[cell]
                        p = off(cell)
                        actual = struct.unpack_from("<Q", m, p)[0] if p is not None and p+8 <= len(m) else 0
                        prop_rows.append({
                            "function_rva": hex(st), "method_indices": methods,
                            "site_rva": hex(ins.address-BASE), "cell_rva": hex(cell),
                            "property_name": name, "qword_actual": hex(actual),
                            "qword_expected": hex(expected), "token_index": token_index,
                            "qword_matches": str(actual == expected).lower(),
                            "context": context(insns, idx, 14, 10),
                        })

            # Capture direct calls to the focus/helper network with argument provenance.
            if ins.id == X86_INS_CALL and ins.operands and ins.operands[0].type == X86_OP_IMM:
                target = ins.operands[0].imm - BASE
                if target in CALL_TARGETS:
                    label = FOCUS.get(target, HELPERS.get(target, "related property helper"))
                    call_edges.append({
                        "caller_rva": hex(st), "method_indices": methods,
                        "call_site_rva": hex(ins.address-BASE), "target_rva": hex(target),
                        "target_role": label, "caller_is_focus": str(is_focus).lower(),
                    })
                if target in HELPERS:
                    helper_calls.append({
                        "caller_rva": hex(st), "method_indices": methods,
                        "call_site_rva": hex(ins.address-BASE), "helper_rva": hex(target),
                        "helper_role": HELPERS[target],
                        "arg_rcx": state.get("rcx", "UNKNOWN"),
                        "arg_rdx": state.get("rdx", "UNKNOWN"),
                        "arg_r8": state.get("r8", "UNKNOWN"),
                        "arg_r9": state.get("r9", "UNKNOWN"),
                        "arg_xmm0": state.get("xmm0", "UNKNOWN"),
                        "arg_xmm1": state.get("xmm1", "UNKNOWN"),
                        "arg_xmm2": state.get("xmm2", "UNKNOWN"),
                        "arg_xmm3": state.get("xmm3", "UNKNOWN"),
                        "context": context(insns, idx, 14, 5),
                    })

            # Focus functions only: preserve field accesses without assuming shared object identity.
            if is_focus:
                for op in ins.operands:
                    if op.type != X86_OP_MEM:
                        continue
                    me = op.mem
                    if me.base in (0, X86_REG_RIP) or me.index or me.disp not in FIELD_OFFSETS:
                        continue
                    ac = g.access(op, ins)
                    if ac not in ("R", "W", "RW"):
                        continue
                    field_rows.append({
                        "function_rva": hex(st), "method_indices": methods,
                        "site_rva": hex(ins.address-BASE),
                        "base_register": ins.reg_name(me.base),
                        "field_offset": hex(me.disp), "access": ac,
                        "instruction": ins.mnemonic + " " + ins.op_str,
                    })

            if ins.id == X86_INS_CALL:
                for reg in VOLATILE:
                    state.pop(canon(reg), None)
            else:
                update(ins, state, m, off)

        if n % 30000 == 0:
            print("GA109_SCANNED_PDATA=" + str(n), flush=True)

    # Direct caller map for focus/helper owners, plus call-site details for known targets.
    owner_target_labels = {}
    for target, label in {**FOCUS, **HELPERS}.items():
        own = function_owner(target, funcs, starts)
        if own is not None:
            owner_target_labels.setdefault(own, []).append((target, label))
    target_owners = set(owner_target_labels)
    for row in call_edges:
        tr = int(row["target_rva"], 16)
        own = function_owner(tr, funcs, starts)
        if own is not None and int(row["caller_rva"], 16) not in focus_starts:
            caller_rows.append({
                "target_rva": hex(tr), "target_owner_rva": hex(own),
                "target_role": row["target_role"], "caller_rva": row["caller_rva"],
                "caller_methods": row["method_indices"], "call_site_rva": row["call_site_rva"],
            })

    prop_counts = {}
    for row in prop_rows:
        prop_counts[row["property_name"]] = prop_counts.get(row["property_name"], 0) + 1
    summary = [
        "ANIIMO GA109 FOLIAGE VOXEL / GROWDENSITY CONSUMER TRACE (STATIC READ ONLY)",
        "GAMEASSEMBLY_SHA256=" + ds,
        "METADATA_SHA256=" + ms,
        "P_DATA_FUNCTIONS=" + str(len(funcs)),
        "ALL_PDATA_FUNCTIONS_SCANNED=" + str(len(all_functions)),
        "TOTAL_DECODED_INSTRUCTIONS=" + str(total_instructions),
        "SCRIPTS_METHOD_COUNT=" + str(sm["count"]),
        "SCRIPTS_METHOD_OWNERS=" + str(len(lookup)),
        "FOCUS_TARGETS=" + str(len(FOCUS)),
        "FOCUS_OWNER_FUNCTIONS=" + str(len(focus_starts)),
        "FOCUS_DISASM_BYTES=" + str(disasm_bytes),
        "PROPERTY_CELLS_MATCHED=" + str(sum(1 for x in property_map if x["qword_matches"] == "true")),
        "PROPERTY_REFERENCE_ROWS=" + str(len(prop_rows)),
        "HELPER_CALL_ROWS=" + str(len(helper_calls)),
        "DIRECT_CALL_EDGE_ROWS=" + str(len(call_edges)),
        "FOCUS_FIELD_ACCESS_ROWS=" + str(len(field_rows)),
        "CALLER_ROWS=" + str(len(caller_rows)),
        "PROCESS_MEMORY_ACCESSED=FALSE",
        "PROCESS_MEMORY_WRITTEN=FALSE",
        "GAME_FILES_MODIFIED=FALSE",
        "UAB_FILES_MODIFIED=FALSE",
        "READ_ONLY=True",
        "REPORT_FILES=10",
    ]
    (out/"00.txt").write_text("\n".join(summary)+"\n", encoding="utf-8")
    csvout(out/"01_focus_targets.csv",
           ["target_rva","label","exact_pdata_start","owner_rva","method_indices","owner_size","section"], focus_rows)
    csvout(out/"02_property_map.csv",
           ["cell_rva","property_name","qword_actual","qword_expected","token_index","qword_matches"], property_map)
    csvout(out/"03_property_refs.csv",
           ["function_rva","method_indices","site_rva","cell_rva","property_name","qword_actual","qword_expected","token_index","qword_matches","context"], prop_rows)
    (out/"04_focus_disasm.txt").write_text("\n".join(focus_disasm)+"\n", encoding="utf-8")
    csvout(out/"05_helper_calls.csv",
           ["caller_rva","method_indices","call_site_rva","helper_rva","helper_role","arg_rcx","arg_rdx","arg_r8","arg_r9","arg_xmm0","arg_xmm1","arg_xmm2","arg_xmm3","context"], helper_calls)
    csvout(out/"06_direct_call_edges.csv",
           ["caller_rva","method_indices","call_site_rva","target_rva","target_role","caller_is_focus"], call_edges)
    csvout(out/"07_focus_field_access.csv",
           ["function_rva","method_indices","site_rva","base_register","field_offset","access","instruction"], field_rows)
    csvout(out/"08_target_callers.csv",
           ["target_rva","target_owner_rva","target_role","caller_rva","caller_methods","call_site_rva"], caller_rows)
    (out/"09_notes.txt").write_text("\n".join([
        "GA109 STATIC READ-ONLY NOTES",
        "The scan verifies the known property-cell QWORDs and records every PDATA RIP-relative reference to those cells.",
        "The FoliageVoxel property IDs are tracked separately from GrowDensity property IDs. Their names do not by themselves establish final blade count or rendered instance count.",
        "A property-cell reference is not assumed to be a runtime value. The local instruction context and helper-call argument provenance are included to show how each identifier is used.",
        "Direct E8 calls are reported only where statically encoded. Absence of a direct call does not rule out virtual/interface dispatch.",
        "Field offsets in focus functions are reported as register-relative observations. Same-register grouping does not prove object identity.",
        "The dispatcher +0x30 mode, +0x34 integer argument and +0x38 float argument remain distinct from material/property values until a concrete dataflow connection is found.",
        "No process memory is accessed or written. GameAssembly.dll and global-metadata.dat are opened read-only and SHA-256 checked."
    ])+"\n", encoding="utf-8")
    if sum(1 for x in property_map if x["qword_matches"] == "true") != len(PROPERTIES):
        print("WARNING_PROPERTY_QWORD_MISMATCH=True", flush=True)
    for p in out.iterdir():
        if p.is_file() and p.stat().st_size > 100_000_000:
            raise SystemExit("FILE_OVER_100MB=" + p.name)
    print("\n".join(summary), flush=True)
    print("===== PROPERTY COUNTS =====", flush=True)
    for name in sorted(prop_counts):
        print(name + "=" + str(prop_counts[name]), flush=True)
    print("===== FOCUS TARGETS =====", flush=True)
    for row in focus_rows:
        print(",".join([row["target_rva"], row["owner_rva"], row["method_indices"], row["label"]]), flush=True)
    print("===== PROPERTY REFERENCES / HELPER ROUTES =====", flush=True)
    for row in prop_rows:
        print(",".join([row["function_rva"], row["site_rva"], row["property_name"], row["qword_matches"]]), flush=True)
    print("===== KEY HELPER ARGUMENTS =====", flush=True)
    for row in helper_calls:
        if int(row["caller_rva"], 16) in focus_starts:
            print(",".join([row["caller_rva"], row["call_site_rva"], row["helper_rva"], row["arg_rdx"], row["arg_r8"], row["arg_xmm3"]]), flush=True)
    m.close()
    f.close()

if __name__ == "__main__":
    main()
