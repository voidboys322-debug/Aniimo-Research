#!/usr/bin/env python3
"""GA108: static property/helper and generator-input lineage trace. Read-only."""
import argparse
import csv
import hashlib
import struct
from collections import defaultdict
from pathlib import Path

import GA90 as g
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import (
    X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP,
    X86_REG_RSP, X86_REG_RBP, X86_INS_CALL, X86_INS_JMP
)

BASE = 0x180000000
DLL_SHA = "2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA = "a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"

# These cells and names were previously matched by static token references
# in GA75. GA108 rechecks their literal QWORD values in the current PE.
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
HELPERS = {
    0x22d45b0: "float/property setter candidate",
    0x22d6e70: "property lookup candidate",
    0x22d34b0: "property operation candidate",
    0x22d7a20: "property check candidate",
    0x22d7750: "material/property operation candidate",
    0x22d8810: "vector/count operation candidate",
    0x22d85f0: "vector/count operation candidate",
    0x2d5b30: "GrowDensity resource/property helper",
    0x6594e0: "float-to-integer conversion candidate",
    0x65e500: "scalar helper used by generator-family wrappers",
}
GROWDENSITY = {
    0x17a8c10: "generation count gate / dispatcher",
    0x17a8d70: "generation fallback",
    0x17a9120: "GrowDensity route A",
    0x17a93a0: "GrowDensity route B",
}
FIELD_OFFSETS = (0x20, 0x28, 0x30, 0x34, 0x38, 0x3c, 0x40, 0x48,
                 0x50, 0x58, 0x5c, 0x60, 0x64, 0x68)
CORE_FIELDS = (0x30, 0x34, 0x38)
VOLATILE = {
    "rax", "rcx", "rdx", "r8", "r9", "r10", "r11",
    "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
}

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

def prop_cell_info(m, off, cell):
    item = PROPERTIES.get(cell)
    if item is None:
        return "", "", "", False
    name, token, index = item
    p = off(cell)
    q = struct.unpack_from("<Q", m, p)[0] if p is not None and p + 8 <= len(m) else 0
    return name, hex(q), str(index), q == token

def canon_reg(name):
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

def operand_source(ins, op, state, m, off):
    if op.type == X86_OP_REG:
        name = canon_reg(ins.reg_name(op.reg))
        return state.get(name, "REG:" + name)
    if op.type == X86_OP_IMM:
        return "IMM:" + hex(op.imm & 0xffffffffffffffff)
    if op.type == X86_OP_MEM:
        mem = op.mem
        base = ins.reg_name(mem.base) if mem.base else ""
        index = ins.reg_name(mem.index) if mem.index else ""
        if mem.base == X86_REG_RIP:
            cell = ins.address + ins.size + mem.disp - BASE
            p = off(cell)
            q = struct.unpack_from("<Q", m, p)[0] if p is not None and p + 8 <= len(m) else 0
            name, _, token_index, matched = prop_cell_info(m, off, cell)
            suffix = ":" + name if name else ""
            return "RIP_CELL:" + hex(cell) + ":QWORD:" + hex(q) + suffix
        expr = "[" + base
        if index:
            expr += "+" + index + "*" + str(mem.scale)
        if mem.disp > 0:
            expr += "+" + hex(mem.disp)
        elif mem.disp < 0:
            expr += "-" + hex(-mem.disp)
        expr += "]"
        return "MEM:" + expr
    return "UNKNOWN"

def update_state(ins, state, m, off):
    if not ins.operands or ins.operands[0].type != X86_OP_REG:
        return
    dst = canon_reg(ins.reg_name(ins.operands[0].reg))
    src = ins.operands[1] if len(ins.operands) > 1 else None
    mn = ins.mnemonic.lower()
    if mn in ("mov", "movss", "movsd", "movaps", "movups", "movd", "movq", "lea") and src is not None:
        state[dst] = operand_source(ins, src, state, m, off)
    elif mn in ("xor", "pxor", "xorps") and len(ins.operands) > 1:
        if ins.operands[1].type == X86_OP_REG and canon_reg(ins.reg_name(ins.operands[1].reg)) == dst:
            state[dst] = "IMM:0"
        else:
            state[dst] = mn + "(" + operand_source(ins, src, state, m, off) + ")"
    else:
        args = []
        for op in ins.operands[1:4]:
            args.append(operand_source(ins, op, state, m, off))
        state[dst] = mn + "(" + ",".join(args) + ")"

def format_context(insns, idx, before=12, after=2):
    out = []
    lo = max(0, idx - before)
    hi = min(len(insns), idx + after + 1)
    for j in range(lo, hi):
        ins = insns[j]
        prefix = ">>" if j == idx else "  "
        out.append(prefix + " %08X %-8s %s" % (ins.address - BASE, ins.mnemonic, ins.op_str))
    return "\n".join(out)

def helper_windows(m, secs, off, funcs, starts, lookup):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    owner_rows = []
    dump = []
    for target, role in HELPERS.items():
        owner = g.owner(target, funcs, starts)
        section = next((x["name"] for x in secs if x["va"] <= target < x["va"] + max(x["vs"], x["rs"])), "")
        if owner is not None:
            end, fileoff = funcs[owner]
            insns = list(md.disasm(m[fileoff:fileoff + end - owner], BASE + owner))
            idx = next((i for i, x in enumerate(insns) if x.address - BASE == target), None)
            if idx is None:
                idx = next((i for i, x in enumerate(insns) if x.address - BASE > target), len(insns) - 1)
            lo = max(0, idx - 18)
            hi = min(len(insns), idx + 65)
            snippet = insns[lo:hi]
            target_offset = target - owner
            mode = "PDATA_OWNER_CONTEXT"
            owner_text = hex(owner)
            owner_size = end - owner
            owner_methods = ",".join(map(str, lookup.get(owner, [])))
        else:
            fileoff = off(target)
            snippet = []
            if fileoff is not None:
                raw = m[fileoff:min(len(m), fileoff + 0x500)]
                for ins in md.disasm(raw, BASE + target):
                    snippet.append(ins)
                    if len(snippet) >= 128 or ins.mnemonic.lower() in ("ret", "retf", "int3"):
                        break
            target_offset = 0
            mode = "BOUNDED_RAW_FALLBACK"
            owner_text = ""
            owner_size = 0
            owner_methods = ""
        owner_rows.append({
            "helper_rva": hex(target), "helper_va": hex(BASE + target),
            "role": role, "section": section, "owner_rva": owner_text,
            "target_offset_in_owner": hex(target_offset),
            "owner_size": owner_size, "owner_method_indices": owner_methods,
            "capture_mode": mode, "captured_instructions": len(snippet),
        })
        dump.append("\n" + "=" * 84 + "\nHELPER=" + hex(target) + " ROLE=" + role +
                    " MODE=" + mode + " OWNER=" + (owner_text or "NONE"))
        for ins in snippet:
            addr = ins.address - BASE
            target_mark = " <TARGET>" if addr == target else ""
            dump.append("%08X %-8s %s%s" % (addr, ins.mnemonic, ins.op_str, target_mark))
    return owner_rows, "\n".join(dump) + "\n"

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

    property_rows = []
    for cell, (name, expected, index) in PROPERTIES.items():
        p = off(cell)
        actual = struct.unpack_from("<Q", m, p)[0] if p is not None and p + 8 <= len(m) else 0
        property_rows.append({
            "cell_rva": hex(cell), "property_name": name,
            "encoded_qword_expected": hex(expected),
            "encoded_qword_actual": hex(actual),
            "token_type": 5, "token_index": index,
            "qword_matches_expected": str(actual == expected).lower(),
            "referenced_by_known_growdensity_method": str(cell in (0x6ff2520,0x6ff2558,0x6ff2570,0x6ff2578,0x6ff2580)).lower(),
        })

    property_refs = []
    helper_calls = []
    field_groups = defaultdict(lambda: {"fields": defaultdict(lambda: {"R": 0, "W": 0}),
                                        "sites": []})
    total_instructions = 0
    all_functions = sorted(funcs.items())
    for n, (st, (end, fileoff)) in enumerate(all_functions, 1):
        insns = list(md.disasm(m[fileoff:fileoff + end - st], BASE + st))
        total_instructions += len(insns)
        state = {}
        methods = ",".join(map(str, lookup.get(st, [])))
        for idx, ins in enumerate(insns):
            # RIP-relative QWORDs are the authoritative property-ID references.
            for op in ins.operands:
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    cell = ins.address + ins.size + op.mem.disp - BASE
                    if cell in PROPERTIES:
                        name, qword, token_index, matched = prop_cell_info(m, off, cell)
                        property_refs.append({
                            "function_rva": hex(st), "method_indices": methods,
                            "site_rva": hex(ins.address - BASE), "cell_rva": hex(cell),
                            "property_name": name, "encoded_qword": qword,
                            "token_index": token_index,
                            "qword_matches_expected": str(matched).lower(),
                            "instruction": ins.mnemonic + " " + ins.op_str,
                        })

            # Direct helper calls and register-level argument provenance.
            if ins.id == X86_INS_CALL and ins.operands and ins.operands[0].type == X86_OP_IMM:
                target = ins.operands[0].imm - BASE
                if target in HELPERS:
                    helper_calls.append({
                        "function_rva": hex(st), "method_indices": methods,
                        "function_role": GROWDENSITY.get(st, "other PDATA caller"),
                        "call_site_rva": hex(ins.address - BASE),
                        "helper_rva": hex(target), "helper_role": HELPERS[target],
                        "arg_rcx": state.get("rcx", "UNKNOWN"),
                        "arg_rdx": state.get("rdx", "UNKNOWN"),
                        "arg_r8": state.get("r8", "UNKNOWN"),
                        "arg_r9": state.get("r9", "UNKNOWN"),
                        "arg_xmm0": state.get("xmm0", "UNKNOWN"),
                        "arg_xmm1": state.get("xmm1", "UNKNOWN"),
                        "arg_xmm2": state.get("xmm2", "UNKNOWN"),
                        "arg_xmm3": state.get("xmm3", "UNKNOWN"),
                        "context": format_context(insns, idx),
                    })

            # Candidate writers for the generator's +30/+34/+38 family.
            for op in ins.operands:
                if op.type != X86_OP_MEM:
                    continue
                mem = op.mem
                if mem.base in (0, X86_REG_RIP, X86_REG_RSP, X86_REG_RBP) or mem.index:
                    continue
                if mem.disp not in FIELD_OFFSETS:
                    continue
                br = ins.reg_name(mem.base)
                ac = g.access(op, ins)
                if ac not in ("R", "W", "RW"):
                    continue
                key = (st, br)
                fg = field_groups[key]
                fg["fields"][mem.disp]["R"] += int(ac in ("R", "RW"))
                fg["fields"][mem.disp]["W"] += int(ac in ("W", "RW"))
                if mem.disp in CORE_FIELDS and ac in ("W", "RW"):
                    fg["sites"].append({
                        "function_rva": hex(st), "method_indices": methods,
                        "base_register": br, "site_rva": hex(ins.address - BASE),
                        "field_offset": hex(mem.disp), "access": ac,
                        "instruction": ins.mnemonic + " " + ins.op_str,
                    })

            # Track simple source provenance until a call invalidates volatile regs.
            if ins.id == X86_INS_CALL:
                for reg in VOLATILE:
                    state.pop(canon_reg(reg), None)
            else:
                update_state(ins, state, m, off)

        if n % 30000 == 0:
            print("GA108_SCANNED_PDATA=" + str(n), flush=True)

    writer_candidates = []
    writer_sites = []
    for (st, br), data in field_groups.items():
        writes = {x for x in CORE_FIELDS if data["fields"][x]["W"]}
        if not writes:
            continue
        present = {x for x, counts in data["fields"].items() if counts["R"] or counts["W"]}
        score = 4 * int(0x30 in writes) + 4 * int(0x34 in writes) + 3 * int(0x38 in writes)
        score += 2 * int(0x40 in present or 0x50 in present)
        score += 1 * int(0x64 in present or 0x68 in present)
        score += 1 * int(len(writes) >= 2)
        writer_candidates.append({
            "function_rva": hex(st), "method_indices": ",".join(map(str, lookup.get(st, []))),
            "base_register": br, "score": score,
            "core_write_offsets": ",".join(hex(x) for x in sorted(writes)),
            "all_observed_offsets": ",".join(hex(x) for x in sorted(present)),
            "write_30": data["fields"][0x30]["W"],
            "write_34": data["fields"][0x34]["W"],
            "write_38": data["fields"][0x38]["W"],
            "read_30": data["fields"][0x30]["R"],
            "read_34": data["fields"][0x34]["R"],
            "read_38": data["fields"][0x38]["R"],
        })
        writer_sites.extend(data["sites"])

    writer_candidates.sort(key=lambda x: (-x["score"], int(x["function_rva"], 16), x["base_register"]))
    writer_candidates = writer_candidates[:2500]
    keep = {(x["function_rva"], x["base_register"]) for x in writer_candidates}
    writer_sites = [x for x in writer_sites if (x["function_rva"], x["base_register"]) in keep]
    writer_sites.sort(key=lambda x: (int(x["function_rva"], 16), int(x["site_rva"], 16)))

    helper_owners, helper_dump = helper_windows(m, secs, off, funcs, starts, lookup)

    # Reconfirm target function boundaries, method owners, and raw code section.
    target_rows = []
    for rva, label in {**GROWDENSITY, **{k: v for k, v in HELPERS.items()}}.items():
        owner = g.owner(rva, funcs, starts)
        target_rows.append({
            "target_rva": hex(rva), "target_va": hex(BASE + rva),
            "label": label, "exact_pdata_start": str(rva in funcs).lower(),
            "owner_rva": hex(owner) if owner is not None else "",
            "owner_method_indices": ",".join(map(str, lookup.get(owner, []))) if owner is not None else "",
            "owner_size": funcs[owner][0] - owner if owner is not None else 0,
            "section": secname(rva),
        })

    notes = [
        "GA108 STATIC READ-ONLY ANALYSIS",
        "The five GrowDensity property IDs were named by matching their static cells and Type-5 QWORDs to the earlier GA75 global-cell report.",
        "GrowDensity A cells: 0x6FF2580=_GrowRange, 0x6FF2570=_GrowGroupCount, 0x6FF2578=_GrowDensity.",
        "GrowDensity B cells: 0x6FF2520=_Blossom_GrowRange, 0x6FF2558=_Blossom_GrowGroupCount.",
        "A Type-5 token index is metadata provenance, not a semantic density value. It is not interpreted as a count or scale.",
        "Helper call arguments are recovered with a bounded register-provenance model. Register expressions are evidence of data flow, not source-level types.",
        "Helper disassembly prefers validated PDATA owner ranges; when none contains the target, it uses a bounded raw executable-section fallback.",
        "Writer candidates are ranked by same-register writes to +0x30/+0x34/+0x38 and neighboring generator-like offsets. They are candidates only; same-register grouping does not prove object identity.",
        "Generated position count, GrowDensity property values, and final rendered blade/instance count remain separate quantities until a consumer chain proves otherwise.",
        "No process memory is accessed or written. GameAssembly.dll and global-metadata.dat are SHA-256 checked and opened read-only.",
    ]
    (out / "00.txt").write_text("\n".join([
        "ANIIMO GA108 PROPERTY / HELPER / GENERATOR INPUT LINEAGE (STATIC READ ONLY)",
        "GAMEASSEMBLY_SHA256=" + ds,
        "METADATA_SHA256=" + ms,
        "P_DATA_FUNCTIONS=" + str(len(funcs)),
        "ALL_PDATA_FUNCTIONS_SCANNED=" + str(len(all_functions)),
        "TOTAL_DECODED_INSTRUCTIONS=" + str(total_instructions),
        "SCRIPTS_METHOD_COUNT=" + str(sm["count"]),
        "SCRIPTS_METHOD_OWNERS=" + str(len(lookup)),
        "KNOWN_PROPERTY_CELLS=" + str(len(property_rows)),
        "PROPERTY_CELL_QWORD_MATCHES=" + str(sum(1 for x in property_rows if x["qword_matches_expected"] == "true")),
        "PROPERTY_GLOBAL_REFERENCE_ROWS=" + str(len(property_refs)),
        "GROWDENSITY_HELPER_CALL_ROWS=" + str(len(helper_calls)),
        "GROWDENSITY_A_HELPER_CALLS=" + str(sum(1 for x in helper_calls if x["function_rva"] == hex(0x17a9120))),
        "GROWDENSITY_B_HELPER_CALLS=" + str(sum(1 for x in helper_calls if x["function_rva"] == hex(0x17a93a0))),
        "HELPER_TARGETS=" + str(len(helper_owners)),
        "HELPERS_WITH_PDATA_OWNER=" + str(sum(1 for x in helper_owners if x["owner_rva"])),
        "GENERATOR_FIELD_WRITER_CANDIDATES=" + str(len(writer_candidates)),
        "GENERATOR_FIELD_WRITER_SITES=" + str(len(writer_sites)),
        "PROCESS_MEMORY_ACCESSED=FALSE",
        "PROCESS_MEMORY_WRITTEN=FALSE",
        "GAME_FILES_MODIFIED=FALSE",
        "UAB_FILES_MODIFIED=FALSE",
        "READ_ONLY=True",
        "REPORT_FILES=9",
    ]) + "\n", encoding="utf-8")
    csvout(out / "01_property_map.csv",
           ["cell_rva","property_name","encoded_qword_expected","encoded_qword_actual","token_type","token_index","qword_matches_expected","referenced_by_known_growdensity_method"],
           property_rows)
    csvout(out / "02_growdensity_helper_calls.csv",
           ["function_rva","method_indices","function_role","call_site_rva","helper_rva","helper_role",
            "arg_rcx","arg_rdx","arg_r8","arg_r9","arg_xmm0","arg_xmm1","arg_xmm2","arg_xmm3","context"],
           helper_calls)
    csvout(out / "03_helper_owners.csv",
           ["helper_rva","helper_va","role","section","owner_rva","target_offset_in_owner","owner_size","owner_method_indices","capture_mode","captured_instructions"],
           helper_owners)
    (out / "04_helper_disasm.txt").write_text(helper_dump, encoding="utf-8")
    csvout(out / "05_property_global_refs.csv",
           ["function_rva","method_indices","site_rva","cell_rva","property_name","encoded_qword","token_index","qword_matches_expected","instruction"],
           property_refs)
    csvout(out / "06_generator_writer_candidates.csv",
           ["function_rva","method_indices","base_register","score","core_write_offsets","all_observed_offsets",
            "write_30","write_34","write_38","read_30","read_34","read_38"],
           writer_candidates)
    csvout(out / "07_generator_writer_sites.csv",
           ["function_rva","method_indices","base_register","site_rva","field_offset","access","instruction"],
           writer_sites)
    (out / "08_notes.txt").write_text("\n".join(notes) + "\n", encoding="utf-8")

    for p in out.iterdir():
        if p.is_file() and p.stat().st_size > 100_000_000:
            raise SystemExit("FILE_OVER_100MB=" + p.name)
    ds2, ms2 = sha(dll), sha(meta)
    if ds2 != ds or ms2 != ms:
        raise SystemExit("INPUT_HASH_CHANGED_DURING_SCAN")
    print((out / "00.txt").read_text(encoding="utf-8"), flush=True)
    print("===== PROPERTY MAP =====", flush=True)
    for row in property_rows:
        print(row["cell_rva"] + "," + row["property_name"] + "," + row["encoded_qword_actual"] + "," + row["qword_matches_expected"], flush=True)
    print("===== GROWDENSITY HELPER CALLS =====", flush=True)
    for row in helper_calls:
        if row["function_rva"] in (hex(0x17a9120), hex(0x17a93a0)):
            print(row["function_rva"] + "," + row["call_site_rva"] + "," + row["helper_rva"] + "," +
                  row["arg_rdx"] + "," + row["arg_xmm3"], flush=True)
    print("===== TOP WRITER CANDIDATES =====", flush=True)
    for row in writer_candidates[:80]:
        print(",".join([row["function_rva"], row["method_indices"], row["base_register"],
                        str(row["score"]), row["core_write_offsets"], row["all_observed_offsets"]]), flush=True)
    m.close()
    f.close()

if __name__ == "__main__":
    main()
