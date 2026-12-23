import os, sys, struct, bisect
from collections import defaultdict

game, outdir, deps = sys.argv[1:4]
sys.path.insert(0, deps)

import capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP

with open(game, "rb") as f:
    data = f.read()

def u16(o):
    return struct.unpack_from("<H", data, o)[0]

def u32(o):
    return struct.unpack_from("<I", data, o)[0]

def u64(o):
    return struct.unpack_from("<Q", data, o)[0]

def readz(o, limit=512):
    if o is None or o < 0 or o >= len(data):
        return ""
    end = data.find(b"\0", o, min(len(data), o+limit))
    if end < 0:
        end = min(len(data), o+limit)
    return data[o:end].decode("ascii", errors="replace")

def save(name, content):
    with open(os.path.join(outdir, name), "w", encoding="utf-8") as f:
        f.write(content)

# ------------------------------------------------------------
# PE STRUCTURE
# ------------------------------------------------------------

if data[:2] != b"MZ":
    raise RuntimeError("Assinatura MZ ausente.")

pe = u32(0x3c)
if data[pe:pe+4] != b"PE\0\0":
    raise RuntimeError("Assinatura PE inválida.")

coff = pe+4
num_sections = u16(coff+2)
opt_size = u16(coff+16)
opt = coff+20
magic = u16(opt)

if magic == 0x20b:
    imagebase = u64(opt+24)
    dd = opt+112
    pe_type = "PE32+ x64"
elif magic == 0x10b:
    imagebase = u32(opt+28)
    dd = opt+96
    pe_type = "PE32 x86"
else:
    raise RuntimeError("Formato PE não reconhecido.")

sections = []
sh = opt+opt_size

for i in range(num_sections):
    o = sh+i*40
    name = data[o:o+8].split(b"\0")[0].decode("ascii", errors="replace")
    vs, va, rawsz, raw = struct.unpack_from("<IIII", data, o+8)
    chars = u32(o+36)
    sections.append({
        "name":name, "va":va, "vs":vs,
        "raw":raw, "rawsz":rawsz, "chars":chars
    })

def rva_to_off(rva):
    if rva is None:
        return None
    for s in sections:
        delta = rva-s["va"]
        if 0 <= delta < s["rawsz"]:
            return s["raw"]+delta
    return None

def off_to_rva(off):
    for s in sections:
        delta = off-s["raw"]
        if 0 <= delta < s["rawsz"]:
            return s["va"]+delta, s["name"]
    return None, None

# ------------------------------------------------------------
# METADATA STRING
# ------------------------------------------------------------

metadata_offset = 0x6613628
metadata_rva, metadata_section = off_to_rva(metadata_offset)
metadata_va = imagebase+metadata_rva if metadata_rva is not None else None

string_count = data.count(b"global-metadata.dat")

# ------------------------------------------------------------
# IMPORT TABLE / IAT
# ------------------------------------------------------------

imports = []
iat = {}

import_rva = u32(dd+8)
import_size = u32(dd+12)
import_off = rva_to_off(import_rva) if import_rva else None

if import_off is not None:
    for d in range(min(import_size or 0x100000, 0x100000)//20):
        o = import_off+d*20
        if o+20 > len(data):
            break

        oft, timestamp, chain, name_rva, first_thunk = struct.unpack_from("<IIIII", data, o)

        if not any((oft,timestamp,chain,name_rva,first_thunk)):
            break

        dll_off = rva_to_off(name_rva)
        dll = readz(dll_off).lower() if dll_off is not None else "unknown"

        thunk_rva = oft or first_thunk
        thunk_off = rva_to_off(thunk_rva)
        if thunk_off is None:
            continue

        for i in range(100000):
            to = thunk_off+i*8
            if to+8 > len(data):
                break

            value = u64(to)
            if value == 0:
                break

            if value & (1<<63):
                function = "ORDINAL_%d" % (value & 0xffff)
            else:
                name_off = rva_to_off(value & 0x7fffffffffffffff)
                function = readz(name_off+2) if name_off is not None else "unknown"

            slot_rva = first_thunk+i*8
            slot_va = imagebase+slot_rva

            iat[slot_va] = (dll,function,slot_rva)
            imports.append((dll,function,slot_rva,slot_va))

interesting = (
    "createfile", "readfile", "mapview", "crypt", "decrypt",
    "virtualalloc", "virtualprotect", "decompress", "ntread",
    "ntcreate"
)

import_lines = ["ANIIMO IMPORT TABLE"]
for dll,fn,rva,va in imports:
    if any(x in fn.lower() for x in interesting):
        import_lines.append(
            "%s!%s | RVA=0x%X | VA=0x%X" % (dll,fn,rva,va)
        )

save("IMPORT_TABLE.txt", "\n".join(import_lines)+"\n")

# ------------------------------------------------------------
# X64 FUNCTION BOUNDARIES FROM .pdata
# ------------------------------------------------------------

functions = []
pdata_rva = u32(dd+24)
pdata_size = u32(dd+28)
pdata_off = rva_to_off(pdata_rva) if pdata_rva else None

if pdata_off is not None:
    for i in range(pdata_size//12):
        o = pdata_off+i*12
        if o+12 > len(data):
            break
        begin,end,unwind = struct.unpack_from("<III",data,o)
        if begin < end and end < 0x10000000:
            functions.append((begin,end,unwind))

functions.sort()
function_starts = [x[0] for x in functions]

def get_function(rva):
    idx = bisect.bisect_right(function_starts,rva)-1
    if idx >= 0:
        b,e,u = functions[idx]
        if b <= rva < e:
            return b,e
    return None

# ------------------------------------------------------------

# ------------------------------------------------------------
# DISASSEMBLY AND XREFS - CHUNKED V2.2
# ------------------------------------------------------------

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
md.skipdata = True

CHUNK_SIZE = 0x10000
EXTRA_BYTES = 32

xref_rows = []
counts = defaultdict(int)
function_refs = defaultdict(set)
instruction_counts = defaultdict(int)

if pe_type != "PE32+ x64":
    raise RuntimeError("Este scanner foi preparado para PE x64.")

for s in sections:

    if not (s["chars"] & 0x20000000):
        continue

    if s["rawsz"] <= 0:
        continue

    start = s["raw"]
    section_len = min(s["rawsz"], len(data) - start)
    base_va = imagebase + s["va"]

    pos = 0

    while pos < section_len:

        safe_end = min(pos + CHUNK_SIZE, section_len)
        decode_end = min(safe_end + EXTRA_BYTES, section_len)

        # Somente um pequeno bloco é entregue ao Capstone.
        block = data[start + pos:start + decode_end]

        last_end = pos

        try:
            for ins in md.disasm(block, base_va + pos):

                relative = ins.address - base_va

                # Não processar instruções que pertencem ao próximo bloco.
                if relative >= safe_end:
                    break

                instruction_counts[s["name"]] += 1

                if ins.id == 0:
                    last_end = relative + ins.size
                    continue

                matches = []

                try:
                    for op in ins.operands:

                        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:

                            target = ins.address + ins.size + op.mem.disp

                            if metadata_va is not None and target == metadata_va:
                                matches.append(
                                    ("METADATA_STRING", "global-metadata.dat")
                                )

                            if target in iat:
                                dll, fn, slot = iat[target]

                                if any(x in fn.lower() for x in interesting):
                                    matches.append(
                                        ("IAT", dll + "!" + fn)
                                    )

                        elif op.type == X86_OP_IMM:

                            imm = op.imm & 0xffffffffffffffff

                            if metadata_va is not None and imm == metadata_va:
                                matches.append(
                                    ("ABSOLUTE", "global-metadata.dat")
                                )

                except Exception:
                    pass

                if matches:

                    rva = ins.address - imagebase
                    owner = get_function(rva)

                    if owner:
                        fb, fe = owner
                        ftext = "0x%X-0x%X" % (fb, fe)
                    else:
                        fb = fe = None
                        ftext = "UNKNOWN"

                    for kind, symbol in matches:

                        counts[(kind, symbol)] += 1

                        xref_rows.append(
                            (
                                kind, symbol, ins.address, rva,
                                ins.mnemonic, ins.op_str,
                                s["name"], fb, fe, ftext
                            )
                        )

                # Guarda o final da última instrução processada.
                last_end = relative + ins.size

        except Exception as exc:

            raise RuntimeError(
                "Falha no bloco da seção %s, offset 0x%X: %r"
                % (s["name"], pos, exc)
            )

        # Avança exatamente até o final de uma instrução,
        # preservando a continuidade entre os blocos.
        if last_end <= pos:
            pos = safe_end
        else:
            pos = last_end

        if pos > section_len:
            pos = section_len



# FUNCTION DISASSEMBLY
# ------------------------------------------------------------

function_lines = [
    "ANIIMO RELEVANT FUNCTION DISASSEMBLY",
    "FUNCTION_COUNT=%d" % len(function_refs),
    "FUNCTION_LIMIT=60",
    "INSTRUCTION_LIMIT_PER_FUNCTION=250"
]

ranked = sorted(
    function_refs.items(),
    key=lambda x: (
        0 if any("METADATA_STRING" in y for y in x[1]) else 1,
        -len(x[1])
    )
)

for index,((begin,finish),symbols) in enumerate(ranked[:60],1):
    off = rva_to_off(begin)
    size = finish-begin

    function_lines.append(
        "\n\n========== FUNCTION %d RVA 0x%X-0x%X ==========" %
        (index,begin,finish)
    )
    function_lines.append("VA=0x%X" % (imagebase+begin))
    function_lines.append("XREFS="+" ; ".join(sorted(symbols)))

    if off is None or size <= 0 or size > 0x20000:
        function_lines.append("BYTES_UNAVAILABLE_OR_LIMIT")
        continue

    block = data[off:off+size]
    for n,ins in enumerate(md.disasm(block,imagebase+begin)):
        if n >= 250:
            function_lines.append("INSTRUCTION_LIMIT_REACHED")
            break
        function_lines.append(
            "0x%X  %-9s %s" % (ins.address,ins.mnemonic,ins.op_str)
        )

save("FUNCTION_DISASSEMBLY.txt","\n".join(function_lines)+"\n")

# ------------------------------------------------------------
# XREF REPORT
# ------------------------------------------------------------

xref_lines = [
    "ANIIMO METADATA AND IAT XREFS",
    "CAPSTONE_VERSION="+capstone.__version__,
    "TOTAL_XREFS=%d" % len(xref_rows),
    "METADATA_FILE_OFFSET=0x%X" % metadata_offset,
    "METADATA_RVA="+(
        "0x%X" % metadata_rva if metadata_rva is not None else "UNMAPPED"
    ),
    "METADATA_VA="+(
        "0x%X" % metadata_va if metadata_va is not None else "UNMAPPED"
    ),
    "",
    "========== COUNTS =========="
]

for (kind,symbol),count in sorted(counts.items(),key=lambda x:-x[1]):
    xref_lines.append("%s | %s | COUNT=%d" % (kind,symbol,count))

xref_lines.append("\n========== INSTRUCTIONS ==========")

for row in xref_rows[:5000]:
    kind,symbol,addr,rva,mn,ops,sec,fb,fe,ft = row
    xref_lines.append(
        "%s | %s | VA=0x%X | RVA=0x%X | %s %s | SECTION=%s | FUNC=%s" %
        (kind,symbol,addr,rva,mn,ops,sec,ft)
    )

save("STRING_XREFS.txt","\n".join(xref_lines)+"\n")

# ------------------------------------------------------------
# PE LAYOUT
# ------------------------------------------------------------

layout = [
    "ANIIMO PE LAYOUT",
    "FILE="+game,
    "FILE_SIZE=%d" % len(data),
    "SHA256="+__import__("hashlib").sha256(data).hexdigest(),
    "PE_TYPE="+pe_type,
    "IMAGE_BASE=0x%X" % imagebase,
    "SECTION_COUNT=%d" % len(sections),
    "METADATA_FILE_OFFSET=0x%X" % metadata_offset,
    "METADATA_RVA="+(
        "0x%X" % metadata_rva if metadata_rva is not None else "UNMAPPED"
    ),
    "METADATA_VA="+(
        "0x%X" % metadata_va if metadata_va is not None else "UNMAPPED"
    ),
    "METADATA_SECTION="+str(metadata_section),
    "EXCEPTION_FUNCTIONS=%d" % len(functions)
]

for s in sections:
    layout.append(
        "{name} RVA=0x{va:X} VS=0x{vs:X} RAW=0x{raw:X} "
        "RAWSIZE=0x{rawsz:X} FLAGS=0x{chars:X}".format(**s)
    )

save("PE_LAYOUT.txt","\n".join(layout)+"\n")

# ------------------------------------------------------------
# SUMMARY
# ------------------------------------------------------------

summary = [
    "ANIIMO METADATA LOADER XREF SCAN V2.1",
    "PYTHON="+sys.version.split()[0],
    "CAPSTONE="+capstone.__version__,
    "FILE_SIZE=%d" % len(data),
    "PE_TYPE="+pe_type,
    "IMAGE_BASE=0x%X" % imagebase,
    "METADATA_FILE_OFFSET=0x%X" % metadata_offset,
    "METADATA_RVA="+(
        "0x%X" % metadata_rva if metadata_rva is not None else "UNMAPPED"
    ),
    "METADATA_VA="+(
        "0x%X" % metadata_va if metadata_va is not None else "UNMAPPED"
    ),
    "METADATA_SECTION="+str(metadata_section),
    "METADATA_STRING_OCCURRENCES=%d" % string_count,
    "IMPORT_FUNCTIONS=%d" % len(imports),
    "IAT_SLOTS=%d" % len(iat),
    "EXCEPTION_FUNCTIONS=%d" % len(functions),
    "TOTAL_XREFS=%d" % len(xref_rows),
    "FUNCTIONS_WITH_XREFS=%d" % len(function_refs),
    "OUTPUT="+outdir,
    "",
    "========== XREF COUNTS =========="
]

for (kind,symbol),count in sorted(counts.items(),key=lambda x:-x[1]):
    summary.append("%s | %s | COUNT=%d" % (kind,symbol,count))

summary.append("\n========== FIRST XREFS ==========")

for row in xref_rows[:30]:
    kind,symbol,addr,rva,mn,ops,sec,fb,fe,ft = row
    summary.append(
        "%s %s @ 0x%X | %s %s | FUNC=%s" %
        (kind,symbol,addr,mn,ops,ft)
    )

summary.append("\n========== IMPORTANT IMPORTS ==========")
summary.extend(import_lines[1:35])

save("SUMMARY.txt","\n".join(summary)+"\n")

print("\n".join(summary))
