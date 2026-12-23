import os, sys, struct, bisect
from collections import defaultdict

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

DLL = os.environ["ANIIMO_GAMEASSEMBLY"]
OUT = os.environ["ANIIMO_OUTPUT"]
REPORT = os.path.join(OUT,"STRING_XREF_REPORT.txt")
SUMMARY = os.path.join(OUT,"SUMMARY.txt")
BASE = 0x180000000

with open(DLL,"rb") as f:
    data=f.read()

def u16(o): return struct.unpack_from("<H",data,o)[0]
def u32(o): return struct.unpack_from("<I",data,o)[0]

pe=u32(0x3c)
if data[pe:pe+4] != b"PE\0\0":
    raise RuntimeError("PE inválido")

nsec=u16(pe+6)
optsz=u16(pe+20)
opt=pe+24

if u16(opt)!=0x20b:
    raise RuntimeError("Esperado PE32+")

image_size=u32(opt+56)
exc_rva,exc_size=struct.unpack_from("<II",data,opt+112+24)

sections=[]
st=opt+optsz

for i in range(nsec):
    o=st+i*40
    name=data[o:o+8].split(b"\0",1)[0].decode("ascii","replace")
    vs,va,rs,rp=struct.unpack_from("<IIII",data,o+8)
    sections.append((name,va,vs,rs,rp))

def rva_to_off(rva):
    for name,va,vs,rs,rp in sections:
        if va<=rva<va+max(vs,rs):
            x=rp+rva-va
            return x if 0<=x<len(data) else None
    return rva if 0<=rva<len(data) else None

def off_to_rva(value):
    for name,va,vs,rs,rp in sections:
        if rp<=value<rp+rs:
            return va+value-rp
    return None

# ------------------------------------------------------------
# Funções x64: .pdata
# ------------------------------------------------------------

eo=rva_to_off(exc_rva)
if eo is None:
    raise RuntimeError("Não foi possível localizar .pdata")

functions=[]

for i in range(exc_size//12):
    o=eo+i*12
    if o+12>len(data): break

    b,e,u=struct.unpack_from("<III",data,o)

    if b and e>b and e<=image_size:
        functions.append((b,e,u))

functions.sort()
starts=[x[0] for x in functions]

def owner(rva):
    i=bisect.bisect_right(starts,rva)-1
    if i>=0 and functions[i][0]<=rva<functions[i][1]:
        return functions[i]
    return None

# ------------------------------------------------------------
# Strings alvo (offsets de arquivo confirmados no relatório)
# ------------------------------------------------------------

targets=[
    (0x5973240,"BCrypt.dll",22,"utf-16le"),
    (0x5973280,"BCryptGenRandom",15,"ascii"),
    (0x59D69F0,"LoadLibraryA",12,"ascii"),
    (0x59D6FFA,"decryption",10,"ascii"),
    (0x598AF0D,"Zstd_descriptor",80,"ascii"),
    (0x5985480,"Metadata_Unmanaged_descriptor",100,"ascii"),
    (0x59AD253,"MetaData_Array_descriptor",100,"ascii"),
    (0x59AD2F3,"MetaData_Native_descriptor",100,"ascii"),
    (0x6613628,"global-metadata.dat",18,"ascii"),
]

target_map={}

for fileoff,label,length,encoding in targets:
    rva=off_to_rva(fileoff)
    if rva is None:
        continue
    target_map[rva]=(fileoff,label,length,encoding)

# ------------------------------------------------------------
# Decodificação de instruções
# ------------------------------------------------------------

textsec=next((x for x in sections if x[0]==".text"),None)
if not textsec:
    raise RuntimeError(".text não localizado")

_,textva,textvs,textrs,textraw=textsec

md=Cs(CS_ARCH_X86,CS_MODE_64)
md.detail=True

string_xrefs=defaultdict(list)
function_cache={}
call_xrefs=defaultdict(list)
instructions_total=0

key_calls={
    0x519080:"METADATA_FILE_OPEN",
    0x519570:"METADATA_INITIALIZER",
    0x554940:"POST_OPEN_MAPPING",
    0x55CBE0:"METADATA_HEADER_INITIALIZER",
    0x59CE20:"CRYPTO_RANDOM_CONTEXT",
    0x59D360:"FILE_MAPPING",
    0x59D860:"MAP_VIEW",
}

# Uma única passagem pelas funções, preservando limites de função.
for fn in functions:
    begin,end,unwind=fn
    fo=rva_to_off(begin)
    if fo is None:
        continue

    size=min(end-begin,0x20000)
    raw=data[fo:fo+size]
    insns=list(md.disasm(raw,BASE+begin))
    function_cache[begin]=insns
    instructions_total+=len(insns)

    for ins in insns:
        site=ins.address-BASE

        # Referências RIP-relative: LEA, MOV e outras.
        for op in ins.operands:
            if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                target=ins.address+ins.size+op.mem.disp-BASE

                for trva,(fileoff,label,length,encoding) in target_map.items():
                    if trva<=target<trva+length:
                        string_xrefs[trva].append(
                            (site,ins.mnemonic,ins.op_str,target-trva,begin,end)
                        )

            # Referências por endereço imediato absoluto ou RVA.
            elif op.type==X86_OP_IMM:
                value=op.imm
                if value>=BASE:
                    value-=BASE

                for trva,(fileoff,label,length,encoding) in target_map.items():
                    if trva<=value<trva+length:
                        string_xrefs[trva].append(
                            (site,ins.mnemonic,ins.op_str,value-trva,begin,end)
                        )

        # Chamadas diretas às funções da cadeia de metadata.
        if ins.mnemonic=="call":
            for op in ins.operands:
                if op.type==X86_OP_IMM:
                    target=op.imm-BASE
                    if target in key_calls:
                        call_xrefs[target].append((site,begin,end))
                    break

# ------------------------------------------------------------
# Relatório
# ------------------------------------------------------------

out=[]
summary=[]

def emit(s=""):
    out.append(str(s))

def function_text(fnstart):
    fn=owner(fnstart)
    return "0x%X-0x%X"%(fn[0],fn[1]) if fn else "UNKNOWN"

def file_string(fileoff,encoding,limit):
    raw=data[fileoff:fileoff+limit]

    # Contexto da string original, incluindo o prefixo antes dela.
    start=fileoff
    while start>max(0,fileoff-160) and data[start-1]!=0:
        start-=1

    end=data.find(b"\0",fileoff,min(len(data),fileoff+limit))
    if end<0:
        end=min(len(data),fileoff+limit)

    if encoding=="utf-16le":
        # Strings UTF-16 terminam em dois bytes nulos.
        end=fileoff
        while end+1<len(data) and end<fileoff+limit:
            if data[end:end+2]==b"\0\0":
                break
            end+=2
        value=data[start:end].decode("utf-16le","replace")
    else:
        value=data[start:end].decode("ascii","replace")

    return start,end,value,raw

emit("ANIIMO STRING CROSS REFERENCE ANALYSIS")
emit("GAMEASSEMBLY_SIZE=%d"%len(data))
emit("IMAGE_SIZE=0x%X"%image_size)
emit("FUNCTION_COUNT=%d"%len(functions))
emit("INSTRUCTIONS_DECODED=%d"%instructions_total)
emit("STRING_TARGETS=%d"%len(target_map))

emit("")
emit("="*100)
emit("========== TARGET STRINGS AND CODE XREFS ==========")

for trva,(fileoff,label,length,encoding) in target_map.items():
    emit("")
    emit("-"*90)
    emit("TARGET=%s RVA=0x%X FILE_OFFSET=0x%X"%(label,trva,fileoff))

    start,end,value,raw=file_string(fileoff,encoding,160)
    emit("CONTAINING_STRING=%s"%repr(value))
    emit("RAW_CONTEXT_BEFORE=%s"%data[max(0,fileoff-32):fileoff].hex(" "))
    emit("RAW_CONTEXT_AFTER=%s"%data[fileoff:min(len(data),fileoff+64)].hex(" "))

    refs=string_xrefs.get(trva,[])
    emit("XREF_COUNT=%d"%len(refs))

    seen=set()
    for site,mnemonic,opstr,delta,fnstart,fnend in refs:
        key=(site,delta)
        if key in seen: continue
        seen.add(key)

        emit("XREF_SITE=0x%X FUNCTION=0x%X-0x%X OFFSET_IN_STRING=+0x%X %s %s"%
             (site,fnstart,fnend,delta,mnemonic,opstr))

        insns=function_cache.get(fnstart,[])
        idx=next((i for i,x in enumerate(insns) if x.address==BASE+site),None)

        if idx is not None:
            for ins in insns[max(0,idx-5):min(len(insns),idx+6)]:
                marker=">>>" if ins.address==BASE+site else "   "
                emit("%s 0x%X %-10s %s"%
                     (marker,ins.address,ins.mnemonic,ins.op_str))

        summary.append("%s XREF=0x%X FUNCTION=%s"%
                       (label,site,function_text(fnstart)))

# ------------------------------------------------------------
# Chamadas diretas da cadeia metadata
# ------------------------------------------------------------

emit("")
emit("="*100)
emit("========== METADATA CALLER RELATIONSHIPS ==========")

for target,label in key_calls.items():
    refs=call_xrefs.get(target,[])
    emit("")
    emit("%s TARGET=0x%X COUNT=%d"%(label,target,len(refs)))

    for site,fnstart,fnend in refs:
        emit("CALL_SITE=0x%X CALLER=0x%X-0x%X"%(site,fnstart,fnend))

        insns=function_cache.get(fnstart,[])
        idx=next((i for i,x in enumerate(insns) if x.address==BASE+site),None)

        if idx is not None:
            for ins in insns[max(0,idx-18):min(len(insns),idx+19)]:
                marker=">>>" if ins.address==BASE+site else "   "
                emit("%s 0x%X %-10s %s"%
                     (marker,ins.address,ins.mnemonic,ins.op_str))

        summary.append("%s CALLER=0x%X SITE=0x%X"%
                       (label,fnstart,site))

# ------------------------------------------------------------
# Referências a decryption e BCrypt:
# investigar se elas são chamadas, nomes de API ou apenas texto.
# ------------------------------------------------------------

emit("")
emit("="*100)
emit("========== CRITICAL FINDINGS ==========")

for trva,(fileoff,label,length,encoding) in target_map.items():
    refs=string_xrefs.get(trva,[])
    if label in ("BCrypt.dll","BCryptGenRandom","LoadLibraryA","decryption"):
        emit("%s: XREFS=%d"%(label,len(refs)))
        for site,mnemonic,opstr,delta,fnstart,fnend in refs:
            emit("  SITE=0x%X OWNER=0x%X-0x%X INSTRUCTION=%s %s"%
                 (site,fnstart,fnend,mnemonic,opstr))

emit("")
emit("="*100)
emit("========== SUMMARY ==========")
emit("INSTRUCTIONS_DECODED=%d"%instructions_total)

for x in summary:
    emit(x)

with open(REPORT,"w",encoding="utf-8") as f:
    f.write("\n".join(out))

summary_lines=[
    "ANIIMO STRING XREF RESULT",
    "REPORT="+REPORT,
    "FILE_SIZE="+str(len(data)),
    "FUNCTION_COUNT="+str(len(functions)),
    "INSTRUCTIONS_DECODED="+str(instructions_total),
    "",
    "STRING REFERENCES:"
]
summary_lines.extend(summary)
summary_lines += ["","CRITICAL TARGET COUNTS:"]

for trva,(fileoff,label,length,encoding) in target_map.items():
    if label in ("BCrypt.dll","BCryptGenRandom","LoadLibraryA","decryption",
                 "Zstd_descriptor","Metadata_Unmanaged_descriptor"):
        summary_lines.append("%s XREFS=%d"%(label,len(string_xrefs.get(trva,[]))))

summary_lines += ["","METADATA CALLERS:"]
for target,label in key_calls.items():
    summary_lines.append("%s CALLERS=%d"%(label,len(call_xrefs.get(target,[]))))

with open(SUMMARY,"w",encoding="utf-8") as f:
    f.write("\n".join(summary_lines))

print("\n".join(summary_lines))
print("REPORT_BYTES="+str(os.path.getsize(REPORT)))