#!/usr/bin/env python3
# Aniimo V26: complete native-code cross-reference scan for all live-decoded IL2CPP StringLiteral cells.
# Reuses V25's verified live string snapshot. No game files or process memory are modified.
import os,sys,struct,hashlib,re,csv,json,time,collections,concurrent.futures,bisect,mmap
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL,CS_GRP_JUMP,CS_AC_READ,CS_AC_WRITE
from capstone.x86 import X86_OP_MEM,X86_OP_IMM,X86_REG_RIP

EXPECTED_DLL="74504bbf1935d68c1d534387350cfc8a162c9d94451f5fad2aaafda8b54cd242"
EXPECTED_META="213773df1df2feaba74e75252a5823a3fa3a26e161ed6798935054ce9e60ddff"
IMAGE_BASE_EXPECTED=0x180000000
V25_MIN_STRINGS=50000
MAX_OWNER_DISASM=1800
MAX_REPORT_BYTES=45000000

_MM=_BASE=_TARGETS=None
def init_worker(dll,base,targets):
    global _MM,_BASE,_TARGETS,_MD
    f=open(dll,"rb")
    _MM=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
    _BASE=base
    _TARGETS=targets
    _MD=Cs(CS_ARCH_X86,CS_MODE_64)
    _MD.detail=True

def scan_chunk(chunk):
    hits=[];decoded=errors=indirect=0
    for a,b,off in chunk:
        if off is None:continue
        try:
            for ins in _MD.disasm(_MM[off:off+b-a],_BASE+a):
                decoded+=1
                if (ins.group(CS_GRP_CALL) or ins.group(CS_GRP_JUMP)) and ins.operands and ins.operands[0].type!=X86_OP_IMM:
                    indirect+=1
                for oi,op in enumerate(ins.operands):
                    dest=None;kind=None
                    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                        dest=ins.address+ins.size+op.mem.disp-_BASE
                        if ins.mnemonic=="lea":kind="RIP_ADDRESS"
                        else:
                            rd=bool(op.access & CS_AC_READ);wr=bool(op.access & CS_AC_WRITE)
                            kind="RIP_READ_WRITE" if rd and wr else "RIP_WRITE" if wr else "RIP_READ" if rd else "RIP_MEMORY"
                    elif op.type==X86_OP_IMM and (ins.group(CS_GRP_CALL) or ins.group(CS_GRP_JUMP)):
                        dest=op.imm-_BASE
                        kind="DIRECT_CALL" if ins.group(CS_GRP_CALL) else "DIRECT_JUMP"
                    if dest in _TARGETS:
                        hits.append((dest,a,b,ins.address-_BASE,ins.mnemonic,ins.op_str,kind,oi))
        except Exception:errors+=1
    return decoded,errors,indirect,hits

def hsha(p):
    h=hashlib.sha256()
    with open(p,"rb") as f:
        for block in iter(lambda:f.read(4*1024*1024),b""):h.update(block)
    return h.hexdigest()
def u16(b,o):return struct.unpack_from("<H",b,o)[0]
def u32(b,o):return struct.unpack_from("<I",b,o)[0]
def u64(b,o):return struct.unpack_from("<Q",b,o)[0]
def main():
    if len(sys.argv)!=6:
        raise SystemExit("usage: V26.py GameAssembly.dll global-metadata.dat V25_live_report.txt V20_native_xref.txt output_dir")
    dll,meta,v25,native,out=sys.argv[1:]
    for p in (dll,meta,v25,native):
        if not os.path.isfile(p):raise SystemExit("REQUIRED_INPUT_MISSING="+p)
    ds=hsha(dll);ms=hsha(meta)
    if ds!=EXPECTED_DLL:raise SystemExit("DLL_SHA256_MISMATCH="+ds)
    if ms!=EXPECTED_META:raise SystemExit("METADATA_SHA256_MISMATCH="+ms)
    os.makedirs(out,exist_ok=True)
    print("V26_PHASE=INPUT_VALIDATION",flush=True)
    # Recover the already verified live string snapshot from V25.
    strings={};tokens={};v25_dll=v25_meta=None;in_section=False
    pat=re.compile(r'^CELL_RVA=0x([0-9A-Fa-f]+).*?TOKEN=0x([0-9A-Fa-f]+).*?LIVE_STRING=(.*)$')
    with open(v25,"r",encoding="utf-8",errors="replace") as f:
        for line in f:
            if line.startswith("DLL_SHA256="):v25_dll=line.strip().split("=",1)[1]
            elif line.startswith("METADATA_SHA256="):v25_meta=line.strip().split("=",1)[1]
            if line.startswith("[ALL WHOLE-.DATA TYPE-5 TOKENS]"):in_section=True;continue
            if in_section and line.startswith("["):break
            if in_section:
                m=pat.match(line.strip())
                if m:
                    r=int(m.group(1),16);t=int(m.group(2),16);v=m.group(3)
                    tokens[r]=t
                    if v.startswith('"'):
                        try:strings[r]=json.loads(v)
                        except Exception:pass
    if v25_dll!=EXPECTED_DLL or v25_meta!=EXPECTED_META:raise SystemExit("V25_REPORT_HASH_IDENTITY_MISMATCH")
    if len(strings)<V25_MIN_STRINGS:raise SystemExit("V25_LIVE_STRING_SNAPSHOT_INCOMPLETE="+str(len(strings)))
    if len(tokens)<V25_MIN_STRINGS:raise SystemExit("V25_TOKEN_INVENTORY_INCOMPLETE="+str(len(tokens)))
    print("V26_V25_LIVE_STRINGS=%d TOKENS=%d"%(len(strings),len(tokens)),flush=True)

    f=open(dll,"rb");mm=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
    if mm[:2]!=b"MZ":raise SystemExit("INVALID_MZ")
    pe=u32(mm,0x3c);op=pe+24;ns=u16(mm,pe+6);osz=u16(mm,pe+20)
    if mm[pe:pe+4]!=b"PE\0\0" or u16(mm,op)!=0x20b:raise SystemExit("INVALID_PE32_PLUS")
    base=u64(mm,op+24)
    if base!=IMAGE_BASE_EXPECTED:raise SystemExit("IMAGE_BASE_CHANGED="+hex(base))
    sections=[]
    for i in range(ns):
        o=op+osz+i*40
        sections.append((mm[o:o+8].split(b"\0")[0].decode("ascii","replace"),u32(mm,o+12),u32(mm,o+8),u32(mm,o+16),u32(mm,o+20),u32(mm,o+36)))
    def sec(r):
        for x in sections:
            if x[1]<=r<x[1]+max(x[2],x[3]):return x
        return None
    def rf(r):
        x=sec(r)
        if x and r-x[1]<x[3]:return x[4]+r-x[1]
        return None
    def file_to_rva(p):
        for x in sections:
            if x[4]<=p<x[4]+x[3]:return x[1]+p-x[4]
        return None
    data=next((x for x in sections if x[0]==".data"),None)
    rd=next((x for x in sections if x[0]==".rdata"),None)
    pdata=next((x for x in sections if x[0]==".pdata"),None)
    if not data or not rd or not pdata:raise SystemExit("REQUIRED_PE_SECTION_MISSING")
    # Verify every V25 cell remains a type-5 qword in the current on-disk DLL.
    for r,t in tokens.items():
        p=rf(r)
        if p is None or u32(mm,p)!=t or u32(mm,p+4)!=0:raise SystemExit("V25_CELL_NO_LONGER_MATCHES_DLL="+hex(r))
    # Parse .pdata exception directory into all native functions.
    exr=u32(mm,op+112+24);exs=u32(mm,op+112+28);ex=rf(exr)
    if ex is None or exs==0:raise SystemExit("EXCEPTION_TABLE_UNMAPPED")
    funcs=[]
    for i in range(exs//12):
        a=u32(mm,ex+i*12);b=u32(mm,ex+i*12+4)
        if b>a and b-a<=0x20000:
            funcs.append((a,b,rf(a)))
    funcs.sort();starts=[x[0] for x in funcs];func_by_start={x[0]:x for x in funcs}
    if len(funcs)<300000:raise SystemExit("FUNCTION_TABLE_INCOMPLETE="+str(len(funcs)))

    # Targets include direct .data StringLiteral cells and .rdata pointer slots that point to them.
    target_labels=collections.defaultdict(set)
    for r in tokens:target_labels[r].add(("STRING_CELL",r))
    rlo=rd[4];rhi=min(len(mm),rlo+rd[3]);rdata_ptrs=0
    for p in range((rlo+7)//8*8,rhi-7,8):
        v=u64(mm,p)
        if base<=v<base+len(mm):
            target=v-base
            if target in tokens:
                rr=file_to_rva(p)
                if rr is not None:
                    target_labels[rr].add(("RDATA_STRING_POINTER",target));rdata_ptrs+=1

    # Bring forward known ComputeShader / vegetation method-slot target labels from V20.
    method_targets={}
    re_target=re.compile(r'^TARGET_RVA=0x([0-9A-Fa-f]+) LABELS=(.*)$')
    with open(native,"r",encoding="utf-8",errors="replace") as nf:
        for line in nf:
            mt=re_target.match(line.strip())
            if not mt:continue
            r=int(mt.group(1),16);lab=mt.group(2)
            if re.search(r"METHOD_SLOT|COMPUTE_SHADER|VEGETATION_CULLING|TERRAIN_DETAIL_DENSITY|TERRAIN_DETAIL_OBJECT_DENSITY",lab,re.I):
                target_labels[r].add(("NATIVE_METHOD_SLOT",lab[:220]))
                method_targets[r]=lab[:220]
    wrappers={
      0x4451050:"ComputeShader.SetFloat(string,float) wrapper / PropertyToID",
      0x44500A0:"ComputeShader.SetFloat(int,float) wrapper",
      0x4450260:"ComputeShader.SetFloatArray(int,float[]) wrapper",
      0x44514B0:"ComputeShader.SetFloatArray(string,float[]) wrapper",
      0x4451100:"ComputeShader.SetInt(string,int) wrapper",
      0x4450180:"ComputeShader.SetVector(int,Vector4) wrapper",
      0x44511B0:"ComputeShader.SetVector(string,Vector4) wrapper",
    }
    for r,label in wrappers.items():target_labels[r].add(("KNOWN_WRAPPER",label))
    targets=set(target_labels)
    print("V26_TARGETS=%d STRING_CELLS=%d RDATA_STRING_POINTERS=%d METHOD_SLOTS=%d WRAPPERS=%d FUNCTIONS=%d"%(len(targets),len(tokens),rdata_ptrs,len(method_targets),len(wrappers),len(funcs)),flush=True)

    # Full native xref scan over every .pdata function.
    chunks=[funcs[i:i+2400] for i in range(0,len(funcs),2400)]
    workers=max(1,min(8,(os.cpu_count() or 2)-1))
    decoded=errors=indirect=done=0;hits=[];started=time.time()
    with concurrent.futures.ProcessPoolExecutor(max_workers=workers,initializer=init_worker,initargs=(dll,base,targets)) as pool:
        for dd,ee,ii,hh in pool.map(scan_chunk,chunks,chunksize=1):
            decoded+=dd;errors+=ee;indirect+=ii;hits.extend(hh);done+=1
            if done%20==0:
                print("V26_PROGRESS=%d/%d INSTRUCTIONS=%d XREFS=%d ELAPSED=%.1f"%(done,len(chunks),decoded,len(hits),time.time()-started),flush=True)
    elapsed=time.time()-started
    byowner=collections.defaultdict(list);bytarget=collections.Counter()
    for h in hits:
        byowner[h[1]].append(h);bytarget[(h[6],h[0])]+=1

    # Map each xref back to the decoded string(s), or to a method slot / wrapper.
    semantic=re.compile(r"density|vegetation|grass|foliage|plant|leaf|blade|wind|cull|instance|generate|terrain|homegrass|sway",re.I)
    owner_strings=collections.defaultdict(set);owner_apis=collections.defaultdict(set)
    string_xrefs=[];api_xrefs=[]
    for h in hits:
        target,owner,fe,site,mn,ops,kind,oi=h
        for tag,val in target_labels.get(target,()):
            if tag=="STRING_CELL":
                st=strings.get(val)
                if st is not None:
                    owner_strings[owner].add((val,st))
                    string_xrefs.append((val,st,owner,site,kind,mn,ops))
            elif tag=="RDATA_STRING_POINTER":
                st=strings.get(val)
                if st is not None:
                    owner_strings[owner].add((val,st))
                    string_xrefs.append((val,st,owner,site,kind+" via .rdata",mn,ops))
            elif tag in ("NATIVE_METHOD_SLOT","KNOWN_WRAPPER"):
                owner_apis[owner].add((target,tag,val))
                api_xrefs.append((target,owner,site,kind,val,mn,ops))
    semantic_owners={o for o,ss in owner_strings.items() if any(semantic.search(st) for _,st in ss)}
    compute_owners={o for o,aa in owner_apis.items() if any(re.search(r"COMPUTE_SHADER|ComputeShader",str(x),re.I) for x in aa)}
    joint=semantic_owners & compute_owners
    # Owners directly call known wrappers, including integer/hash forms.
    direct_wrapper_owners={h[1] for h in hits if h[0] in wrappers and h[6]=="DIRECT_CALL"}
    # Candidate functions: semantic string xrefs, compute method-slot refs, or direct wrapper calls.
    candidate_owners=semantic_owners|compute_owners|direct_wrapper_owners
    print("V26_SCAN_COMPLETE INSTRUCTIONS=%d ERRORS=%d HITS=%d SEMANTIC_OWNERS=%d COMPUTE_SLOT_OWNERS=%d JOINT_OWNERS=%d WRAPPER_CALL_OWNERS=%d"%(decoded,errors,len(hits),len(semantic_owners),len(compute_owners),len(joint),len(direct_wrapper_owners)),flush=True)

    # Save a compact CSV index of all native refs that resolve to semantic strings or compute wrappers/slots.
    csvp=os.path.join(out,"02_SEMANTIC_STRING_NATIVE_XREFS_V26.csv")
    with open(csvp,"w",newline="",encoding="utf-8-sig") as cf:
        w=csv.writer(cf);w.writerow(["cell_rva","live_string","owner_rva","site_rva","xref_kind","mnemonic","operands"])
        for row in sorted(string_xrefs,key=lambda x:(x[2],x[3],x[0])):
            if semantic.search(row[1]):w.writerow([hex(row[0]),row[1],hex(row[2]),hex(row[3]),row[4],row[5],row[6]])
        w.writerow([]);w.writerow(["method_slot_or_wrapper_rva","owner_rva","site_rva","xref_kind","label","mnemonic","operands"])
        for row in sorted(api_xrefs,key=lambda x:(x[1],x[2],x[0])):
            w.writerow([hex(row[0]),hex(row[1]),hex(row[2]),row[3],row[4],row[5],row[6]])

    # Detailed report.
    rp=os.path.join(out,"01_FULL_NATIVE_STRING_XREF_AND_VEGETATION_CALLERS_V26.txt")
    outl=[
      "ANIIMO V26 FULL NATIVE STRING-LITERAL XREF / VEGETATION CALLER ANALYSIS (READ ONLY)",
      "DLL_SHA256="+ds,"METADATA_SHA256="+ms,"IMAGE_BASE=0x%X"%base,
      "V25_LIVE_STRING_SNAPSHOT="+v25,"V25_LIVE_STRINGS=%d"%len(strings),"V25_TYPE5_CELLS=%d"%len(tokens),
      "FUNCTIONS=%d"%len(funcs),"INSTRUCTIONS=%d"%decoded,"DECODE_ERRORS=%d"%errors,
      "INDIRECT_CALLS_OR_JUMPS=%d"%indirect,"WORKERS=%d"%workers,"CHUNKS=%d"%len(chunks),"ELAPSED_SECONDS=%.1f"%elapsed,
      "TARGETS=%d"%len(targets),"RDATA_STRING_POINTER_TARGETS=%d"%rdata_ptrs,
      "NATIVE_METHOD_SLOT_TARGETS=%d"%len(method_targets),"KNOWN_WRAPPER_TARGETS=%d"%len(wrappers),
      "TOTAL_XREFS=%d"%len(hits),"UNIQUE_OWNERS=%d"%len(byowner),
      "SEMANTIC_STRING_OWNERS=%d"%len(semantic_owners),"COMPUTE_SHADER_METHOD_SLOT_OWNERS=%d"%len(compute_owners),
      "OWNERS_WITH_BOTH_SEMANTIC_STRING_AND_COMPUTE_SHADER_SLOT=%d"%len(joint),
      "DIRECT_WRAPPER_CALL_OWNERS=%d"%len(direct_wrapper_owners),
      "CANDIDATE_OWNER_DISASSEMBLIES=%d"%min(len(candidate_owners),MAX_OWNER_DISASM),"READ_ONLY=True","",
      "[SEMANTIC STRING XREFS]"
    ]
    for cell,st,owner,site,kind,mn,ops in sorted(string_xrefs,key=lambda x:(x[2],x[3],x[0])):
        if semantic.search(st):
            outl.append("CELL_RVA=0x%X STRING=%s OWNER=0x%X SITE=0x%X KIND=%s INSN=%s %s"%(cell,json.dumps(st,ensure_ascii=False),owner,site,kind,mn,ops))
    outl+=["","[COMPUTE SHADER METHOD SLOT / WRAPPER XREFS]"]
    for target,owner,site,kind,label,mn,ops in sorted(api_xrefs,key=lambda x:(x[1],x[2],x[0])):
        outl.append("TARGET_RVA=0x%X OWNER=0x%X SITE=0x%X KIND=%s LABEL=%s INSN=%s %s"%(target,owner,site,kind,label,mn,ops))
    outl+=["","[OWNER DISASSEMBLY: SEMANTIC STRING OR COMPUTE-SHADER CONNECTION]"]
    owner_list=sorted(candidate_owners,key=lambda o:(0 if o in joint else 1 if o in semantic_owners else 2,o))[:MAX_OWNER_DISASM]
    report_chars=sum(len(x)+1 for x in outl)
    for owner in owner_list:
        fn=func_by_start.get(owner)
        if not fn:continue
        a,b,off=fn
        ownstr=sorted(owner_strings.get(owner,set()),key=lambda x:(x[0],x[1]))
        ownapi=sorted(owner_apis.get(owner,set()),key=lambda x:(x[0],x[1]))
        ownhits=byowner.get(owner,[])
        owner_lines=[]
        owner_lines.append("\nOWNER=0x%X END=0x%X XREFS=%d SEMANTIC_STRINGS=%d COMPUTE_API_REFS=%d JOINT=%s"%(owner,b,len(ownhits),sum(1 for _,s in ownstr if semantic.search(s)),len(ownapi),owner in joint))
        for cell,st in ownstr:
            if semantic.search(st):owner_lines.append("  STRING_CELL=0x%X STRING=%s"%(cell,json.dumps(st,ensure_ascii=False)))
        for tr,tag,val in ownapi:owner_lines.append("  API_TARGET=0x%X TYPE=%s LABEL=%s"%(tr,tag,val))
        if off is not None:
            md=Cs(CS_ARCH_X86,CS_MODE_64)
            for ins in md.disasm(mm[off:off+b-a],base+a):
                owner_lines.append("  %08X %-9s %s"%(ins.address-base,ins.mnemonic,ins.op_str))
        owner_bytes=sum(len(x)+1 for x in owner_lines)
        if report_chars+owner_bytes>MAX_REPORT_BYTES:
            outl.append("REPORT_TRUNCATED_AT_MAX_OWNER_DISASM_BYTES")
            break
        outl.extend(owner_lines)
        report_chars+=owner_bytes
    with open(rp,"w",encoding="utf-8") as rfout:rfout.write("\n".join(outl)+"\n")

    summary=os.path.join(out,"SUMMARY.txt")
    with open(summary,"w",encoding="utf-8") as sf:
        sf.write("ANIIMO V26 FULL NATIVE STRINGLITERAL / VEGETATION XREF\n")
        sf.write("DLL_SHA256=%s\nMETADATA_SHA256=%s\n"%(ds,ms))
        sf.write("V25_LIVE_STRINGS=%d\nV25_TYPE5_CELLS=%d\n"%(len(strings),len(tokens)))
        sf.write("FUNCTIONS=%d\nINSTRUCTIONS=%d\nDECODE_ERRORS=%d\n"%(len(funcs),decoded,errors))
        sf.write("TARGETS=%d\nRDATA_STRING_POINTER_TARGETS=%d\nNATIVE_METHOD_SLOT_TARGETS=%d\n"%(len(targets),rdata_ptrs,len(method_targets)))
        sf.write("TOTAL_XREFS=%d\nUNIQUE_OWNERS=%d\n"%(len(hits),len(byowner)))
        sf.write("SEMANTIC_STRING_XREFS=%d\nSEMANTIC_STRING_OWNERS=%d\n"%(sum(1 for x in string_xrefs if semantic.search(x[1])),len(semantic_owners)))
        sf.write("COMPUTE_SHADER_METHOD_SLOT_OWNERS=%d\nJOINT_OWNERS=%d\nDIRECT_WRAPPER_CALL_OWNERS=%d\n"%(len(compute_owners),len(joint),len(direct_wrapper_owners)))
        sf.write("REPORT=%s\nREPORT_BYTES=%d\nCSV=%s\nCSV_BYTES=%d\nELAPSED_SECONDS=%.1f\nREAD_ONLY=True\n"%(rp,os.path.getsize(rp),csvp,os.path.getsize(csvp),elapsed))
        for o in sorted(joint):
            sf.write("JOINT_OWNER=0x%X STRINGS=%s APIs=%s\n"%(o,";".join(s for _,s in sorted(owner_strings[o]) if semantic.search(s)),";".join(v for _,_,v in sorted(owner_apis[o]))))
    print(open(summary,"r",encoding="utf-8").read(),end="")

if __name__=="__main__":main()
