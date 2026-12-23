import os, mmap, struct, bisect, gc
from collections import defaultdict
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

DLL=os.environ["ANIIMO_GAMEASSEMBLY"]
OUT=os.environ["ANIIMO_OUTPUT"]
os.makedirs(OUT,exist_ok=True)
BASE=0x180000000
REPORT=os.path.join(OUT,"LOADER_FOCUSED_REPORT.txt")
SUMMARY=os.path.join(OUT,"SUMMARY.txt")
PROGRESS=os.path.join(OUT,"PROGRESS.txt")

def progress(s):
    with open(PROGRESS,"w",encoding="utf-8") as f:f.write(s+"\n")
    print(s,flush=True)

with open(DLL,"rb") as fh:
    d=mmap.mmap(fh.fileno(),0,access=mmap.ACCESS_READ)
    u16=lambda o:struct.unpack_from("<H",d,o)[0]
    u32=lambda o:struct.unpack_from("<I",d,o)[0]
    u64=lambda o:struct.unpack_from("<Q",d,o)[0]
    pe=u32(0x3c)
    if d[pe:pe+4]!=b"PE\0\0":raise RuntimeError("PE invalido")
    nsec,optsz=u16(pe+6),u16(pe+20);opt=pe+24
    if u16(opt)!=0x20b:raise RuntimeError("Esperado PE32+")
    image_size=u32(opt+56)
    import_rva,import_size=struct.unpack_from("<II",d,opt+112+8)
    exc_rva,exc_size=struct.unpack_from("<II",d,opt+112+24)
    sections=[];st=opt+optsz
    for i in range(nsec):
        o=st+i*40;name=d[o:o+8].split(b"\0",1)[0].decode("ascii","replace")
        vs,va,rs,rp=struct.unpack_from("<IIII",d,o+8)
        sections.append((name,va,vs,rs,rp))
    def rvaoff(r):
        for name,va,vs,rs,rp in sections:
            if va<=r<va+max(vs,rs):
                x=rp+r-va
                return x if 0<=x<len(d) else None
        return r if 0<=r<len(d) else None
    def cstr(off,limit=260):
        if off is None or off<0 or off>=len(d):return ""
        end=d.find(b"\0",off,min(len(d),off+limit))
        if end<0:end=min(len(d),off+limit)
        return d[off:end].decode("ascii","replace")
    def data_string(rva):
        off=rvaoff(rva)
        if off is None:return ""
        raw=bytes(d[off:min(len(d),off+180)])
        if len(raw)>=8 and raw[1]==0 and all(raw[i+1]==0 for i in range(0,min(len(raw)-1,40),2)):
            end=0
            while end+1<len(raw) and raw[end:end+2]!=b"\0\0":end+=2
            s=raw[:end].decode("utf-16le","replace")
        else:
            end=raw.find(b"\0")
            if end<0:end=len(raw)
            s=raw[:end].decode("ascii","replace")
        if len(s)>=4 and sum(1 for ch in s if ch.isprintable())/len(s)>.88:return s[:180]
        return ""

    eo=rvaoff(exc_rva)
    if eo is None:raise RuntimeError(".pdata nao localizado")
    funcs=[]
    for i in range(exc_size//12):
        o=eo+i*12
        if o+12>len(d):break
        b,e,uw=struct.unpack_from("<III",d,o)
        if b and e>b and e<=image_size:funcs.append((b,e,uw))
    funcs.sort();starts=[x[0] for x in funcs]
    def owner(r):
        i=bisect.bisect_right(starts,r)-1
        if i>=0 and funcs[i][0]<=r<funcs[i][1]:return funcs[i]
        return None

    imports={}
    imp_off=rvaoff(import_rva) if import_rva else None
    if imp_off is not None:
        for di in range(min(import_size//20+2,4096)):
            o=imp_off+di*20
            if o+20>len(d):break
            oft,ts,fc,name_rva,ft=struct.unpack_from("<IIIII",d,o)
            if not any((oft,ts,fc,name_rva,ft)):break
            dll=cstr(rvaoff(name_rva)).lower()
            thunk_rva=oft or ft
            thunk_off=rvaoff(thunk_rva)
            if thunk_off is None:continue
            for ti in range(4096):
                to=thunk_off+ti*8
                if to+8>len(d):break
                value=u64(to)
                if value==0:break
                if value&0x8000000000000000:name="#"+str(value&0xffff)
                else:
                    no=rvaoff(value&0x7fffffffffffffff)
                    name=cstr(no+2 if no is not None else None)
                imports[ft+ti*8]=dll+"!"+name

    candidates=[
      (0x519570,"METADATA_INITIALIZER",True),(0x55CBE0,"METADATA_HEADER_INITIALIZER",True),
      (0x554940,"POST_OPEN_MAPPING",True),(0x59D360,"FILE_MAPPING",False),
      (0x59D860,"MAP_VIEW",False),(0x59CE20,"CRYPTO_CONTEXT",False),
      (0x4E8151,"DYNAMIC_API_RESOLVER_A",False),(0x4F6150,"DYNAMIC_API_RESOLVER_B",False),
      (0x5314E0,"DYNAMIC_API_RESOLVER_C",False),(0x531680,"DYNAMIC_API_RESOLVER_D",False),
      (0x531710,"DYNAMIC_API_RESOLVER_E",False),(0x556CF0,"DYNAMIC_API_RESOLVER_F",False),
      (0x583290,"DYNAMIC_API_RESOLVER_G",False),(0x583310,"DYNAMIC_API_RESOLVER_H",False),
      (0x583FE0,"DYNAMIC_API_RESOLVER_I",False),(0x587940,"DYNAMIC_API_RESOLVER_J",False),
      (0x58C140,"DYNAMIC_API_RESOLVER_K",False),(0x5B5C5C,"DYNAMIC_API_RESOLVER_L",False),
      (0x5B6340,"DYNAMIC_API_RESOLVER_M",False),(0x5C9E04,"DYNAMIC_API_RESOLVER_N",False)]
    selected={}
    for addr,label,full in candidates:
        fn=owner(addr)
        if fn:
            selected.setdefault(fn[0],{"end":fn[1],"labels":[],"full":False})
            selected[fn[0]]["labels"].append(label)
            selected[fn[0]]["full"]=selected[fn[0]]["full"] or full

    md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
    report=[];summary=[];api_contexts=[]
    def emit(s=""):report.append(str(s))
    progress("START selected_functions=%d imports=%d"%(len(selected),len(imports)))

    for idx,(begin,meta) in enumerate(sorted(selected.items()),1):
        end=meta["end"];fo=rvaoff(begin)
        if fo is None:continue
        insns=list(md.disasm(d[fo:fo+min(end-begin,0x40000)],BASE+begin))
        emit("\n"+"="*110)
        emit("FUNCTION "+",".join(meta["labels"])+" RVA=0x%X RANGE=0x%X-0x%X INSTRUCTIONS=%d"%(begin,begin,end,len(insns)))
        calls_found=[];refs_found=[];api_indices=[]
        for ii,ins in enumerate(insns):
            if ins.mnemonic=="call":
                name="";target=""
                if ins.operands:
                    op=ins.operands[0]
                    if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                        irva=ins.address+ins.size+op.mem.disp-BASE
                        name=imports.get(irva,"")
                        target="IAT_RVA=0x%X"%irva
                    elif op.type==X86_OP_IMM:target="TARGET_RVA=0x%X"%(op.imm-BASE)
                if name or target.startswith("TARGET_RVA"):calls_found.append((ins.address-BASE,name,target))
                if name and any(x in name.lower() for x in ("getprocaddress","getmodulehandle","loadlibrary","crypt","mapview","createfilemapping","virtualalloc","virtualprotect","readfile")):
                    api_indices.append(ii)
            for op in ins.operands:
                if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                    tr=ins.address+ins.size+op.mem.disp-BASE
                    s=data_string(tr)
                    if s:refs_found.append((ins.address-BASE,tr,s,ins.mnemonic,ins.op_str))
        emit("DIRECT_OR_IAT_CALLS=%d"%len(calls_found))
        for site,name,target in calls_found:emit("CALL_SITE=0x%X %s %s"%(site,name,target))
        emit("RIP_STRING_REFERENCES=%d"%len(refs_found))
        seen=set()
        for site,tr,s,mn,op in refs_found:
            if (tr,s) in seen:continue
            seen.add((tr,s))
            emit("RIP_STRING site=0x%X target=0x%X %s %s VALUE=%r"%(site,tr,mn,op,s))
        emit("API_CALL_CONTEXTS=%d"%len(api_indices))
        for ii in api_indices:
            ins=insns[ii];op=ins.operands[0] if ins.operands else None;name=""
            if op and op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                irva=ins.address+ins.size+op.mem.disp-BASE;name=imports.get(irva,"")
            block=insns[max(0,ii-14):min(len(insns),ii+9)]
            c="\n".join("%s 0x%X %-10s %s"%(">>>" if x.address==ins.address else "   ",x.address,x.mnemonic,x.op_str) for x in block)
            emit("\nAPI_CONTEXT "+name+" SITE=0x%X"%(ins.address-BASE));emit(c)
            api_contexts.append((begin,name,ins.address-BASE))
        if meta["full"]:
            emit("FULL_DISASSEMBLY_BEGIN")
            for ins in insns:emit("0x%X %-10s %s"%(ins.address,ins.mnemonic,ins.op_str))
            emit("FULL_DISASSEMBLY_END")
        summary.append("%s RVA=0x%X END=0x%X INSTRUCTIONS=%d CALLS=%d RIP_STRINGS=%d API_CALLS=%d"%
          (",".join(meta["labels"]),begin,end,len(insns),len(calls_found),len(refs_found),len(api_indices)))
        del insns
        gc.collect()
        progress("PROGRESS function=%d/%d label=%s"%(idx,len(selected),",".join(meta["labels"])))

    with open(REPORT,"w",encoding="utf-8") as f:f.write("\n".join(report))
    lines=["ANIIMO METADATA LOADER FOCUSED ANALYSIS","DLL_SIZE="+str(len(d)),
      "PDB_FUNCTION_RECORDS="+str(len(funcs)),"IMPORT_IAT_ENTRIES="+str(len(imports)),
      "FOCUSED_FUNCTIONS="+str(len(selected)),""]
    lines.extend(summary);lines.extend(["","DYNAMIC API / CRYPTO / MAPPING CALL SITES:"])
    for begin,name,site in api_contexts:lines.append("FUNCTION=0x%X API=%s SITE=0x%X"%(begin,name,site))
    with open(SUMMARY,"w",encoding="utf-8") as f:f.write("\n".join(lines))
    progress("COMPLETE report_bytes=%d summary_bytes=%d"%(os.path.getsize(REPORT),os.path.getsize(SUMMARY)))
    print("\n".join(lines));d.close()
