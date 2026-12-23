import os, mmap, struct, gc
from collections import defaultdict
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

DLL=os.environ["ANIIMO_GAMEASSEMBLY"]; OUT=os.environ["ANIIMO_OUTPUT"]
os.makedirs(OUT,exist_ok=True)
BASE=0x180000000
REPORT=os.path.join(OUT,"STRING_XREF_REPORT.txt")
SUMMARY=os.path.join(OUT,"SUMMARY.txt")
PROGRESS=os.path.join(OUT,"PROGRESS.txt")

def progress(s):
    with open(PROGRESS,"w",encoding="utf-8") as f: f.write(s+"\n")
    print(s,flush=True)

def ctx(insns,i):
    return "\n".join("%s 0x%X %-10s %s"%(">>>" if j==i else "   ",insns[j].address,insns[j].mnemonic,insns[j].op_str)
                     for j in range(max(0,i-5),min(len(insns),i+6)))

with open(DLL,"rb") as fh:
    data=mmap.mmap(fh.fileno(),0,access=mmap.ACCESS_READ)
    u16=lambda o:struct.unpack_from("<H",data,o)[0]
    u32=lambda o:struct.unpack_from("<I",data,o)[0]
    pe=u32(0x3c)
    if data[pe:pe+4]!=b"PE\0\0": raise RuntimeError("PE invalido")
    nsec,optsz=u16(pe+6),u16(pe+20); opt=pe+24
    if u16(opt)!=0x20b: raise RuntimeError("Esperado PE32+")
    image_size=u32(opt+56); exc_rva,exc_size=struct.unpack_from("<II",data,opt+112+24)
    sections=[]; st=opt+optsz
    for i in range(nsec):
        o=st+i*40; name=data[o:o+8].split(b"\0",1)[0].decode("ascii","replace")
        vs,va,rs,rp=struct.unpack_from("<IIII",data,o+8); sections.append((name,va,vs,rs,rp))
    def rvaoff(r):
        for name,va,vs,rs,rp in sections:
            if va<=r<va+max(vs,rs):
                x=rp+r-va
                return x if 0<=x<len(data) else None
        return r if 0<=r<len(data) else None
    def offrva(o):
        for name,va,vs,rs,rp in sections:
            if rp<=o<rp+rs:return va+o-rp
        return None
    text=next((s for s in sections if s[0]==".text"),None)
    if not text: raise RuntimeError(".text nao localizado")
    _,textva,textvs,textrs,textraw=text; textend=textraw+textrs; text_rva_end=textva+max(textvs,textrs)
    eo=rvaoff(exc_rva)
    if eo is None: raise RuntimeError(".pdata nao localizado")
    funcs=[]
    for i in range(exc_size//12):
        o=eo+i*12
        if o+12>len(data):break
        b,e,u=struct.unpack_from("<III",data,o)
        if b and e>b and e<=image_size and textva<=b<text_rva_end:funcs.append((b,e))
    funcs.sort()
    rawtargets=[
      (0x5973240,"BCrypt.dll",22,"utf-16le"),(0x5973280,"BCryptGenRandom",15,"ascii"),
      (0x59D69F0,"LoadLibraryA",12,"ascii"),(0x59D6FFA,"decryption",10,"ascii"),
      (0x598AF0D,"Zstd_descriptor",80,"ascii"),(0x5985480,"Metadata_Unmanaged_descriptor",100,"ascii"),
      (0x59AD253,"MetaData_Array_descriptor",100,"ascii"),(0x59AD2F3,"MetaData_Native_descriptor",100,"ascii"),
      (0x6613628,"global-metadata.dat",18,"ascii")]
    targets={r:(o,l,n,e) for o,l,n,e in rawtargets if (r:=offrva(o)) is not None}
    calls={0x519080:"METADATA_FILE_OPEN",0x519570:"METADATA_INITIALIZER",0x554940:"POST_OPEN_MAPPING",
      0x55CBE0:"METADATA_HEADER_INITIALIZER",0x59CE20:"CRYPTO_RANDOM_CONTEXT",0x59D360:"FILE_MAPPING",0x59D860:"MAP_VIEW"}
    md=Cs(CS_ARCH_X86,CS_MODE_64); md.detail=True
    sx=defaultdict(list); cx=defaultdict(list); total=decoded=skipped=0
    progress("START functions=%d targets=%d; mmap; one function at a time"%(len(funcs),len(targets)))
    for fi,(begin,end) in enumerate(funcs,1):
        fo=rvaoff(begin)
        if fo is None or fo<textraw or fo>=textend: skipped+=1; continue
        size=min(end-begin,0x20000,textend-fo)
        if size<=0: skipped+=1; continue
        raw=data[fo:fo+size]; insns=list(md.disasm(raw,BASE+begin))
        decoded+=1; total+=len(insns); sh=[]; ch=[]
        for idx,ins in enumerate(insns):
            site=ins.address-BASE
            for op in ins.operands:
                target=None
                if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:target=ins.address+ins.size+op.mem.disp-BASE
                elif op.type==X86_OP_IMM:target=op.imm-BASE if op.imm>=BASE else op.imm
                if target is not None:
                    for tr,(off,label,length,enc) in targets.items():
                        if tr<=target<tr+length:sh.append((tr,site,ins.mnemonic,ins.op_str,target-tr,idx))
            if ins.mnemonic=="call":
                for op in ins.operands:
                    if op.type==X86_OP_IMM:
                        t=op.imm-BASE
                        if t in calls:ch.append((t,site,idx))
                        break
        for tr,site,mn,op,delta,idx in sh:sx[tr].append((site,mn,op,delta,begin,end,ctx(insns,idx)))
        for t,site,idx in ch:cx[t].append((site,begin,end,ctx(insns,idx)))
        del raw,insns,sh,ch
        if fi%5000==0:
            progress("PROGRESS %d/%d decoded=%d instructions=%d xrefs=%d"%(fi,len(funcs),decoded,total,sum(map(len,sx.values()))))
            gc.collect()

    out=[]; summ=[]
    def emit(x=""):out.append(str(x))
    def getstr(off,enc,limit=160):
        if enc=="utf-16le":
            start=off; floor=max(0,off-160)
            while start-2>=floor and data[start-2:start]!=b"\0\0":start-=2
            end=off
            while end+1<min(len(data),off+limit) and data[end:end+2]!=b"\0\0":end+=2
            return data[start:end].decode("utf-16le","replace")
        start=off; floor=max(0,off-160)
        while start>floor and data[start-1]!=0:start-=1
        end=data.find(b"\0",off,min(len(data),off+limit))
        if end<0:end=min(len(data),off+limit)
        return data[start:end].decode("ascii","replace")
    emit("ANIIMO STRING XREF V2");emit("FILE_SIZE=%d"%len(data));emit("FUNCTIONS=%d"%len(funcs))
    emit("DECODED=%d SKIPPED=%d INSTRUCTIONS=%d"%(decoded,skipped,total))
    emit("MEMORY_STRATEGY=mmap; per-function disassembly; no global instruction cache")
    emit("\n========== STRING TARGETS ==========")
    for tr,(off,label,length,enc) in targets.items():
        refs=sx.get(tr,[]);emit("\nTARGET=%s RVA=0x%X FILE_OFFSET=0x%X"%(label,tr,off))
        emit("STRING=%s"%repr(getstr(off,enc)));emit("XREF_COUNT=%d"%len(refs))
        seen=set()
        for site,mn,op,delta,fs,fe,c in refs:
            if (site,delta) in seen:continue
            seen.add((site,delta));emit("XREF=0x%X FUNCTION=0x%X-0x%X +0x%X %s %s"%(site,fs,fe,delta,mn,op));emit(c)
            summ.append("%s XREF=0x%X FUNCTION=0x%X-0x%X"%(label,site,fs,fe))
    emit("\n========== METADATA CALLERS ==========")
    for t,label in calls.items():
        refs=cx.get(t,[]);emit("\n%s TARGET=0x%X COUNT=%d"%(label,t,len(refs)))
        for site,fs,fe,c in refs:
            emit("CALL=0x%X CALLER=0x%X-0x%X"%(site,fs,fe));emit(c)
            summ.append("%s CALLER=0x%X SITE=0x%X"%(label,fs,site))
    emit("\n========== SUMMARY ==========");out.extend(summ)
    with open(REPORT,"w",encoding="utf-8") as f:f.write("\n".join(out))
    lines=["ANIIMO STRING XREF V2 RESULT","REPORT="+REPORT,"FILE_SIZE="+str(len(data)),
      "FUNCTIONS="+str(len(funcs)),"DECODED="+str(decoded),"SKIPPED="+str(skipped),"INSTRUCTIONS="+str(total)]
    lines.extend(summ);lines.append("CRITICAL TARGET COUNTS")
    for tr,(off,label,n,enc) in targets.items():
        if label in ("BCrypt.dll","BCryptGenRandom","LoadLibraryA","decryption","Zstd_descriptor","Metadata_Unmanaged_descriptor"):
            lines.append("%s XREFS=%d"%(label,len(sx.get(tr,[]))))
    lines.append("METADATA CALLERS")
    for t,label in calls.items():lines.append("%s CALLERS=%d"%(label,len(cx.get(t,[]))))
    with open(SUMMARY,"w",encoding="utf-8") as f:f.write("\n".join(lines))
    progress("COMPLETE decoded=%d/%d instructions=%d report_bytes=%d summary_bytes=%d"%(decoded,len(funcs),total,os.path.getsize(REPORT),os.path.getsize(SUMMARY)))
    print("\n".join(lines));data.close()
