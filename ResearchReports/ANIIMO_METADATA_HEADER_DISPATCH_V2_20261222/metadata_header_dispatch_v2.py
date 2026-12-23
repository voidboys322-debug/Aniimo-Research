import os,mmap,struct,bisect,gc
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86_const import X86_OP_MEM,X86_REG_RIP,X86_OP_IMM
DLL=os.environ["ANIIMO_GAMEASSEMBLY"]; OUT=os.environ["ANIIMO_OUTPUT"]; BASE=0x180000000
os.makedirs(OUT,exist_ok=True)
def save(n,s):
    with open(os.path.join(OUT,n),"w",encoding="utf-8") as f:f.write(s)
def fmt_ins(ins):
    return "0x%X  %-9s %s"%(ins.address-BASE,ins.mnemonic,ins.op_str)
with open(DLL,"rb") as fh:
    d=mmap.mmap(fh.fileno(),0,access=mmap.ACCESS_READ)
    u16=lambda o:struct.unpack_from("<H",d,o)[0]
    u32=lambda o:struct.unpack_from("<I",d,o)[0]
    pe=u32(0x3c); nsec=u16(pe+6); optsz=u16(pe+20); opt=pe+24
    if d[pe:pe+4]!=b"PE\0\0" or u16(opt)!=0x20b:raise RuntimeError("Not PE32+")
    image_size=u32(opt+56); st=opt+optsz; secs=[]
    for i in range(nsec):
        o=st+i*40
        name=d[o:o+8].split(b"\0",1)[0].decode("ascii","replace")
        vs,va,rs,rp=struct.unpack_from("<IIII",d,o+8)
        secs.append((name,va,vs,rs,rp))
    def off(r):
        for n,va,vs,rs,rp in secs:
            if va<=r<va+max(vs,rs):
                q=rp+r-va
                return q if 0<=q<len(d) else None
        return r if 0<=r<len(d) else None
    exc,sz=struct.unpack_from("<II",d,opt+112+24); eo=off(exc)
    if eo is None:raise RuntimeError("Exception directory unavailable")
    funcs=[]
    for i in range(sz//12):
        b,e,uw=struct.unpack_from("<III",d,eo+i*12)
        if b and e>b and e<=image_size:funcs.append((b,e))
    funcs.sort(); starts=[x[0] for x in funcs]
    def owner(r):
        i=bisect.bisect_right(starts,r)-1
        return funcs[i] if i>=0 and funcs[i][0]<=r<funcs[i][1] else None
    md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
    textsecs=[s for s in secs if s[0].lower()==".text" and s[3]]
    inst_by_func={}; rip_refs=[]; direct_calls=[]
    for n,va,vs,rs,rp in textsecs:
        for ins in md.disasm(d[rp:rp+rs],BASE+va):
            rva=ins.address-BASE; f=owner(rva)
            if f and (f[0]==0x55CBE0 or 0x58E900<=rva<0x58EB80):
                inst_by_func.setdefault(f[0],[]).append(ins)
            for op in ins.operands:
                if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                    dest=rva+ins.size+op.mem.disp
                    if f and (f[0]==0x55CBE0 or 0x58E900<=rva<0x58EB80):
                        rip_refs.append((f[0],rva,dest,ins.mnemonic,ins.op_str))
            if ins.mnemonic=="call" and ins.operands and ins.operands[0].type==X86_OP_IMM:
                dest=ins.operands[0].imm-BASE
                if f and (f[0]==0x55CBE0 or 0x58E900<=rva<0x58EB80):
                    direct_calls.append((f[0],rva,dest))
        gc.collect()
    lines=["ANIIMO METADATA HEADER DISPATCH V2","DLL_SIZE=%d FUNCTION_RECORDS=%d"%(len(d),len(funcs))]
    lines.append("\n[P-DATA FUNCTIONS AROUND DISPATCH]")
    for b,e in funcs:
        if 0x58E900<=b<0x58EB80 or (b<=0x58EA52<e):
            lines.append("FUNCTION RVA=0x%X END=0x%X SIZE=0x%X"%(b,e,e-b))
    lines.append("\n[DISPATCH NEIGHBORHOOD: 0x58E900-0x58EB80]")
    for n,va,vs,rs,rp in textsecs:
        if va<=0x58E900<va+rs:
            start=rp+(0x58E900-va); length=min(0x280,rs-(0x58E900-va))
            for ins in md.disasm(d[start:start+length],BASE+0x58E900):
                lines.append(fmt_ins(ins))
            break
    lines.append("\n[FUNCTIONS CONTAINING DISPATCH WINDOW]")
    for b,arr in sorted(inst_by_func.items()):
        if b!=0x55CBE0:
            f=owner(b)
            lines.append("OWNER RVA=0x%X END=0x%X DECODED=%d"%(b,f[1] if f else 0,len(arr)))
            lines.extend(fmt_ins(x) for x in arr)
    lines.append("\n[HEADER INITIALIZER CALL TARGETS]")
    callees=sorted(set(dst for src,site,dst in direct_calls if src==0x55CBE0))
    for dst in callees:
        f=owner(dst)
        lines.append("CALL_TARGET RVA=0x%X OWNER=%s"%(dst,("0x%X-0x%X"%(f[0],f[1])) if f else "NONE"))
        if f:
            fo=off(f[0])
            if fo is not None:
                arr=list(md.disasm(d[fo:fo+min(f[1]-f[0],0x1800)],BASE+f[0]))
                lines.extend(fmt_ins(x) for x in arr[:160])
    lines.append("\n[INITIALIZER RIP-RELATIVE REFERENCES]")
    for src,site,dest,mn,op in rip_refs:
        if src==0x55CBE0:lines.append("SITE=0x%X TARGET_RVA=0x%X %s %s"%(site,dest,mn,op))
    lines.append("\n[DIRECT CALL SITES]")
    for src,site,dst in direct_calls:
        lines.append("OWNER=0x%X SITE=0x%X TARGET=0x%X"%(src,site,dst))
    save("HEADER_DISPATCH_V2_REPORT.txt","\n".join(lines))
    summary=["ANIIMO METADATA HEADER DISPATCH V2","FUNCTION_RECORDS=%d"%len(funcs),
      "DISPATCH_WINDOW_FUNCTIONS=%d"%sum(1 for b in inst_by_func if b!=0x55CBE0),
      "INITIALIZER_DIRECT_CALLS=%d"%sum(1 for x in direct_calls if x[0]==0x55CBE0),
      "INITIALIZER_RIP_REFS=%d"%sum(1 for x in rip_refs if x[0]==0x55CBE0),
      "INITIALIZER_CALLEE_UNIQUE=%d"%len(callees),
      "REPORT_BYTES=%d"%os.path.getsize(os.path.join(OUT,"HEADER_DISPATCH_V2_REPORT.txt"))]
    save("SUMMARY.txt","\n".join(summary)); print("\n".join(summary)); d.close()
