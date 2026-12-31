#!/usr/bin/env python3
import argparse,csv,os
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import GA90 as g
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_OP_REG,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP,X86_INS_CALL

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
FOCUS_RVAS={0x17a7a00,0x17a7da0,0x17a80b0,0x17a8260,0x17a82e0,0x17a8750,0x17a8c10,0x17a8d70,0x17a8e70,0x17a9120,0x17a93a0}
FOCUS_START=19520
FOCUS_END=19621
PAIR_SETS=((0xC0,0xC8),(0xD0,0xD8))
PAIR_OFFSETS={x for pair in PAIR_SETS for x in pair}

def csvout(path,fields,rows):
    with path.open("w",encoding="utf-8-sig",newline="") as f:
        w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore")
        w.writeheader();w.writerows(rows)

def reg_family(name):
    aliases={
      "rax":"rax","eax":"rax","ax":"rax","al":"rax","ah":"rax",
      "rbx":"rbx","ebx":"rbx","bx":"rbx","bl":"rbx","bh":"rbx",
      "rcx":"rcx","ecx":"rcx","cx":"rcx","cl":"rcx","ch":"rcx",
      "rdx":"rdx","edx":"rdx","dx":"rdx","dl":"rdx","dh":"rdx",
      "rsi":"rsi","esi":"rsi","si":"rsi","sil":"rsi",
      "rdi":"rdi","edi":"rdi","di":"rdi","dil":"rdi",
      "rbp":"rbp","ebp":"rbp","bp":"rbp","bpl":"rbp",
      "rsp":"rsp","esp":"rsp","sp":"rsp","spl":"rsp"
    }
    if name in aliases:return aliases[name]
    for n in range(8,16):
        root="r"+str(n)
        if name in (root,root+"d",root+"w",root+"b"):return root
    return name

def fmt_ins(ins,base):
    return "0x%X: %s %s"%(ins.address-base,ins.mnemonic,ins.op_str)

def last_write(insns,at,family,md,limit=48):
    if not family:return (-1,"")
    floor=max(0,at-limit)
    for j in range(at-1,floor-1,-1):
        try:_,wr=insns[j].regs_access()
        except Exception:continue
        names={reg_family(md.reg_name(x)) for x in wr}
        if family in names:return (j,fmt_ins(insns[j],BASE))
    return (-1,"")

def source_memory(ins):
    for op in ins.operands:
        if op.type==X86_OP_MEM:
            b=ins._cs.reg_name(op.mem.base) if getattr(ins,"_cs",None) and op.mem.base else ""
            return b,op.mem.disp
    return "",""

def focus_call_trace(m,funcs,focus_functions,lookup):
    md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
    rows=[];contexts=[]
    for st in sorted(focus_functions):
        if st not in funcs:continue
        en,fo=funcs[st]
        insns=list(md.disasm(m[fo:fo+en-st],BASE+st))
        mids=",".join(map(str,lookup.get(st,[])))
        for i,ins in enumerate(insns):
            if ins.id!=X86_INS_CALL or not ins.operands:continue
            op=ins.operands[0]
            if op.type==X86_OP_IMM:continue
            kind="register" if op.type==X86_OP_REG else "memory" if op.type==X86_OP_MEM else "other"
            target_reg=md.reg_name(op.reg) if op.type==X86_OP_REG else ""
            target_family=reg_family(target_reg) if target_reg else ""
            def_idx,def_text=last_write(insns,i,target_family,md) if target_family else (-1,"")
            src_base="";src_disp="";base_def=""
            if def_idx>=0:
                src_base,src_disp=source_memory(insns[def_idx])
                if src_base:
                    base_idx,base_def=last_write(insns,def_idx,reg_family(src_base),md)
            elif op.type==X86_OP_MEM:
                src_base=md.reg_name(op.mem.base) if op.mem.base else ""
                src_disp=op.mem.disp
                if src_base:
                    _,base_def=last_write(insns,i,reg_family(src_base),md)
            args={}
            for nm in ("rcx","rdx","r8","r9"):
                _,args[nm]=last_write(insns,i,nm,md)
            rows.append({
                "function_rva":hex(st),"scripts_method_indices":mids,
                "site_rva":hex(ins.address-BASE),"call_kind":kind,
                "call_operand":ins.op_str,"target_definition":def_text,
                "target_source_base":src_base,"target_source_disp":hex(src_disp) if isinstance(src_disp,int) else "",
                "target_base_definition":base_def,
                "arg_rcx_definition":args["rcx"],"arg_rdx_definition":args["rdx"],
                "arg_r8_definition":args["r8"],"arg_r9_definition":args["r9"]
            })
            lo=max(0,i-12);hi=min(len(insns),i+3)
            contexts.append("\nCALL "+hex(ins.address-BASE)+" FUNCTION "+hex(st)+" METHODS "+mids+
                            "\n"+"\n".join((">> " if j==i else "   ")+fmt_ins(insns[j],BASE) for j in range(lo,hi)))
    return rows,contexts

_WF=None
_WM=None
_WMD=None
_WLOOKUP={}

def _worker_init(dll_path,lookup):
    global _WF,_WM,_WMD,_WLOOKUP
    _WF=open(dll_path,"rb")
    import mmap
    _WM=mmap.mmap(_WF.fileno(),0,access=mmap.ACCESS_READ)
    _WMD=Cs(CS_ARCH_X86,CS_MODE_64)
    _WMD.detail=True
    _WLOOKUP=lookup

def _scan_pair_chunk(chunk):
    scanned=0;all_hits=0;groups=[]
    for st,en,fo in chunk:
        insns=_WMD.disasm(_WM[fo:fo+en-st],BASE+st)
        bybase={}
        for ins in insns:
            scanned+=1
            for op in ins.operands:
                if op.type!=X86_OP_MEM:continue
                me=op.mem
                if me.base in (0,X86_REG_RIP,X86_REG_RSP,X86_REG_RBP) or me.index:continue
                if me.disp not in PAIR_OFFSETS:continue
                base=_WMD.reg_name(me.base);fam=reg_family(base)
                access=g.access(op,ins)
                bybase.setdefault(fam,{}).setdefault(me.disp,[]).append({
                    "function_rva":hex(st),
                    "scripts_method_indices":",".join(map(str,_WLOOKUP.get(st,[]))),
                    "base_register":fam,"field_offset":hex(me.disp),
                    "access":access,"site_rva":hex(ins.address-BASE),
                    "instruction":ins.mnemonic+" "+ins.op_str
                })
        for base,fields in bybase.items():
            keys=set(fields)
            matches=[p for p in PAIR_SETS if set(p).issubset(keys)]
            if not matches:continue
            all_hits+=sum(len(v) for v in fields.values())
            flat=[]
            for pair in matches:
                for off in pair:flat.extend(fields.get(off,[]))
            readn=sum(1 for x in flat if x["access"] in ("R","RW"))
            writen=sum(1 for x in flat if x["access"] in ("W","RW"))
            groups.append({
                "function_rva":hex(st),
                "scripts_method_indices":",".join(map(str,_WLOOKUP.get(st,[]))),
                "base_register":base,
                "paired_offsets":";".join("/".join(hex(x) for x in p) for p in matches),
                "read_rows":str(readn),"write_rows":str(writen),
                "accesses":flat
            })
    return scanned,all_hits,groups

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--dll",required=True);ap.add_argument("--meta",required=True);ap.add_argument("--out",required=True)
    a=ap.parse_args()
    dll=Path(a.dll);meta=Path(a.meta);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
    ds=g.sha(dll);ms=g.sha(meta)
    if ds!=DLL_SHA:raise SystemExit("GAMEASSEMBLY_HASH_CHANGED="+ds)
    if ms!=META_SHA:raise SystemExit("METADATA_HASH_CHANGED="+ms)
    f,m,secs,off,secname,base=g.parse_pe(dll)
    if base!=BASE:raise SystemExit("IMAGE_BASE_MISMATCH")
    funcs,starts=g.pdata_functions(m,secs,off)
    sm=g.scripts_module(m,secs,off,secname)
    lookup,byidx,method_rows=g.method_map(m,sm,funcs,starts)
    focus_methods=[x for x in method_rows if FOCUS_START<=int(x["method_index"])<FOCUS_END]
    focus_functions={int(x["owner_rva"],16) for x in focus_methods if x["owner_rva"]}
    focus_functions|=FOCUS_RVAS
    focus_functions={x for x in focus_functions if x in funcs}
    call_rows,contexts=focus_call_trace(m,funcs,focus_functions,lookup)
    items=[(st,funcs[st][0],funcs[st][1]) for st in sorted(funcs)]
    chunk_size=4000
    chunks=[items[i:i+chunk_size] for i in range(0,len(items),chunk_size)]
    workers=min(7,max(1,os.cpu_count() or 1))
    pair_groups=[];scans=0;pair_hits=0
    with ProcessPoolExecutor(max_workers=workers,initializer=_worker_init,
          initargs=(str(dll),lookup)) as pool:
        for count,hits,groups in pool.map(_scan_pair_chunk,chunks):
            scans+=count;pair_hits+=hits;pair_groups.extend(groups)
    pair_rows=[]
    summary_rows=[]
    for group in pair_groups:
        summary_rows.append({k:group[k] for k in ("function_rva","scripts_method_indices","base_register","paired_offsets","read_rows","write_rows")})
        pair_rows.extend(group["accesses"])
    pair_rows.sort(key=lambda x:(int(x["function_rva"],16),int(x["site_rva"],16)))
    summary_rows.sort(key=lambda x:(int(x["function_rva"],16),x["base_register"]))
    truncated=False
    if len(pair_rows)>50000:
        pair_rows=pair_rows[:50000];truncated=True
    if len(summary_rows)>20000:
        summary_rows=summary_rows[:20000];truncated=True
    indirect=sum(1 for x in call_rows if x["call_kind"]=="register")
    memory_calls=sum(1 for x in call_rows if x["call_kind"]=="memory")
    summary=[
      "ANIIMO GA92 INDIRECT CALL AND FIELD-PAIR DATAFLOW (STATIC READ ONLY)",
      "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
      "P_DATA_FUNCTIONS="+str(len(funcs)),
      "SCRIPTS_METHOD_COUNT="+str(sm["count"]),
      "FOCUS_METHOD_ROWS="+str(len(focus_methods)),
      "FOCUS_FUNCTIONS="+str(len(focus_functions)),
      "FOCUS_INDIRECT_CALLS="+str(len(call_rows)),
      "FOCUS_REGISTER_INDIRECT_CALLS="+str(indirect),
      "FOCUS_MEMORY_INDIRECT_CALLS="+str(memory_calls),
      "FOCUS_CALLS_WITH_TARGET_DEFINITION="+str(sum(1 for x in call_rows if x["target_definition"])),
      "GLOBAL_FUNCTIONS_SCANNED="+str(len(funcs)),
      "GLOBAL_SCAN_WORKERS="+str(workers),
      "GLOBAL_INSTRUCTIONS_SCANNED="+str(scans),
      "GLOBAL_FUNCTIONS_WITH_PAIRED_FIELDS="+str(len(pair_groups)),
      "GLOBAL_PAIRED_FIELD_ACCESS_ROWS="+str(pair_hits),
      "EMITTED_PAIR_ACCESS_ROWS="+str(len(pair_rows)),
      "OUTPUT_TRUNCATED="+str(truncated).lower(),
      "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
      "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
      "GA92_CALL_AND_FIELD_PAIR_TRACE_COMPLETE=True"
    ]
    (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
    csvout(out/"01_call_trace.csv",[
      "function_rva","scripts_method_indices","site_rva","call_kind","call_operand",
      "target_definition","target_source_base","target_source_disp","target_base_definition",
      "arg_rcx_definition","arg_rdx_definition","arg_r8_definition","arg_r9_definition"
    ],call_rows)
    csvout(out/"02_field_pair_accesses.csv",[
      "function_rva","scripts_method_indices","base_register","field_offset","access","site_rva","instruction"
    ],pair_rows)
    csvout(out/"03_field_pair_functions.csv",[
      "function_rva","scripts_method_indices","base_register","paired_offsets","read_rows","write_rows"
    ],summary_rows)
    (out/"04_call_context.txt").write_text("\n".join(contexts)+"\n",encoding="utf-8")
    (out/"05_notes.txt").write_text("\n".join([
      "GA92 NOTES",
      "The call trace is a bounded linear backward-definition heuristic, not full control-flow or SSA analysis. A reported definition is the nearest preceding instruction that writes the call-target register.",
      "target_source_base/disp describe the memory operand in that nearest definition when present. target_base_definition is the nearest earlier write to that base register.",
      "Argument-register definitions are nearest preceding writes to RCX/RDX/R8/R9; they are context clues, not proof of ABI meaning at that call.",
      "The global scan groups accesses to +0xC0/+0xC8 or +0xD0/+0xD8 when one base register is used for both offsets in one function. This does not by itself prove the two fields belong to one object or have the same semantic type.",
      "A candidate with write_rows greater than zero is worth prioritizing for constructor/initializer analysis, but base-register reuse can create false pairings.",
      "The scan covers all .pdata functions and uses read-only file mappings. No process memory is accessed and no game or UAB files are modified.",
      "Input SHA256 values are checked before the scan."
    ])+"\n",encoding="utf-8")
    files=list(out.iterdir())
    for p in files:
        if p.is_file() and p.stat().st_size>100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
    print("\n".join(summary),flush=True)
    print("===== INDIRECT CALL TRACE (FIRST 40) =====",flush=True)
    for x in call_rows[:40]:print(x,flush=True)
    print("===== PAIRED-FIELD FUNCTIONS (FIRST 100) =====",flush=True)
    for x in summary_rows[:100]:print(x,flush=True)
    m.close();f.close()

if __name__=="__main__":main()
