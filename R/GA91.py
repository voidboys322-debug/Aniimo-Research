#!/usr/bin/env python3
import argparse,csv,struct,mmap,os
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import GA90 as g
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP,X86_INS_CALL

BASE=0x180000000
DLL_SHA="2b6dd603f54c74fd8e1b5da638951c1c28240b2c54d16cfce21a7c53cf52c936"
META_SHA="a2764e3ab787c5b98805785dc0fe3819cabb2332a849819b6a1bf7d555582ed5"
FOCUS_RVAS={0x17a7a00,0x17a7da0,0x17a80b0,0x17a8260,0x17a82e0,0x17a8750,0x17a8c10,0x17a8d70,0x17a8e70,0x17a9120,0x17a93a0}
FOCUS_START=19520
FOCUS_END=19621

def csvout(path,fields,rows):
    with path.open("w",encoding="utf-8-sig",newline="") as f:
        w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore")
        w.writeheader();w.writerows(rows)

_WF=None
_WM=None
_WMD=None
_WRANGES=()
_WWATCH=set()
_WLOOKUP={}

def _worker_init(dll_path,ranges,watch_cells,lookup):
    global _WF,_WM,_WMD,_WRANGES,_WWATCH,_WLOOKUP
    _WF=open(dll_path,"rb")
    _WM=mmap.mmap(_WF.fileno(),0,access=mmap.ACCESS_READ)
    _WMD=Cs(CS_ARCH_X86,CS_MODE_64)
    _WMD.detail=True
    _WRANGES=tuple(ranges)
    _WWATCH=set(watch_cells)
    _WLOOKUP=lookup

def _in_ranges(rv):
    for _,lo,hi in _WRANGES:
        if lo<=rv<hi:return True
    return False

def _scan_chunk(chunk):
    refs=[];count=0
    for st,en,fo in chunk:
        mids=",".join(map(str,_WLOOKUP.get(st,[])))
        for ins in _WMD.disasm(_WM[fo:fo+en-st],BASE+st):
            count+=1
            for op in ins.operands:
                if op.type!=X86_OP_MEM or op.mem.base!=X86_REG_RIP:continue
                tr=ins.address+ins.size+op.mem.disp-BASE
                inside=_in_ranges(tr)
                if not (inside or tr in _WWATCH):continue
                refs.append({
                    "function_rva":hex(st),"scripts_method_indices":mids,
                    "site_rva":hex(ins.address-BASE),"target_data_rva":hex(tr),
                    "in_table_window":str(inside).lower(),
                    "instruction":ins.mnemonic+" "+ins.op_str
                })
    return count,refs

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
    ptrs,ptr_windows,cells,local_count=g.static_ptrs(m,secs,byidx,funcs)
    focus_ptrs=[x for x in ptrs if int(x["target_rva"],16) in FOCUS_RVAS]
    by_section={}
    for x in focus_ptrs:by_section.setdefault(x["section"],[]).append(int(x["cell_rva"],16))
    ranges=[]
    for sec,vals in by_section.items():
        vals=sorted(set(vals))
        if not vals:continue
        groups=[];cur=[vals[0]]
        for v in vals[1:]:
            if v-cur[-1]<=0x80:cur.append(v)
            else:groups.append(cur);cur=[v]
        groups.append(cur)
        ss=next((z for z in secs if z["name"]==sec),None)
        if ss is None:continue
        for grp in groups:
            lo=max(ss["va"],grp[0]-0x40)
            hi=min(ss["va"]+max(ss["vs"],ss["rs"]),grp[-1]+0x48)
            ranges.append((sec,lo,hi))
    ranges.sort(key=lambda x:(x[0],x[1]))
    def in_ranges(rv):
        return any(lo<=rv<hi for _,lo,hi in ranges)

    method_by_rva={}
    for idx,rv in byidx.items():method_by_rva.setdefault(rv,[]).append(idx)
    focus_methods=[x for x in method_rows if FOCUS_START<=int(x["method_index"])<FOCUS_END]
    focus_functions={int(x["owner_rva"],16) for x in focus_methods if x["owner_rva"]}
    focus_functions|=FOCUS_RVAS
    focus_functions={x for x in focus_functions if x in funcs}

    # Raw qword view of code-pointer table neighborhoods.
    window_rows=[]
    watch_cells=set()
    for sec,lo,hi in ranges:
        s=next(z for z in secs if z["name"]==sec)
        for rv in range(lo,hi-7,8):
            fo=off(rv)
            if fo is None or fo+8>len(m):continue
            val=struct.unpack_from("<Q",m,fo)[0]
            tr=val-BASE if BASE<=val<BASE+0x80000000 else -1
            own=g.owner(tr,funcs,starts) if tr>=0 else None
            window_rows.append({
                "section":sec,"cell_rva":hex(rv),"value":hex(val),
                "target_rva":hex(tr) if tr>=0 else "",
                "target_owner_rva":hex(own) if own is not None else "",
                "scripts_method_indices":",".join(map(str,method_by_rva.get(own,[]))) if own is not None else "",
                "is_focus_method":str(tr in FOCUS_RVAS).lower()
            })
            watch_cells.add(rv)

    # Reverse static-data references: pointers from any .rdata/.data cell into the focus table windows.
    data_refs=[]
    for s in secs:
        if s["name"] not in (".rdata",".data"):continue
        lo=((s["raw"]+7)//8)*8;hi=min(len(m),s["raw"]+s["rs"])-8
        for p in range(lo,hi+1,8):
            val=struct.unpack_from("<Q",m,p)[0]
            tr=val-BASE if BASE<=val<BASE+0x80000000 else -1
            if tr>=0 and in_ranges(tr):
                cell=s["va"]+p-s["raw"]
                data_refs.append({
                    "section":s["name"],"source_cell_rva":hex(cell),
                    "value":hex(val),"target_rva":hex(tr),
                    "target_window":next((f"{x[0]}:{hex(x[1])}-{hex(x[2])}" for x in ranges if x[1]<=tr<x[2]),"")
                })
                watch_cells.add(cell)

    # Global scan is parallelized across seven workers. Each worker maps the DLL read-only.
    exec_sections=[s for s in secs if s["flags"]&0x20000000]
    exec_bytes=sum(s["rs"] for s in exec_sections)
    focus_indirect=[]
    md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
    for st in sorted(focus_functions):
        en,fo=funcs[st]
        insns=list(md.disasm(m[fo:fo+en-st],BASE+st))
        mids=",".join(map(str,lookup.get(st,[])))
        for i,ins in enumerate(insns):
            if ins.id==X86_INS_CALL and ins.operands and ins.operands[0].type!=X86_OP_IMM:
                prev=" | ".join(f"{z.mnemonic} {z.op_str}" for z in insns[max(0,i-3):i])
                focus_indirect.append({
                    "function_rva":hex(st),"scripts_method_indices":mids,
                    "site_rva":hex(ins.address-BASE),"call_operand":ins.op_str,
                    "preceding_instructions":prev
                })
    items=[(st,funcs[st][0],funcs[st][1]) for st in sorted(funcs)]
    chunk_size=5000
    chunks=[items[i:i+chunk_size] for i in range(0,len(items),chunk_size)]
    workers=min(7,max(1,os.cpu_count() or 1))
    code_refs=[];scans=0
    with ProcessPoolExecutor(max_workers=workers,initializer=_worker_init,
          initargs=(str(dll),ranges,list(watch_cells),lookup)) as pool:
        for count,refs in pool.map(_scan_chunk,chunks):
            scans+=count
            code_refs.extend(refs)

    # Entire Script method neighborhood disassembly, now paired with all-code xrefs.
    focus_dis=g.disassemble(m,funcs,focus_functions,lookup,"GA91_FOCUS")
    direct=g.direct_calls(m,secs,off,funcs,starts,FOCUS_RVAS)
    summary=[
        "ANIIMO GA91 DISPATCH DATA TABLE AND GLOBAL XREF TRACE (STATIC READ ONLY)",
        "GAMEASSEMBLY_SHA256="+ds,"METADATA_SHA256="+ms,
        "P_DATA_FUNCTIONS="+str(len(funcs)),
        "EXECUTABLE_SECTION_BYTES="+str(exec_bytes),
        "SCRIPTS_METHOD_COUNT="+str(sm["count"]),
        "SCRIPTS_UNIQUE_OWNER_FUNCTIONS="+str(len(lookup)),
        "FOCUS_METHOD_ROWS="+str(len(focus_methods)),
        "FOCUS_FUNCTIONS_DISASSEMBLED="+str(len(focus_functions)),
        "FOCUS_POINTER_CELLS="+str(len(focus_ptrs)),
        "TABLE_WINDOWS="+str(len(ranges)),
        "RAW_TABLE_QWORDS="+str(len(window_rows)),
        "STATIC_DATA_REFS_INTO_TABLE_WINDOWS="+str(len(data_refs)),
        "GLOBAL_FUNCTIONS_SCANNED="+str(len(funcs)),
        "GLOBAL_SCAN_WORKERS="+str(workers),
        "GLOBAL_INSTRUCTIONS_SCANNED="+str(scans),
        "GLOBAL_RIP_XREF_ROWS="+str(len(code_refs)),
        "FOCUS_INDIRECT_CALLS="+str(len(focus_indirect)),
        "FOCUS_DIRECT_CALL_XREF_ROWS="+str(len(direct)),
        "PROCESS_MEMORY_ACCESSED=FALSE","PROCESS_MEMORY_WRITTEN=FALSE",
        "GAME_FILES_MODIFIED=FALSE","UAB_FILES_MODIFIED=FALSE","READ_ONLY=True",
        "GA91_GLOBAL_TABLE_TRACE_COMPLETE=True"
    ]
    (out/"00.txt").write_text("\n".join(summary)+"\n",encoding="utf-8")
    csvout(out/"01_focus_methods.csv",["method_index","method_token","pointer_rva","owner_rva","exact_function_start"],focus_methods)
    csvout(out/"02_raw_table_windows.csv",["section","cell_rva","value","target_rva","target_owner_rva","scripts_method_indices","is_focus_method"],window_rows)
    csvout(out/"03_static_data_refs.csv",["section","source_cell_rva","value","target_rva","target_window"],data_refs)
    csvout(out/"04_global_code_xrefs.csv",["function_rva","scripts_method_indices","site_rva","target_data_rva","in_table_window","instruction"],code_refs)
    csvout(out/"05_focus_indirect_calls.csv",["function_rva","scripts_method_indices","site_rva","call_operand","preceding_instructions"],focus_indirect)
    csvout(out/"06_focus_direct_calls.csv",["target_rva","caller_rva","call_site_rva","caller_size"],direct)
    (out/"07_focus_disasm.txt").write_text(focus_dis,encoding="utf-8")
    (out/"08_notes.txt").write_text("\n".join([
        "GA91 NOTES",
        "This scan follows the static .data method-pointer neighborhoods that GA90 associated with the generation dispatcher family.",
        "It records raw qwords and reverse data pointers into the table windows, then scans every .pdata function for RIP-relative references into those windows or their referring static cells.",
        "RIP-relative references can reveal class/type metadata initialization or access paths, but absence of a match does not prove that no virtual/interface call path exists.",
        "Method pointer clusters are not assumed to be vtables until object/type identity is established.",
        "The dispatcher reads receiver +0x30 as mode; non-mode-1 path sends +0x34 as integer and +0x38 as float to the spatial sampler. The +0x34 integer is not proven to equal visible blade count.",
        "No process memory is accessed. No game/UAB files are modified. Both input hashes are verified before scan."
    ])+"\n",encoding="utf-8")
    files=list(out.iterdir())
    for p in files:
        if p.is_file() and p.stat().st_size>100_000_000:raise SystemExit("FILE_OVER_100MB="+p.name)
    print("\n".join(summary),flush=True)
    print("===== DATA TABLE WINDOWS =====",flush=True)
    for x in ranges:print(x[0]+","+hex(x[1])+","+hex(x[2]),flush=True)
    print("===== STATIC DATA REFERENCES (FIRST 100) =====",flush=True)
    for x in data_refs[:100]:print(",".join(x.values()),flush=True)
    print("===== GLOBAL CODE XREFS (FIRST 160) =====",flush=True)
    for x in code_refs[:160]:print(",".join(x.values()),flush=True)
    print("===== FOCUS INDIRECT CALLS (FIRST 100) =====",flush=True)
    for x in focus_indirect[:100]:print(",".join(x.values()),flush=True)
    m.close();f.close()

if __name__=="__main__":main()
