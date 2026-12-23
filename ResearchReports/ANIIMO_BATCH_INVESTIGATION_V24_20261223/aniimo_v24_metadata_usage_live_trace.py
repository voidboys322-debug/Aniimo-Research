#!/usr/bin/env python3
# Aniimo V24: IL2CPP metadata-usage pointer table + optional live string-slot read.
# Read-only: never writes to game files or process memory.
import os, sys, struct, hashlib, json, math, ctypes
from collections import defaultdict

EXPECTED_DLL="74504bbf1935d68c1d534387350cfc8a162c9d94451f5fad2aaafda8b54cd242"
EXPECTED_META="213773df1df2feaba74e75252a5823a3fa3a26e161ed6798935054ce9e60ddff"
BASE=0x180000000
REGION_LO=0x6FCB208
REGION_HI=0x6FCB340
FOCUS={
  0x6FCB2A8:0xA00126BD,
  0x6FCB2B8:0xA0012B77,
  0x6FCB2C8:0xA0012615,
  0x6FCB2D8:0xA0010539,
  0x6FCB228:0xA0012FE7,
}
def u16(b,o): return struct.unpack_from("<H",b,o)[0]
def u32(b,o): return struct.unpack_from("<I",b,o)[0]
def u64(b,o): return struct.unpack_from("<Q",b,o)[0]
def sha(b): return hashlib.sha256(b).hexdigest()
def token_type(v): return (v & 0xE0000000) >> 29
def idx27(v): return (v & 0x1FFFFFFE) >> 1
def fmt(v): return "0x%X"%v
def safe_ascii(b):
    return "".join(chr(x) if 32<=x<127 else "." for x in b)
def main():
    if len(sys.argv)<4: raise SystemExit("usage: script GameAssembly.dll global-metadata.dat output_dir [comma-separated-pids]")
    dllp,metap,out=sys.argv[1:4]
    pids=[int(x) for x in (sys.argv[4].split(",") if len(sys.argv)>4 and sys.argv[4].strip() else []) if x.strip().isdigit()]
    os.makedirs(out,exist_ok=True)
    d=open(dllp,"rb").read(); m=open(metap,"rb").read()
    ds,ms=sha(d),sha(m)
    if ds!=EXPECTED_DLL: raise SystemExit("DLL_SHA256_MISMATCH="+ds)
    if ms!=EXPECTED_META: raise SystemExit("METADATA_SHA256_MISMATCH="+ms)
    if d[:2]!=b"MZ": raise SystemExit("PE_MZ_MISSING")
    pe=u32(d,0x3c)
    if d[pe:pe+4]!=b"PE\0\0": raise SystemExit("PE_SIGNATURE_MISSING")
    nsec=u16(d,pe+6); optsz=u16(d,pe+20); opt=pe+24
    if u16(d,opt)!=0x20b: raise SystemExit("NOT_PE32_PLUS")
    imagebase=u64(d,opt+24)
    sect=[]
    for i in range(nsec):
        o=opt+optsz+i*40
        name=d[o:o+8].split(b"\0",1)[0].decode("ascii","replace")
        sect.append(dict(name=name,va=u32(d,o+12),vsize=u32(d,o+8),rawsize=u32(d,o+16),raw=u32(d,o+20),flags=u32(d,o+36)))
    def section_rva(r):
        for s in sect:
            if s["va"]<=r<s["va"]+max(s["vsize"],s["rawsize"]): return s
        return None
    def rva_file(r):
        if r<u32(d,opt+60): return r if r<len(d) else None
        s=section_rva(r)
        if not s:return None
        delta=r-s["va"]
        if delta>=s["rawsize"]:return None
        p=s["raw"]+delta
        return p if p<len(d) else None
    def file_rva(p):
        for s in sect:
            if s["raw"]<=p<s["raw"]+s["rawsize"]: return s["va"]+p-s["raw"]
        return None
    def section_file(p):
        r=file_rva(p)
        s=section_rva(r) if r is not None else None
        return s["name"] if s else "UNMAPPED"

    # Collect every aligned 8-byte metadata-usage slot of type 5 in the exact V23 data window.
    slots=[]
    for r in range(REGION_LO,REGION_HI-7,8):
        p=rva_file(r)
        if p is None: continue
        token=u32(d,p); high=u32(d,p+4)
        if token_type(token)==5 and high==0:
            slots.append((r,p,token))
    slot_map={r:(p,t) for r,p,t in slots}
    if not slots: raise SystemExit("NO_TYPE5_QWORD_SLOTS_IN_V23_REGION")
    missing=[(r,t) for r,t in FOCUS.items() if r not in slot_map or slot_map[r][1]!=t]
    if missing: raise SystemExit("FOCUS_SLOT_MISMATCH="+repr(missing))

    # Locate all static VA64 references to every slot, then identify all .rdata -> .data pointer runs.
    pointer_map=defaultdict(list)
    for r,p,t in slots:
        needle=struct.pack("<Q",imagebase+r)
        pos=0
        while True:
            at=d.find(needle,pos)
            if at<0:break
            rv=file_rva(at)
            pointer_map[r].append((at,rv,section_file(at)))
            pos=at+1
            if len(pointer_map[r])>=200:break

    rdata=next((s for s in sect if s["name"]==".rdata"),None)
    data_sec=next((s for s in sect if s["name"]==".data"),None)
    data_ptrs=[]
    if rdata and data_sec:
        lo=rdata["raw"]; hi=min(len(d),lo+rdata["rawsize"])
        for p in range((lo+7)//8*8,hi-7,8):
            v=u64(d,p)
            if imagebase+data_sec["va"]<=v<imagebase+data_sec["va"]+max(data_sec["vsize"],data_sec["rawsize"]):
                data_ptrs.append((p,file_rva(p),v-imagebase))
    data_ptr_runs=[]
    if data_ptrs:
        cur=[]
        for row in data_ptrs:
            if cur and row[0]-cur[-1][0]>8:
                if len(cur)>=2:data_ptr_runs.append(cur)
                cur=[]
            cur.append(row)
        if len(cur)>=2:data_ptr_runs.append(cur)
    token_refs={r:[x for x in pointer_map[r] if x[2]==".rdata"] for r,_,_ in slots}
    relevant_ref_rvas={rv for rows in token_refs.values() for _,rv,_ in rows if rv is not None}
    relevant_clusters=[]
    for run in data_ptr_runs:
        hit=sum(1 for _,rv,_ in run if rv in relevant_ref_rvas)
        if hit:
            relevant_clusters.append((run,hit))
    # Find any pointer to the start of those .rdata runs (possible metadata registration field).
    cluster_bases=[]
    for run,hit in relevant_clusters:
        first_rv=run[0][1]
        if first_rv is None: continue
        needle=struct.pack("<Q",imagebase+first_rv)
        refs=[]; pos=0
        while True:
            at=d.find(needle,pos)
            if at<0:break
            refs.append((at,file_rva(at),section_file(at)))
            pos=at+1
            if len(refs)>=100:break
        cluster_bases.append((first_rv,len(run),hit,refs))

    # Live read: if PowerShell supplied Aniimo PIDs, find GameAssembly module and read each slot.
    live=[]
    live_status="NOT_REQUESTED_OR_NOT_WINDOWS"
    if os.name=="nt" and pids and ctypes.sizeof(ctypes.c_void_p)==8:
        try:
            from ctypes import wintypes
            k=ctypes.WinDLL("kernel32",use_last_error=True)
            ps=ctypes.WinDLL("psapi",use_last_error=True)
            k.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD]; k.OpenProcess.restype=wintypes.HANDLE
            k.ReadProcessMemory.argtypes=[wintypes.HANDLE,wintypes.LPCVOID,wintypes.LPVOID,ctypes.c_size_t,ctypes.POINTER(ctypes.c_size_t)]; k.ReadProcessMemory.restype=wintypes.BOOL
            k.CloseHandle.argtypes=[wintypes.HANDLE]
            ps.EnumProcessModulesEx.argtypes=[wintypes.HANDLE,ctypes.POINTER(wintypes.HMODULE),wintypes.DWORD,ctypes.POINTER(wintypes.DWORD),wintypes.DWORD]; ps.EnumProcessModulesEx.restype=wintypes.BOOL
            ps.GetModuleBaseNameW.argtypes=[wintypes.HANDLE,wintypes.HMODULE,wintypes.LPWSTR,wintypes.DWORD]; ps.GetModuleBaseNameW.restype=wintypes.DWORD
            def rpm(h,addr,n):
                b=ctypes.create_string_buffer(n); got=ctypes.c_size_t()
                ok=k.ReadProcessMemory(h,ctypes.c_void_p(addr),b,n,ctypes.byref(got))
                return b.raw[:got.value] if ok and got.value==n else None
            for pid in pids:
                h=k.OpenProcess(0x0410,False,pid)
                if not h:
                    live.append((pid,"OPEN_PROCESS_FAILED",None)); continue
                try:
                    mods=(wintypes.HMODULE*4096)(); needed=wintypes.DWORD()
                    ok=ps.EnumProcessModulesEx(h,mods,ctypes.sizeof(mods),ctypes.byref(needed),0x03)
                    if not ok:
                        live.append((pid,"ENUM_MODULES_FAILED",None)); continue
                    count=min(4096,needed.value//ctypes.sizeof(wintypes.HMODULE))
                    base=None
                    for mod in mods[:count]:
                        nm=ctypes.create_unicode_buffer(260)
                        if ps.GetModuleBaseNameW(h,mod,nm,260) and nm.value.lower()=="gameassembly.dll":
                            base=(mod if isinstance(mod,int) else ctypes.cast(mod,ctypes.c_void_p).value)
                            break
                    if not base:
                        live.append((pid,"GAMEASSEMBLY_NOT_FOUND",None)); continue
                    live_status="READ_ATTEMPTED"
                    for r,p,t in slots:
                        raw=rpm(h,base+r,8)
                        if not raw:
                            live.append((pid,"CELL_READ_FAILED",r)); continue
                        val=u64(raw,0)
                        decoded="UNRESOLVED_OR_NOT_A_POINTER"
                        if val>0x10000 and val<0x0000800000000000:
                            hdr=rpm(h,val+0x10,4)
                            if hdr:
                                slen=struct.unpack("<i",hdr)[0]
                                if 0<=slen<=1024:
                                    txt=rpm(h,val+0x14,slen*2) if slen else b""
                                    if txt is not None:
                                        try:
                                            st=txt.decode("utf-16le")
                                            if all(ch.isprintable() or ch in "\t\r\n" for ch in st):
                                                decoded=json.dumps(st,ensure_ascii=False)
                                        except Exception: pass
                        live.append((pid,base,r,val,decoded))
                finally:k.CloseHandle(h)
        except Exception as e:
            live_status="ERROR:"+repr(e)

    # Metadata payload diagnostic: distinguish a conventional header from a protected/custom layout.
    first=m[:0x300]
    ent=0.0
    if first:
        counts=[first.count(bytes([i])) for i in range(256)]
        ent=-sum((c/len(first))*math.log2(c/len(first)) for c in counts if c)
    strings=[]
    import re
    for mat in re.finditer(rb"[ -~]{6,}",m[:min(len(m),2*1024*1024)]):
        s=mat.group().decode("ascii","replace")
        if any(k in s.lower() for k in ("veget","grass","density","shader","compute")):
            strings.append((mat.start(),s[:120]))
            if len(strings)>=80:break

    # Write report.
    rp=os.path.join(out,"01_METADATA_USAGE_POINTERS_AND_LIVE_STRINGS_V24.txt")
    with open(rp,"w",encoding="utf-8") as f:
        w=lambda x="":f.write(str(x)+"\n")
        w("ANIIMO V24 METADATA USAGE POINTER TABLE + LIVE STRING SLOTS (READ ONLY)")
        w("DLL_SHA256="+ds);w("METADATA_SHA256="+ms);w("IMAGE_BASE_PREFERRED="+fmt(imagebase))
        w("METADATA_MAGIC="+fmt(u32(m,0)));w("METADATA_DWORD_4="+str(u32(m,4)))
        w("UNITY_ENGINE_VERSION_FROM_V23_PLAYERLOG=2022.3.62f1")
        w("METADATA_LAYOUT_STATUS=NONSTANDARD_OR_PROTECTED; V24 DOES NOT GUESS A DECRYPTION KEY")
        w("METADATA_FIRST_0x300_ENTROPY=%.5f"%ent)
        w("V23_REGION=0x%X-0x%X"%(REGION_LO,REGION_HI))
        w("TYPE5_QWORD_SLOTS=%d"%len(slots))
        w("\n[ALL TYPE-5 SLOTS; V27+ INDEX DECODING]")
        for r,p,t in slots:
            w("CELL_RVA=0x%X FILE=0x%X TOKEN=0x%08X INDEX_V27_PLUS=%d FOCUS=%s"%(r,p,t,idx27(t),r in FOCUS))
        w("\n[VA64 POINTER REFERENCES TO EACH TYPE-5 CELL]")
        for r,p,t in slots:
            rows=pointer_map[r]
            w("CELL_RVA=0x%X TOKEN=0x%08X TOTAL_HITS=%d RDATA_HITS=%d"%(r,t,len(rows),len(token_refs[r])))
            for at,rv,sec in rows[:25]:
                w("  REF_FILE=0x%X REF_RVA=%s SECTION=%s"%(at,fmt(rv) if rv is not None else "UNMAPPED",sec))
        w("\n[CONTIGUOUS .RDATA POINTER RUNS TO .DATA]")
        w("ALL_DATA_POINTERS_IN_RDATA=%d RUNS_LEN_GE_2=%d"%(len(data_ptrs),len(data_ptr_runs)))
        for run,hit in sorted(relevant_clusters,key=lambda x:(-x[1],-len(x[0])))[:100]:
            w("RUN_START_RVA=%s RUN_ENTRIES=%d FOCUS_REGION_SLOTS=%d END_RVA=%s"%(fmt(run[0][1]) if run[0][1] is not None else "?",len(run),hit,fmt(run[-1][1]) if run[-1][1] is not None else "?"))
            for p,rv,tr in run[:min(len(run),80)]:
                mark=" *TYPE5_REGION_SLOT*" if tr in slot_map else ""
                w("  REF_RVA=%s TARGET_DATA_RVA=%s%s"%(fmt(rv) if rv is not None else "?",fmt(tr),mark))
        w("\n[POINTERS TO THE START OF RELEVANT RDATA RUNS]")
        for r,n,h,refs in cluster_bases:
            w("RUN_START_RVA=0x%X ENTRIES=%d REGION_TARGETS=%d BASE_REFS=%d"%(r,n,h,len(refs)))
            for at,rv,sec in refs[:20]:w("  REF_FILE=0x%X REF_RVA=%s SECTION=%s"%(at,fmt(rv) if rv is not None else "?",sec))
        w("\n[.RDATA NEIGHBOR WINDOWS AROUND REGION TOKEN POINTERS]")
        emitted=set()
        for r,_,_ in slots:
            for at,rv,sec in token_refs[r]:
                if at in emitted:continue
                emitted.add(at)
                w("POINTER_REF_RVA=%s TARGET_CELL_RVA=0x%X"%(fmt(rv) if rv is not None else "?",r))
                lo=max(0,at-0x30);hi=min(len(d),at+0x38)
                for p in range((lo//8)*8,hi-7,8):
                    val=u64(d,p);target=val-imagebase
                    hint=(" -> DATA+0x%X"%(target-data_sec["va"])) if data_sec and data_sec["va"]<=target<data_sec["va"]+max(data_sec["vsize"],data_sec["rawsize"]) else ""
                    w("  FILE=0x%X RVA=%s QWORD=0x%016X%s"%(p,fmt(file_rva(p)) if file_rva(p) is not None else "?",val,hint))
        w("\n[LIVE GAMEASSEMBLY STRING SLOT READ]")
        w("PIDS="+(",".join(str(x) for x in pids) if pids else "NONE"))
        w("LIVE_STATUS="+live_status)
        if not live:w("NO_LIVE_SLOT_ROWS")
        for row in live:
            if len(row)==5:
                pid,base,r,val,decoded=row
                w("PID=%d MODULE_BASE=0x%X CELL_RVA=0x%X CELL_VALUE=0x%016X DECODED_STRING=%s"%(pid,base,r,val,decoded))
            else:w("PID=%s STATUS=%s DETAIL=%s"%row)
        w("\n[METADATA PLAINTEXT HINT SCAN: FIRST 2 MiB]")
        w("VEGETATION_RELATED_ASCII_HITS=%d"%len(strings))
        for off,s in strings:w("FILE_OFFSET=0x%X TEXT=%s"%(off,json.dumps(s,ensure_ascii=False)))
        w("\n[INTERPRETATION]")
        w("Each 64-bit VA64 hit is a static pointer value equal to ImageBase+cell_RVA. A clustered pointer run may be a metadataUsages array, but only a discovered base reference/structure or runtime evidence can confirm that.")
        w("The live reader only calls OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ) and ReadProcessMemory; it does not write memory.")
        w("For initialized IL2CPP String objects it tests the x64 object layout: length at +0x10 and UTF-16 chars at +0x14. Any result is marked unresolved unless bounds and printable text validate.")
        w("The five V23 focus tokens remain checked against exact DLL and metadata hashes. No file or process memory is modified.")
    summary=os.path.join(out,"SUMMARY.txt")
    nrefs=sum(len(v) for v in pointer_map.values())
    live_strings=sum(1 for x in live if len(x)==5 and x[4].startswith('"'))
    focus_idx=[(r,slot_map[r][1],idx27(slot_map[r][1])) for r in FOCUS]
    with open(summary,"w",encoding="utf-8") as f:
        f.write("ANIIMO V24 METADATA USAGE POINTER / LIVE STRING TRACE\n")
        f.write("DLL_SHA256=%s\nMETADATA_SHA256=%s\n"%(ds,ms))
        f.write("TYPE5_QWORD_SLOTS=%d\nVA64_REFERENCE_HITS=%d\n"%(len(slots),nrefs))
        f.write("RDATA_DATA_POINTERS=%d\nRELEVANT_POINTER_RUNS=%d\n"%(len(data_ptrs),len(relevant_clusters)))
        f.write("PIDS=%s\nLIVE_SLOT_ROWS=%d\nLIVE_DECODED_STRINGS=%d\n"%((",".join(map(str,pids)) if pids else "NONE"),len(live),live_strings))
        f.write("METADATA_HEADER=NONSTANDARD_OR_PROTECTED\nREAD_ONLY=True\nREPORT=%s\nREPORT_BYTES=%d\n"%(rp,os.path.getsize(rp)))
        for r,t,i in focus_idx:f.write("FOCUS_CELL=0x%X TOKEN=0x%08X INDEX_V27_PLUS=%d RDATA_REFS=%d\n"%(r,t,i,len(token_refs[r])))
    with open(summary,"r",encoding="utf-8") as sf:
        print(sf.read(),end="")
if __name__=="__main__":main()
