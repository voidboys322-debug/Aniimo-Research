#!/usr/bin/env python3
import argparse, csv, gc, hashlib, json, math, os, re, struct, concurrent.futures, collections, traceback
from pathlib import Path

COUNTRY_STORAGE = "ar_rexp_entlv_bw_countryoftime_ass_0_c1f9363ad9cab52fb3fbe32eb6ac1974.uab"
TARGETS = [
    "CAB-84832e6233f92c16d666ba0c2d80cf61",
    "CAB-62c5c67bdf38d59bbda1d518cb8f9646",
    "CAB-57eff1d536aa601625aeb8d7071dbcbd",
    "CAB-9749afd3c630d969b6dd8c324b83bc2b",
]
PLACEMENT_PATH_ID = 6675825702353143427
MAX_OUTPUT = 100_000_000

def typ(o):
    return str(getattr(getattr(o, "type", None), "name", getattr(o, "type", "UNKNOWN")))

def pptr(v):
    if isinstance(v, dict) and "m_FileID" in v and "m_PathID" in v:
        try: return int(v["m_FileID"]), int(v["m_PathID"])
        except Exception: pass
    return None

def extmap(sf):
    result = {}
    for i, x in enumerate(getattr(sf, "externals", []) or [], 1):
        result[i] = str(getattr(x, "path", getattr(x, "m_PathName", getattr(x, "name", ""))))
    return result

def writecsv(path, fields, rows):
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for row in rows: w.writerow(row)

def plain(v):
    if isinstance(v, OdinNode):
        return {"$type": v.type_name, "$id": v.reference_id, **{str(k): plain(x) for k, x in v.fields.items()}}
    if isinstance(v, OdinArray):
        return [plain(x) for x in v.items]
    if isinstance(v, OdinPrimitiveArray):
        if v.bytes_per_element == 1:
            return {"$primitive_array": "byte", "count": v.count, "values": list(v.raw)}
        return {"$primitive_array": True, "count": v.count, "bytes_per_element": v.bytes_per_element, "hex": v.raw.hex()}
    if isinstance(v, OdinExternalRef):
        return {"$external_reference_index": v.index}
    if isinstance(v, OdinExternalValue):
        return {"$external_reference": v.value, "kind": v.kind}
    if isinstance(v, bytes):
        return {"$bytes": v.hex()}
    if isinstance(v, dict):
        return {str(k): plain(x) for k, x in v.items()}
    if isinstance(v, list):
        return [plain(x) for x in v]
    return v

class OdinNode:
    def __init__(self, name, type_name, reference_id, offset):
        self.name, self.type_name, self.reference_id, self.offset = name, type_name, reference_id, offset
        self.fields = {}

class OdinArray:
    def __init__(self, declared_length, offset):
        self.declared_length, self.offset, self.items = declared_length, offset, []

class OdinPrimitiveArray:
    def __init__(self, count, bytes_per_element, raw, offset):
        self.count, self.bytes_per_element, self.raw, self.offset = count, bytes_per_element, raw, offset

class OdinExternalRef:
    def __init__(self, index, offset):
        self.index, self.offset = index, offset

class OdinExternalValue:
    def __init__(self, value, kind, offset):
        self.value, self.kind, self.offset = value, kind, offset

class OdinBinaryReader:
    # Sirenix OdinSerializer BinaryEntryType values.
    def __init__(self, raw):
        self.raw = raw
        self.pos = 0
        self.types = {}
        self.entry_count = 0
        self.external_refs = []
        self.primitive_arrays = []
        self.node_count = 0
        self.array_count = 0

    def need(self, n):
        if n < 0 or self.pos + n > len(self.raw):
            raise ValueError("ODIN_EOF offset={} need={} size={}".format(self.pos, n, len(self.raw)))

    def u8(self):
        self.need(1); v = self.raw[self.pos]; self.pos += 1; return v
    def i32(self):
        self.need(4); v = struct.unpack_from("<i", self.raw, self.pos)[0]; self.pos += 4; return v
    def i64(self):
        self.need(8); v = struct.unpack_from("<q", self.raw, self.pos)[0]; self.pos += 8; return v
    def f32(self):
        self.need(4); v = struct.unpack_from("<f", self.raw, self.pos)[0]; self.pos += 4; return v
    def f64(self):
        self.need(8); v = struct.unpack_from("<d", self.raw, self.pos)[0]; self.pos += 8; return v
    def string(self):
        wide = self.u8()
        n = self.i32()
        if n < 0 or n > 2_000_000: raise ValueError("ODIN_BAD_STRING_LENGTH={} offset={}".format(n, self.pos))
        width = 2 if wide else 1
        self.need(n * width)
        chunk = self.raw[self.pos:self.pos+n*width]
        self.pos += n * width
        return chunk.decode("utf-16le" if wide else "latin-1", errors="replace")

    def type_entry(self):
        e = self.u8()
        if e == 0x2f:
            idx = self.i32()
            name = self.string()
            self.types[idx] = name
            return name
        if e == 0x30:
            idx = self.i32()
            return self.types.get(idx, "TYPEID:{}".format(idx))
        if e == 0x2e:
            return None
        raise ValueError("ODIN_BAD_TYPE_ENTRY={} offset={}".format(hex(e), self.pos-1))

    def scalar(self, e):
        if e in (0x0f, 0x10):
            v = self.u8(); return v-256 if v > 127 else v
        if e in (0x11, 0x12): return self.u8()
        if e in (0x13, 0x14): return struct.unpack("<h", self.take(2))[0]
        if e in (0x15, 0x16): return struct.unpack("<H", self.take(2))[0]
        if e in (0x17, 0x18): return self.i32()
        if e in (0x19, 0x1a): return self.i32() & 0xffffffff
        if e in (0x1b, 0x1c): return self.i64()
        if e in (0x1d, 0x1e):
            self.need(8); v = struct.unpack_from("<Q", self.raw, self.pos)[0]; self.pos += 8; return v
        if e in (0x1f, 0x20): return self.f32()
        if e in (0x21, 0x22): return self.f64()
        if e in (0x23, 0x24): return {"$decimal_raw": self.take(16).hex()}
        if e in (0x25, 0x26): return self.take(2).decode("utf-16le", errors="replace")
        if e in (0x27, 0x28): return self.string()
        if e in (0x29, 0x2a): return {"$guid_raw": self.take(16).hex()}
        if e in (0x2b, 0x2c): return bool(self.u8())
        if e in (0x2d, 0x2e): return None
        raise ValueError("ODIN_UNKNOWN_SCALAR={} offset={}".format(hex(e), self.pos-1))

    def take(self, n):
        self.need(n); v = self.raw[self.pos:self.pos+n]; self.pos += n; return v

    @staticmethod
    def attach(parent, name, value):
        if isinstance(parent, OdinArray):
            parent.items.append(value)
        elif isinstance(parent, OdinNode):
            key = name if name is not None else "#{}".format(len(parent.fields))
            if key in parent.fields:
                old = parent.fields[key]
                if not isinstance(old, list): parent.fields[key] = [old]
                parent.fields[key].append(value)
            else:
                parent.fields[key] = value
        else:
            key = name if name is not None else "#{}".format(len(parent))
            parent[key] = value

    def parse(self):
        root = {}
        stack = [root]
        while self.pos < len(self.raw):
            offset = self.pos
            e = self.u8()
            self.entry_count += 1
            if e == 0x31: break
            if e == 0x05:
                if len(stack) == 1: raise ValueError("ODIN_UNEXPECTED_END_NODE offset={}".format(offset))
                stack.pop(); continue
            if e == 0x07:
                if len(stack) == 1: raise ValueError("ODIN_UNEXPECTED_END_ARRAY offset={}".format(offset))
                stack.pop(); continue
            if e in (0x01, 0x02, 0x03, 0x04):
                name = self.string() if e in (0x01, 0x03) else None
                tname = self.type_entry()
                rid = self.i32() if e in (0x01, 0x02) else None
                node = OdinNode(name, tname, rid, offset)
                self.node_count += 1
                self.attach(stack[-1], name, node)
                stack.append(node)
                continue
            if e == 0x06:
                n = self.i64()
                if n < 0 or n > 5_000_000: raise ValueError("ODIN_BAD_ARRAY_LENGTH={} offset={}".format(n, offset))
                arr = OdinArray(n, offset)
                self.array_count += 1
                self.attach(stack[-1], None, arr)
                stack.append(arr)
                continue
            if e == 0x08:
                n, size = self.i32(), self.i32()
                if n < 0 or size < 0 or n * size > MAX_OUTPUT:
                    raise ValueError("ODIN_BAD_PRIMITIVE_ARRAY={}x{} offset={}".format(n, size, offset))
                raw = self.take(n * size)
                pa = OdinPrimitiveArray(n, size, raw, offset)
                self.primitive_arrays.append(pa)
                self.attach(stack[-1], None, pa)
                continue
            if e in (0x09, 0x0a, 0x0b, 0x0c):
                name = self.string() if e in (0x09, 0x0b) else None
                idx = self.i32()
                if e in (0x0b, 0x0c):
                    item = OdinExternalRef(idx, offset)
                    self.external_refs.append({"name": name, "index": idx, "offset": offset})
                else: item = OdinExternalValue(idx, "internal", offset)
                self.attach(stack[-1], name, item)
                continue
            if e in (0x0d, 0x0e):
                name = self.string() if e == 0x0d else None
                item = OdinExternalValue(self.take(16).hex(), "guid", offset)
                self.attach(stack[-1], name, item)
                continue
            if e in (0x32, 0x33):
                name = self.string() if e == 0x32 else None
                item = OdinExternalValue(self.string(), "string", offset)
                self.attach(stack[-1], name, item)
                continue
            named_codes = set([0x0f,0x11,0x13,0x15,0x17,0x19,0x1b,0x1d,0x1f,0x21,0x23,0x25,0x27,0x29,0x2b,0x2d])
            name = self.string() if e in named_codes else None
            value = self.scalar(e)
            self.attach(stack[-1], name, value)
        if len(stack) != 1:
            raise ValueError("ODIN_UNCLOSED_NODES_OR_ARRAYS={}".format(len(stack)-1))
        if self.pos != len(self.raw):
            # A valid explicit EndOfStream marker is permitted, but trailing bytes are not.
            tail = self.raw[self.pos:]
            if any(tail): raise ValueError("ODIN_TRAILING_NONZERO_BYTES offset={}".format(self.pos))
        return root

def node_fields(x):
    return x.fields if isinstance(x, OdinNode) else {}
def get(x, key, default=None):
    return node_fields(x).get(key, default)
def value_of(x):
    if isinstance(x, OdinExternalRef): return x.index
    if isinstance(x, OdinExternalValue): return x.value
    if isinstance(x, OdinPrimitiveArray):
        if x.bytes_per_element == 1: return list(x.raw)
        return {"count": x.count, "bytes_per_element": x.bytes_per_element, "hex": x.raw.hex()}
    if isinstance(x, OdinArray): return [value_of(v) for v in x.items]
    if isinstance(x, OdinNode): return plain(x)
    return x

def get_float_or_text(x):
    return "" if x is None else x

def scan_raw_file(arg):
    path, targets = arg
    byte_patterns = []
    for t in targets:
        byte_patterns.append((t, t.encode("ascii")))
        byte_patterns.append((t, t.encode("utf-16le")))
    hits = []
    overlap = max(len(p) for _,p in byte_patterns) + 8
    tail = b""
    try:
        with open(path, "rb") as f:
            offset = 0
            while True:
                chunk = f.read(8 * 1024 * 1024)
                if not chunk: break
                data = tail + chunk
                base = offset - len(tail)
                for target, pat in byte_patterns:
                    at = data.find(pat)
                    if at >= 0:
                        hits.append({"file": str(path), "target_cab": target, "encoding": "UTF16LE" if len(pat)==len(target)*2 else "ASCII", "file_offset": base+at})
                offset += len(chunk)
                tail = data[-overlap:]
                if len(hits) == len(targets)*2: break
        return hits, ""
    except Exception as e:
        return [], repr(e)

def get_asset_files(env):
    fs = getattr(env, "files", None)
    values = list(fs.values()) if isinstance(fs, dict) else []
    if not values and fs is not None:
        try: values = list(fs)
        except Exception: values = []
    if not values:
        # Compatibility fallback for UnityPy versions that populate AssetsFile only through ObjectReader.
        seen = set()
        for ob in getattr(env, "objects", []) or []:
            sf = getattr(ob, "assets_file", None)
            if sf is not None and id(sf) not in seen:
                seen.add(id(sf)); values.append(sf)
    return values

def bundle_worker(arg):
    path, targets, wanted_path_ids = arg
    try:
        import UnityPy
        env = UnityPy.load(str(path))
        rows = []
        asset_files = get_asset_files(env)
        if not asset_files:
            del env
            return {"bundle": str(path), "asset_files": 0, "hits": [], "objects": [], "error": "NO_ASSET_FILES"}
        for sf in asset_files:
            sf_name = str(getattr(sf, "name", ""))
            extlist = list(getattr(sf, "externals", []) or [])
            all_names = [("ASSET_FILE_NAME", sf_name)]
            for i, ext in enumerate(extlist, 1):
                ep = str(getattr(ext, "path", getattr(ext, "m_PathName", getattr(ext, "name", ""))))
                all_names.append(("EXTERNAL_PATH_FILEID_{}".format(i), ep))
            found = [(where, name, t) for where,name in all_names for t in targets if t in name]
            if found:
                rows.append({
                    "bundle": path.name, "bundle_path": str(path), "assets_file_name": sf_name,
                    "matches": ";".join("{}={}".format(where,t) for where,_,t in found),
                    "externals_count": len(extlist),
                    "external_paths": " | ".join(str(getattr(x,"path",getattr(x,"m_PathName",""))) for x in extlist)
                })
        object_rows = []
        # Only parse object trees for bundles whose asset-file names or external table identify one of the target CABs.
        if rows:
            for sf in asset_files:
                sf_name = str(getattr(sf, "name", ""))
                if not any(t in sf_name or any(t in str(getattr(x,"path",getattr(x,"m_PathName",""))) for x in (getattr(sf,"externals",[]) or [])) for t in targets):
                    continue
                objects = getattr(sf, "objects", None)
                if isinstance(objects, dict):
                    candidates = []
                    for pid in wanted_path_ids:
                        ob = objects.get(pid)
                        if ob is not None: candidates.append(ob)
                    # Search the one placement pattern object by exact path ID, plus any class named PlacementPatternArray.
                    for ob in candidates:
                        try:
                            tree = ob.read_typetree()
                            object_rows.append({
                                "bundle": path.name, "assets_file_name": sf_name, "path_id": int(ob.path_id),
                                "class": typ(ob), "object_name": str(tree.get("m_Name","")) if isinstance(tree,dict) else "",
                                "tree_preview": json.dumps(tree,ensure_ascii=False,default=str)[:4000]
                            })
                        except Exception as e:
                            object_rows.append({"bundle":path.name,"assets_file_name":sf_name,"path_id":int(getattr(ob,"path_id",0)),"class":typ(ob),"error":repr(e)})
                for ob in getattr(env, "objects", []) or []:
                    if int(getattr(ob,"path_id",0)) == PLACEMENT_PATH_ID and not any(x.get("path_id")==PLACEMENT_PATH_ID for x in object_rows):
                        try:
                            tree=ob.read_typetree()
                            object_rows.append({"bundle":path.name,"assets_file_name":str(getattr(getattr(ob,"assets_file",None),"name","")),"path_id":int(ob.path_id),"class":typ(ob),"object_name":str(tree.get("m_Name","")) if isinstance(tree,dict) else "","tree_preview":json.dumps(tree,ensure_ascii=False,default=str)[:4000]})
                        except Exception as e: object_rows.append({"bundle":path.name,"path_id":int(ob.path_id),"class":typ(ob),"error":repr(e)})
        count_files = len(asset_files)
        del env
        return {"bundle": str(path), "asset_files": count_files, "hits": rows, "objects": object_rows, "error": ""}
    except Exception as e:
        return {"bundle": str(path), "asset_files": 0, "hits": [], "objects": [], "error": repr(e)}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bundle-root", required=True, help="DefaultPackage directory containing the known source bundles")
    ap.add_argument("--search-root", required=True, help="win directory; recursively searched across all packages")
    ap.add_argument("--out", required=True)
    ap.add_argument("--workers", type=int, default=6)
    args = ap.parse_args()
    import UnityPy
    version = str(getattr(UnityPy, "__version__", ""))
    if version != "1.25.4": raise SystemExit("UNITYPY_VERSION_MISMATCH=" + version)

    bundle_root, search_root, out = Path(args.bundle_root), Path(args.search_root), Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    storage_path = bundle_root / COUNTRY_STORAGE
    if not storage_path.is_file(): raise SystemExit("COUNTRY_STORAGE_BUNDLE_MISSING")
    if not search_root.is_dir(): raise SystemExit("SEARCH_ROOT_MISSING")
    errors, proto_rows, ref_rows, vis_rows, raw_hits, cab_hits, object_hits = [], [], [], [], [], [], []

    # Load only the known storage asset bundle, parse its Odin Binary payload, and resolve every external index.
    env = UnityPy.load(str(storage_path))
    try:
        storage = None
        storage_ext = {}
        tree = None
        for ob in env.objects:
            if typ(ob) != "MonoBehaviour": continue
            try: t = ob.read_typetree()
            except Exception as e:
                errors.append({"stage":"STORAGE_TREE","detail":repr(e)}); continue
            script = pptr(t.get("m_Script")) if isinstance(t,dict) else None
            if script and script[1] == -5512893279437466124 and "serializationData" in t:
                storage, tree = ob, t
                storage_ext = extmap(getattr(ob,"assets_file",None))
                break
        if storage is None: raise SystemExit("VEGETATION_STORAGE_ASSET_NOT_FOUND")
        sd = tree["serializationData"]
        encoded = sd.get("SerializedBytes")
        if isinstance(encoded, (bytes,bytearray,memoryview)): payload = bytes(encoded)
        elif isinstance(encoded, (list,tuple)) and all(isinstance(x,int) and 0<=x<=255 for x in encoded): payload = bytes(encoded)
        elif hasattr(encoded,"tobytes"): payload = encoded.tobytes()
        else: raise SystemExit("UNSUPPORTED_SERIALIZED_BYTES_TYPE="+type(encoded).__name__)
        if len(payload) > MAX_OUTPUT: raise SystemExit("PAYLOAD_OVER_100MB")
        reader = OdinBinaryReader(payload)
        parsed = reader.parse()
        root = parsed.get("m_ProtoType")
        proto_array = get(root,"#0")
        if not isinstance(proto_array,OdinArray): raise SystemExit("ODIN_PROTO_ARRAY_NOT_FOUND")
        proto_nodes = proto_array.items
        unity_refs = sd.get("ReferencedUnityObjects",[]) or []
        if len(unity_refs) != 112: errors.append({"stage":"REFERENCE_TABLE","detail":"EXPECTED_112_GOT_{}".format(len(unity_refs))})
        if len(proto_nodes) != 113: errors.append({"stage":"PROTO_COUNT","detail":"EXPECTED_113_GOT_{}".format(len(proto_nodes))})
        ext_counts = collections.Counter()
        pathid_to_names = collections.defaultdict(list)
        for i, proto in enumerate(proto_nodes):
            f = node_fields(proto)
            prefab = f.get("m_Prefab")
            ridx = prefab.index if isinstance(prefab,OdinExternalRef) else None
            name = value_of(f.get("m_PrefabName"))
            pptr_value = unity_refs[ridx] if isinstance(ridx,int) and 0 <= ridx < len(unity_refs) else None
            pr = pptr(pptr_value)
            fid,pid = pr if pr else (None,None)
            external = storage_ext.get(fid, "SELF" if fid == 0 else "UNRESOLVED_FILEID")
            ext_counts[external] += 1
            if pid is not None: pathid_to_names[pid].append(name)
            density = value_of(f.get("m_Density"))
            vegtype = value_of(f.get("m_VegetationType"))
            over = value_of(f.get("m_OverrideDensityCurve"))
            curve = value_of(f.get("m_DensityCurve"))
            proto_rows.append({
                "proto_index":i,"prefab_name":name,"vegetation_type":vegtype,"density":density,
                "override_density_curve":over,"prefab_ref_index":ridx,"pptr_file_id":fid,"pptr_path_id":pid,
                "external_path":external,"influence_grass_texture":value_of(f.get("m_InfluenceGrassTex")),
                "grass_texture_height_scale":value_of(f.get("m_GrassTexHeightScale")),
                "use_lod_cull":value_of(f.get("m_UseLodCull")),"lod_factor":value_of(f.get("m_LodFactor")),
                "enable_custom_cull_distance":value_of(f.get("m_EnableCustomCullDistance")),
                "custom_cull_distance":value_of(f.get("m_CustomCullDistance")),
                "cull_distance":value_of(f.get("m_CullDistance")),"enable_collision":value_of(f.get("m_EnableCollision")),
                "pc_only":value_of(f.get("m_PcOnly")),"batch_group":value_of(f.get("m_BatchGroup")),
                "batch_group_leader":value_of(f.get("m_IsBatchGroupLeader")),
                "enable_random_scale":value_of(f.get("m_EnableRandomScale")),
                "scale_min":value_of(f.get("m_ScaleMin")),"scale_max":value_of(f.get("m_ScaleMax")),
                "enable_random_rotation":value_of(f.get("m_EnableRandomRotation")),
                "rotate_min":value_of(f.get("m_RotateMin")),"rotate_max":value_of(f.get("m_RotateMax")),
                "density_curve_json":json.dumps(plain(f.get("m_DensityCurve")),ensure_ascii=False,separators=(",",":"))[:12000],
                "all_fields_json":json.dumps(plain(proto),ensure_ascii=False,separators=(",",":"))[:30000],
                "payload_offset":getattr(proto,"offset",None)
            })
            ref_rows.append({
                "proto_index":i,"prefab_name":name,"prefab_ref_index":ridx,
                "pptr_file_id":fid,"pptr_path_id":pid,"external_path":external,
                "reference_index_valid":bool(isinstance(ridx,int) and 0<=ridx<len(unity_refs))
            })
        # Full external PPtr table, including duplicate/unused rows.
        pptr_rows=[]
        proto_by_ref=collections.defaultdict(list)
        for row in ref_rows: proto_by_ref[row["prefab_ref_index"]].append(row["prefab_name"])
        for i, value in enumerate(unity_refs):
            pr=pptr(value);fid,pid=pr if pr else (None,None)
            pptr_rows.append({
                "reference_index":i,"file_id":fid,"path_id":pid,
                "external_path":storage_ext.get(fid,"SELF" if fid==0 else "UNRESOLVED_FILEID"),
                "proto_names":";".join(proto_by_ref.get(i,[])),"proto_count":len(proto_by_ref.get(i,[]))
            })
        proto_order = tree.get("m_ProtoOrder", [])
        if isinstance(proto_order,(bytes,bytearray)): proto_order=list(proto_order)
        elif isinstance(proto_order,(list,tuple)): proto_order=list(proto_order)
        else: proto_order=[]
        for i,v in enumerate(proto_order):
            vis_rows.append({"kind":"PROTO_ORDER","ordinal":i,"vegetation_index":int(v)})
        vis=tree.get("m_VisibilityGroupStorage") or {}
        for i,v in enumerate(vis.get("m_DefaultGroupVegetationIndices",[]) or []):
            vis_rows.append({"kind":"DEFAULT_GROUP","ordinal":i,"vegetation_index":int(v),"group_name":vis.get("m_DefaultGroupName","")})
        for g in vis.get("m_StateGroups",[]) or []:
            for i,v in enumerate(g.get("m_VegetationIndices",[]) or []):
                vis_rows.append({"kind":"STATE_GROUP","ordinal":i,"vegetation_index":int(v),"group_name":g.get("m_GroupName",""),"is_visible":g.get("m_IsVisible","")})
        storage_meta={
            "bundle":storage_path.name,"path_id":int(storage.path_id),"name":tree.get("m_Name",""),
            "payload_len":len(payload),"payload_sha256":hashlib.sha256(payload).hexdigest(),
            "odin_consumed_bytes":reader.pos,"odin_entries":reader.entry_count,"odin_node_count":reader.node_count,
            "odin_array_count":reader.array_count,"odin_type_ids":len(reader.types),
            "odin_external_index_refs":len(reader.external_refs),"proto_count":len(proto_nodes),
            "unity_reference_count":len(unity_refs),"proto_order_count":len(proto_order),
            "default_visibility_count":len(vis.get("m_DefaultGroupVegetationIndices",[]) or []),
            "grass_cull_distance":tree.get("m_GrassCullDistance"),
            "tree_cull_distance":tree.get("m_TreeCullDistance"),
            "impostor_cull_distance":tree.get("m_ImpostorCullDistance"),
            "external_path_counts":dict(ext_counts),
            "top_level_fields":list(parsed.keys())
        }
        (out/"COUNTRY_VEGETATION_PROTOS.json").write_text(json.dumps({"metadata":storage_meta,"proto_types":[plain(x) for x in proto_nodes]},ensure_ascii=False,indent=2),encoding="utf-8")
        (out/"00_REPORT.txt").write_text("ANIIMO COUNTRY VEGETATION ODIN DECODE + FOUR-CAB REVERSE MAP\n",encoding="utf-8")
    finally:
        del env
        gc.collect()

    # Recursive raw byte scan across every package/file under win, including bundles previously skipped for size.
    all_files=[p for p in search_root.rglob("*") if p.is_file()]
    raw_errors=0
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(2,args.workers)) as pool:
        futs=[pool.submit(scan_raw_file,(p,TARGETS)) for p in all_files]
        for n,fut in enumerate(concurrent.futures.as_completed(futs),1):
            hits,err=fut.result()
            if hits: raw_hits.extend(hits)
            if err: raw_errors+=1;errors.append({"stage":"RAW_SCAN","detail":err})
            if n%500==0 or n==len(futs):
                print("RAW_FILE_SCAN_PROGRESS={}/{} HITS={} ERRORS={}".format(n,len(futs),len(raw_hits),raw_errors),flush=True)

    # Search bundle metadata, including external-reference lists (the prior scan only searched internal asset-file names).
    uabs=sorted([p for p in search_root.rglob("*.uab") if p.is_file()])
    wanted=set([PLACEMENT_PATH_ID])
    wanted.update(int(r["pptr_path_id"]) for r in pptr_rows if r.get("pptr_path_id") is not None)
    small=[p for p in uabs if p.stat().st_size <= 100_000_000]
    large=[p for p in uabs if p.stat().st_size > 100_000_000]
    done=0
    # Normal bundles use parallel workers. Bundles over 100 MB are loaded one at a time to limit peak memory.
    for batch,worker_count,label in [(small,max(2,args.workers),"SMALL"),(large,1,"LARGE")]:
        with concurrent.futures.ThreadPoolExecutor(max_workers=worker_count) as pool:
            futs=[pool.submit(bundle_worker,(p,TARGETS,wanted)) for p in batch]
            for fut in concurrent.futures.as_completed(futs):
                r=fut.result(); done+=1
                if r["hits"]: cab_hits.extend(r["hits"])
                if r["objects"]: object_hits.extend(r["objects"])
                if r["error"]: errors.append({"stage":"BUNDLE_METADATA","detail":r["bundle"]+" :: "+r["error"]})
                if done%250==0 or done==len(uabs):
                    print("BUNDLE_META_PROGRESS={}/{} CAB_HITS={} OBJECT_HITS={} ERRORS={} LAST_BATCH={}".format(done,len(uabs),len(cab_hits),len(object_hits),len(errors),label),flush=True)

    writecsv(out/"01_PROTO_TYPE_SUMMARY.csv",list(proto_rows[0].keys()) if proto_rows else ["proto_index"],proto_rows)
    writecsv(out/"02_PREFAB_REFERENCE_MAPPING.csv",list(ref_rows[0].keys()) if ref_rows else ["proto_index"],ref_rows)
    writecsv(out/"03_UNITY_REFERENCE_TABLE.csv",list(pptr_rows[0].keys()) if pptr_rows else ["reference_index"],pptr_rows)
    writecsv(out/"04_PROTOORDER_VISIBILITY.csv",["kind","ordinal","vegetation_index","group_name","is_visible"],vis_rows)
    writecsv(out/"05_CAB_REVERSE_INDEX.csv",["bundle","bundle_path","assets_file_name","matches","externals_count","external_paths"],cab_hits)
    writecsv(out/"06_RAW_CAB_STRING_HITS.csv",["file","target_cab","encoding","file_offset"],raw_hits)
    writecsv(out/"07_RESOLVED_TARGET_OBJECTS.csv",["bundle","assets_file_name","path_id","class","object_name","tree_preview","error"],object_hits)
    writecsv(out/"08_AUDIT_ERRORS.csv",["stage","detail"],errors)

    density_counts=collections.Counter(str(x["density"]) for x in proto_rows)
    vegtype_counts=collections.Counter(str(x["vegetation_type"]) for x in proto_rows)
    override_counts=collections.Counter(str(x["override_density_curve"]) for x in proto_rows)
    ref_valid=sum(1 for x in ref_rows if x["reference_index_valid"])
    report=[
        "ANIIMO COUNTRY VEGETATION ODIN DECODE + FOUR-CAB REVERSE MAP",
        "UNITYPY="+version,"ODIN_FORMAT=Sirenix/OdinSerializer Binary (SerializedFormat=0)",
        "STORAGE_PAYLOAD_BYTES="+str(storage_meta["payload_len"]),
        "STORAGE_PAYLOAD_SHA256="+storage_meta["payload_sha256"],
        "ODIN_BYTES_CONSUMED="+str(reader.pos),"ODIN_ENTRY_COUNT="+str(reader.entry_count),
        "ODIN_NODE_COUNT="+str(reader.node_count),"ODIN_ARRAY_COUNT="+str(reader.array_count),
        "ODIN_EXTERNAL_INDEX_REFERENCES="+str(len(reader.external_refs)),
        "PROTO_TYPE_COUNT="+str(len(proto_rows)),"UNITY_REFERENCE_TABLE_COUNT="+str(len(pptr_rows)),
        "VALID_PREFAB_REFERENCE_ROWS="+str(ref_valid),
        "UNIQUE_PREFAB_REFERENCE_INDEXES="+str(len(set(x["prefab_ref_index"] for x in ref_rows if x["prefab_ref_index"] is not None))),
        "PREFAB_REFERENCE_INDEX_MIN="+str(min(x["prefab_ref_index"] for x in ref_rows if x["prefab_ref_index"] is not None)),
        "PREFAB_REFERENCE_INDEX_MAX="+str(max(x["prefab_ref_index"] for x in ref_rows if x["prefab_ref_index"] is not None)),
        "VEGETATION_TYPE_COUNTS="+json.dumps(dict(vegtype_counts),sort_keys=True),
        "OVERRIDE_DENSITY_CURVE_COUNTS="+json.dumps(dict(override_counts),sort_keys=True),
        "DENSITY_COUNTS="+json.dumps(dict(density_counts),sort_keys=True),
        "EXTERNAL_CAB_COUNTS="+json.dumps(storage_meta["external_path_counts"],sort_keys=True),
        "PROTO_ORDER_COUNT="+str(storage_meta["proto_order_count"]),
        "DEFAULT_VISIBILITY_INDEX_COUNT="+str(storage_meta["default_visibility_count"]),
        "SEARCH_FILES="+str(len(all_files)),"SEARCH_UAB_FILES="+str(len(uabs)),
        "RAW_CAB_STRING_HITS="+str(len(raw_hits)),"CAB_REVERSE_INDEX_HITS="+str(len(cab_hits)),
        "RESOLVED_TARGET_OBJECT_ROWS="+str(len(object_hits)),"ERROR_ROWS="+str(len(errors)),
        "TARGET_PLACEMENT_PATH_ID="+str(PLACEMENT_PATH_ID),
        "GAME_FILES_MODIFIED=FALSE","GAME_PROCESS_ACCESSED=FALSE",
        "INPUT_FILES_MODIFIED=FALSE","MAX_OUTPUT_FILE_BYTES="+str(MAX_OUTPUT),
        "FILES:"
    ]
    for p in sorted(out.iterdir()):
        if p.is_file():
            size=p.stat().st_size
            if size>MAX_OUTPUT: raise SystemExit("OUTPUT_OVER_100MB="+p.name)
            report.append("{}\t{}".format(p.name,size))
    (out/"00_REPORT.txt").write_text("\n".join(report)+"\n",encoding="utf-8")
    print("ODIN_PARSE_COMPLETE=TRUE PROTOS={} REFS={} CAB_HITS={} OBJECT_HITS={} ERRORS={}".format(len(proto_rows),len(pptr_rows),len(cab_hits),len(object_hits),len(errors)),flush=True)

if __name__ == "__main__":
    main()
