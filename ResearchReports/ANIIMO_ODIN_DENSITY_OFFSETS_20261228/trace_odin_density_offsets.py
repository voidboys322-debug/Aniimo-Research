import argparse, csv, hashlib, json, math, re, struct, traceback, sys
from collections import Counter
from pathlib import Path

# The runner downloads both scripts into one temporary directory; GitHub CI
# stores them in sibling report folders. Support both layouts.
SCRIPT_DIR = Path(__file__).resolve().parent
DECODER_DIRS = [
    SCRIPT_DIR,
    SCRIPT_DIR.parent / "ANIIMO_ODIN_VEGETATION_PROTO_DECODE_20261228",
]
for decoder_dir in DECODER_DIRS:
    if decoder_dir.is_dir() and str(decoder_dir) not in sys.path:
        sys.path.insert(0, str(decoder_dir))
from decode_vegetation_prototypes import (
    UNITYPY_EXPECTED, TARGET_SCRIPT_ID, OdinDecodeError, NAMED_ENTRY_TYPES,
    list_items, scalar_int,
)

MAX_STRING = 10_000_000
MAX_ARRAY = 2_000_000
MAX_DEPTH = 64
PROTO_RE = re.compile(r"\.m_ProtoType\[(\d+)\]")

class OdinOffsetReader:
    def __init__(self, data):
        self.data = memoryview(data)
        self.pos = 0
        self.types = {}
        self.offsets = []

    def need(self, n):
        if n < 0 or self.pos + n > len(self.data):
            raise OdinDecodeError("unexpected end at {} need {} size {}".format(self.pos, n, len(self.data)))

    def unpack(self, fmt):
        size = struct.calcsize(fmt)
        self.need(size)
        v = struct.unpack_from(fmt, self.data, self.pos)[0]
        self.pos += size
        return v

    def u8(self): return self.unpack("<B")
    def i16(self): return self.unpack("<h")
    def u16(self): return self.unpack("<H")
    def i32(self): return self.unpack("<i")
    def u32(self): return self.unpack("<I")
    def i64(self): return self.unpack("<q")
    def u64(self): return self.unpack("<Q")
    def f32(self): return self.unpack("<f")
    def f64(self): return self.unpack("<d")

    def read_string(self):
        wide = self.u8()
        length = self.i32()
        if wide not in (0, 1) or length < 0 or length > MAX_STRING:
            raise OdinDecodeError("invalid string header")
        width = 2 if wide else 1
        self.need(length * width)
        raw = bytes(self.data[self.pos:self.pos + length * width])
        self.pos += length * width
        return raw.decode("utf-16le" if wide else "latin-1", errors="surrogatepass")

    def read_type(self):
        entry = self.u8()
        if entry == 46: return None
        if entry == 47:
            type_id = self.i32()
            value = self.read_string()
            self.types[type_id] = value
            return value
        if entry == 48:
            type_id = self.i32()
            if type_id not in self.types: raise OdinDecodeError("unknown type id {}".format(type_id))
            return self.types[type_id]
        raise OdinDecodeError("bad type reference {}".format(entry))

    def record(self, path, entry, start, value):
        self.offsets.append({
            "path": path, "entry_type": entry, "offset": start,
            "length": self.pos - start, "value": value,
            "raw_hex": bytes(self.data[start:self.pos]).hex()
        })

    def node(self, is_ref, depth, path):
        if depth > MAX_DEPTH: raise OdinDecodeError("maximum nesting exceeded")
        result = {"$type": self.read_type()}
        if is_ref: result["$id"] = self.i32()
        anon = 0
        while self.pos < len(self.data):
            item = self.entry(depth + 1, path)
            if item.get("end") == "node": return result
            if item.get("end"): raise OdinDecodeError("unexpected end token inside node")
            key = item.get("name")
            if key is None:
                key = "$" + str(anon)
                anon += 1
            if key in result: raise OdinDecodeError("duplicate member {}".format(key))
            result[key] = item["value"]
        raise OdinDecodeError("unterminated node")

    def array(self, depth, path):
        if depth > MAX_DEPTH: raise OdinDecodeError("maximum nesting exceeded")
        count = self.i64()
        if count < 0 or count > MAX_ARRAY: raise OdinDecodeError("invalid array length {}".format(count))
        out = []
        while self.pos < len(self.data):
            if self.data[self.pos] == 7:
                self.pos += 1
                break
            item = self.entry(depth + 1, path + "[{}]".format(len(out)))
            if item.get("end"): raise OdinDecodeError("unexpected end token inside array")
            out.append(item["value"])
        if len(out) != count: raise OdinDecodeError("array length mismatch {} != {}".format(len(out), count))
        return out

    def primitive_array(self):
        n, width = self.i32(), self.i32()
        if n < 0 or width < 0 or n * width > len(self.data): raise OdinDecodeError("invalid primitive array")
        self.need(n * width)
        raw = bytes(self.data[self.pos:self.pos + n * width])
        self.pos += n * width
        import base64
        return {"$primitiveArray": True, "length": n, "bytesPerElement": width,
                "dataBase64": base64.b64encode(raw).decode("ascii")}

    def entry(self, depth=0, parent="$"):
        if depth > MAX_DEPTH: raise OdinDecodeError("maximum nesting exceeded")
        entry = self.u8()
        name = self.read_string() if entry in NAMED_ENTRY_TYPES else None
        path = parent + "." + name if name is not None else parent
        if entry in (1, 2): value = self.node(True, depth + 1, path)
        elif entry in (3, 4): value = self.node(False, depth + 1, path)
        elif entry == 5: return {"name": name, "value": None, "end": "node"}
        elif entry == 6: value = self.array(depth + 1, path)
        elif entry == 7: return {"name": name, "value": None, "end": "array"}
        elif entry == 8: value = self.primitive_array()
        elif entry in (9, 10): value = {"$ref": self.i32()}
        elif entry in (11, 12): value = {"$ext": self.i32()}
        elif entry in (13, 14):
            import uuid
            self.need(16); raw = bytes(self.data[self.pos:self.pos + 16]); self.pos += 16
            value = {"$ext": str(uuid.UUID(bytes_le=raw))}
        elif entry in (15, 16):
            x = self.u8(); value = x - 256 if x >= 128 else x
        elif entry in (17, 18): value = self.u8()
        elif entry in (19, 20): value = self.i16()
        elif entry in (21, 22): value = self.u16()
        elif entry in (23, 24): value = self.i32()
        elif entry in (25, 26): value = self.u32()
        elif entry in (27, 28): value = self.i64()
        elif entry in (29, 30): value = self.u64()
        elif entry in (31, 32):
            start = self.pos; value = self.f32(); self.record(path, entry, start, value)
        elif entry in (33, 34):
            start = self.pos; value = self.f64(); self.record(path, entry, start, value)
        elif entry in (35, 36):
            from decimal import Decimal
            self.need(16)
            lo, mid, hi, flags = struct.unpack_from("<IIII", self.data, self.pos)
            self.pos += 16
            value = Decimal(lo | (mid << 32) | (hi << 64)).scaleb(-((flags >> 16) & 0x7F))
            if flags & 0x80000000: value = -value
        elif entry in (37, 38): value = chr(self.u16())
        elif entry in (39, 40): value = self.read_string()
        elif entry in (41, 42):
            import uuid
            self.need(16); raw = bytes(self.data[self.pos:self.pos + 16]); self.pos += 16
            value = str(uuid.UUID(bytes_le=raw))
        elif entry in (43, 44):
            start = self.pos; value = self.u8() == 1; self.record(path, entry, start, value)
        elif entry in (45, 46): value = None
        elif entry == 49: return {"name": name, "value": None, "end": "stream"}
        elif entry in (50, 51): value = {"$ext": self.read_string()}
        else: raise OdinDecodeError("unhandled entry type {}".format(entry))
        return {"name": name, "value": value}

    def parse(self):
        root = {"$type": None}; anon = 0
        while self.pos < len(self.data):
            item = self.entry()
            if item.get("end") == "stream": break
            if item.get("end"): raise OdinDecodeError("unexpected end token at stream root")
            key = item.get("name")
            if key is None:
                key = "$" + str(anon); anon += 1
            if key in root: raise OdinDecodeError("duplicate root member {}".format(key))
            root[key] = item["value"]
        if self.pos != len(self.data): raise OdinDecodeError("trailing bytes after parse")
        return root


def enc_string(s):
    raw = s.encode("utf-16le")
    return bytes([1]) + struct.pack("<i", len(s)) + raw


def self_test():
    b = bytearray()
    b.append(1); b.extend(enc_string("m_ProtoType"))
    b.append(47); b.extend(struct.pack("<i", 0)); b.extend(enc_string("System.Collections.Generic.List" + chr(96) + "1[[TestProto, TestAsm]]"))
    b.extend(struct.pack("<i", 0))
    b.append(6); b.extend(struct.pack("<q", 1))
    b.append(2); b.append(47); b.extend(struct.pack("<i", 1)); b.extend(enc_string("TestProto, TestAsm")); b.extend(struct.pack("<i", 1))
    b.append(31); b.extend(enc_string("m_Density")); expected = len(b); b.extend(struct.pack("<f", 1.25))
    b.append(5); b.append(7); b.append(5); b.append(49)
    r = OdinOffsetReader(b); root = r.parse()
    p = list_items(root["m_ProtoType"])
    hits = [x for x in r.offsets if x["path"].endswith(".m_Density")]
    assert len(p) == 1 and p[0]["m_Density"] == 1.25
    assert len(hits) == 1 and hits[0]["offset"] == expected and hits[0]["length"] == 4
    assert struct.unpack_from("<f", b, expected)[0] == 1.25
    return True


BUNDLES = [
    "mres_level_runtime_exunity_0_54c5154a00b6982b76c090349c097a67.uab",
    "mres_level_runtime_exunity_1_7ff6d58527998c83fe23364356b4c25d.uab",
    "mres_level_runtime_exunity_2_212e0445ad7e989eb20fedd9b4665b1d.uab",
    "mres_level_runtime_exunity_3_52754e65e50b6042ff6f77b9a8911b9c.uab",
    "mres_level_runtime_exunity_4_3938a42949a704ecb9fb358ac1e89a0a.uab",
    "mres_level_runtime_exunity_5_873930930e4a5a15ccd858d9dc8e9ebb.uab",
    "mres_level_runtime_exunity_6_54ddc8a1fdb6292f2de2145aed0a98cb.uab",
    "mres_level_levelstream_exunity_0_1a75db8da8be1e5bbc5539be36b1cf5a.uab",
    "mres_level_levellayout_exasset_0_a1edd3e59f9347d4f3de6e02ed5c749f.uab",
    "mres_level_levellayout_exasset_1_e14a15872a6a6d50a91560c1f8395665.uab",
    "ar_leve_level_bw_n_global_321683f9_pre_0_bef8587d97594062833f4387793379b1.uab",
    "ar_leve_levellayou_level__77ca6a57_uni_0_9fe6b54bf2b82427d14bbe632da5e73b.uab",
    "ar_leve_levelstrea_level__23aa685f_uni_0_1573261b8c018703dcb1fa43111f83d5.uab",
    "ar_leve_levelstrea_level__4a1d4c15_uni_0_ebb838dbd42348cd9355010aa15bcacc.uab",
    "ar_rexp_entlv_bw_countryoftime_ass_0_c1f9363ad9cab52fb3fbe32eb6ac1974.uab",
    "aexp_wildentlv_fb_home_01_ass_0_1494094003e1226f51814755c4fbb47b.uab",
    "ar_rexp_entlv_bw_grabeggs_ass_0_7dda4d2af22498740ef4671117c2ec00.uab",
    "mexp_level_wildlevel_exasset_0_639dc01df0ea7db255d091d658cfa09d.uab",
    "mexp_level_wildlevel_exasset_1_842f84207e5336441230e80cdb459f9c.uab",
]


def payload_bytes(raw):
    if isinstance(raw, (bytes, bytearray, memoryview)): return bytes(raw)
    if isinstance(raw, list):
        if raw and isinstance(raw[-1], dict) and "__truncated_items__" in raw[-1]:
            raise OdinDecodeError("SERIALIZED_BYTES_TRUNCATED")
        return bytes(int(x) & 255 for x in raw)
    raise OdinDecodeError("UNSUPPORTED_SERIALIZED_BYTES_TYPE=" + type(raw).__name__)


def write_csv(path, headers, rows):
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=headers, extrasaction="ignore"); w.writeheader(); w.writerows(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root"); ap.add_argument("--out"); ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.self_test:
        assert self_test()
        print("ODIN_DENSITY_OFFSET_SELF_TEST=PASS")
        print("FLOAT32_MEMBER_PATH_AND_BYTE_OFFSET=PASS")
        return
    if not a.root or not a.out: ap.error("--root and --out required unless --self-test")
    import UnityPy
    version = str(getattr(UnityPy, "__version__", "unknown"))
    if version != UNITYPY_EXPECTED: raise SystemExit("UNITYPY_VERSION_MISMATCH=" + version)
    root, out = Path(a.root), Path(a.out); out.mkdir(parents=True, exist_ok=True)
    storage_rows, density_rows, curve_rows, override_rows, errors = [], [], [], [], []
    bundle_done = proto_total = 0
    print("MODE=READ_ONLY_ODIN_DENSITY_BYTE_OFFSET_TRACE", flush=True)
    print("UNITYPY=" + version, flush=True)
    print("BUNDLES_REQUESTED=" + str(len(BUNDLES)), flush=True)
    print("FULL_14336_BUNDLE_SCAN=FALSE", flush=True)
    print("GAME_FILES_MODIFIED=FALSE", flush=True)

    for bundle in BUNDLES:
        path = root / bundle
        if not path.is_file():
            errors.append({"bundle": bundle, "path_id": "", "error": "BUNDLE_MISSING"}); continue
        env = None; storage_count = 0
        try:
            env = UnityPy.load(str(path))
            for obj in env.objects:
                if str(getattr(getattr(obj, "type", None), "name", "")) != "MonoBehaviour": continue
                try:
                    tree = obj.read_typetree()
                    if not isinstance(tree, dict): continue
                    script = tree.get("m_Script", {})
                    if not isinstance(script, dict): continue
                    try: script_id = int(script.get("m_PathID", script.get("path_id", 0)))
                    except Exception: continue
                    if script_id != TARGET_SCRIPT_ID: continue
                    ser = tree.get("serializationData", {})
                    data = payload_bytes(ser.get("SerializedBytes", []))
                    reader = OdinOffsetReader(data); odin = reader.parse()
                    protos = list_items(odin.get("m_ProtoType"))
                    proto_total += len(protos)
                    name, pid = str(tree.get("m_Name", "")), str(getattr(obj, "path_id", ""))
                    by_pos = {i: p for i, p in enumerate(protos) if isinstance(p, dict)}
                    local_density = []
                    for hit in reader.offsets:
                        path_name = hit["path"]
                        match = PROTO_RE.search(path_name)
                        if not match: continue
                        pos = int(match.group(1)); proto = by_pos.get(pos, {})
                        row = {
                            "bundle": bundle, "storage_path_id": pid, "storage_name": name,
                            "proto_position": pos, "proto_index": scalar_int(proto.get("m_Index", "")),
                            "prefab_name": str(proto.get("m_PrefabName", "")),
                            "field_path": path_name, "entry_type": hit["entry_type"],
                            "byte_offset": hit["offset"], "byte_length": hit["length"],
                            "raw_hex": hit["raw_hex"], "decoded_value": hit["value"],
                            "serialized_bytes": len(data)
                        }
                        if path_name.endswith(".m_Density"):
                            if hit["entry_type"] not in (31, 32) or hit["length"] != 4:
                                raise OdinDecodeError("UNEXPECTED_DENSITY_ENCODING=" + path_name)
                            reread = struct.unpack_from("<f", data, hit["offset"])[0]
                            if not math.isclose(reread, float(hit["value"]), rel_tol=0, abs_tol=1e-7):
                                raise OdinDecodeError("DENSITY_VALUE_OFFSET_MISMATCH=" + path_name)
                            row["decoded_value"] = "{:.9g}".format(float(hit["value"]))
                            density_rows.append(row); local_density.append(row)
                        elif ".m_DensityCurve" in path_name and path_name.endswith(".m_Value"):
                            row["decoded_value"] = "{:.9g}".format(float(hit["value"]))
                            curve_rows.append(row)
                        elif path_name.endswith(".m_OverrideDensityCurve"):
                            override_rows.append(row)
                    if len(local_density) != len(protos):
                        raise OdinDecodeError("DENSITY_COUNT_MISMATCH protos={} fields={}".format(len(protos), len(local_density)))
                    spans = sorted((x["byte_offset"], x["byte_offset"] + x["byte_length"]) for x in local_density)
                    if len({x[0] for x in spans}) != len(spans): raise OdinDecodeError("DUPLICATE_DENSITY_OFFSETS")
                    if any(spans[i][1] > spans[i+1][0] for i in range(len(spans)-1)):
                        raise OdinDecodeError("OVERLAPPING_DENSITY_OFFSETS")
                    storage_rows.append({
                        "bundle": bundle, "storage_path_id": pid, "storage_name": name,
                        "serialized_bytes": len(data), "serialized_sha256": hashlib.sha256(data).hexdigest(),
                        "proto_count": len(protos), "density_offset_count": len(local_density),
                        "curve_value_offset_count": sum(1 for x in reader.offsets if ".m_DensityCurve" in x["path"] and x["path"].endswith(".m_Value")),
                        "override_curve_count": sum(1 for x in reader.offsets if x["path"].endswith(".m_OverrideDensityCurve"))
                    })
                    storage_count += 1
                except Exception as exc:
                    errors.append({"bundle": bundle, "path_id": str(getattr(obj, "path_id", "")), "error": repr(exc)})
            bundle_done += 1
            print("BUNDLE_DONE={} STORAGE={} PROTOS_TOTAL={} DENSITY_FIELDS={}".format(bundle, storage_count, proto_total, len(density_rows)), flush=True)
        except Exception as exc:
            errors.append({"bundle": bundle, "path_id": "", "error": "BUNDLE_ERROR=" + repr(exc)})
            print("BUNDLE_ERROR={} {}".format(bundle, repr(exc)), flush=True)
        finally:
            try: del env
            except Exception: pass

    common = ["bundle","storage_path_id","storage_name","proto_position","proto_index","prefab_name","field_path","entry_type","byte_offset","byte_length","raw_hex","decoded_value","serialized_bytes"]
    write_csv(out / "01_DENSITY_FIELD_BYTE_OFFSETS.csv", common, density_rows)
    write_csv(out / "02_DENSITY_CURVE_VALUE_BYTE_OFFSETS.csv", common, curve_rows)
    write_csv(out / "03_DENSITY_CURVE_OVERRIDE_BYTE_OFFSETS.csv", common, override_rows)
    write_csv(out / "04_STORAGE_OFFSET_SUMMARY.csv", [
        "bundle","storage_path_id","storage_name","serialized_bytes","serialized_sha256",
        "proto_count","density_offset_count","curve_value_offset_count","override_curve_count"
    ], storage_rows)
    write_csv(out / "05_OFFSET_TRACE_ERRORS.csv", ["bundle","path_id","error"], errors)
    vals = [float(x["decoded_value"]) for x in density_rows]
    report = [
        "ANIIMO ODIN VEGETATION DENSITY BYTE-OFFSET TRACE",
        "UNITYPY=" + version, "MODE=READ_ONLY_ODIN_DENSITY_BYTE_OFFSET_TRACE",
        "GAME_FILES_MODIFIED=FALSE", "AUTOMATIC_BACKUP_CREATED=FALSE", "FULL_14336_BUNDLE_SCAN=FALSE",
        "BUNDLES_REQUESTED=" + str(len(BUNDLES)), "BUNDLES_PROCESSED=" + str(bundle_done),
        "STORAGE_OBJECTS=" + str(len(storage_rows)), "VEGETATION_PROTO_TYPES=" + str(proto_total),
        "DENSITY_FLOAT_OFFSETS=" + str(len(density_rows)), "DENSITY_CURVE_VALUE_OFFSETS=" + str(len(curve_rows)),
        "DENSITY_CURVE_OVERRIDE_OFFSETS=" + str(len(override_rows)),
        "DENSITY_ENTRY_TYPES=" + json.dumps(dict(Counter(str(x["entry_type"]) for x in density_rows)), sort_keys=True),
        "DENSITY_BYTE_LENGTHS=" + json.dumps(dict(Counter(str(x["byte_length"]) for x in density_rows)), sort_keys=True),
        "DENSITY_MIN=" + (str(min(vals)) if vals else "NA"), "DENSITY_MAX=" + (str(max(vals)) if vals else "NA"),
        "DENSITY_ZERO_COUNT=" + str(sum(1 for x in vals if x == 0)), "OFFSET_ERRORS=" + str(len(errors)),
        "", "INTERPRETATION:",
        "- byte_offset is relative to SerializationData.SerializedBytes, not to the .uab file.",
        "- The m_Density value is expected to occupy one 4-byte float; the script checks the bytes at every reported offset.",
        "- Density-curve keyframe values and override booleans are listed separately.",
        "- This phase only records offsets; it does not edit or rewrite any bundle.",
        "- Runtime effect of changing m_Density still requires a controlled in-game test."
    ]
    (out / "00_DENSITY_OFFSET_REPORT.txt").write_text("\n".join(report) + "\n", encoding="utf-8")
    print("OFFSET_TRACE_DONE={}".format(bool(storage_rows) and not errors), flush=True)
    print("STORAGE_OBJECTS={}".format(len(storage_rows)), flush=True)
    print("VEGETATION_PROTO_TYPES={}".format(proto_total), flush=True)
    print("DENSITY_FLOAT_OFFSETS={}".format(len(density_rows)), flush=True)
    print("DENSITY_CURVE_VALUE_OFFSETS={}".format(len(curve_rows)), flush=True)
    print("OFFSET_ERRORS={}".format(len(errors)), flush=True)
    if not storage_rows: raise SystemExit("NO_VEGETATION_STORAGE_OBJECTS")
    if len(density_rows) != proto_total: raise SystemExit("DENSITY_OFFSET_TOTAL_MISMATCH")
    if errors: raise SystemExit("OFFSET_TRACE_ERRORS=" + str(len(errors)))


if __name__ == "__main__":
    main()
