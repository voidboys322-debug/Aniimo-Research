import argparse
import base64
import csv
import json
import re
import struct
import traceback
import uuid
from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import Path

UNITYPY_EXPECTED = "1.25.4"
TARGET_SCRIPT_ID = -5512893279437466124
TARGET_CLASS = "VegetationStorageAsset"
MAX_STRING_CHARS = 10_000_000
MAX_ARRAY_ITEMS = 2_000_000
MAX_NESTING = 64
CAB_RE = re.compile(r"(cab-[0-9a-f]{32})", re.IGNORECASE)
INDEX_RE = re.compile(r"ReferencedUnityObjects\[(\d+)\]")
CANDIDATE_RE = re.compile(
    r"density|spacing|probab|spawn|instance|amount|count|rate|weight|scale|slope|"
    r"distribution|random|frequency|limit|distance|radius|height|width|"
    r"prototype|prefab|mesh|material|lod|vegetation|grass|foliage|plant|tree",
    re.IGNORECASE,
)

# Sirenix.Serialization.BinaryEntryType (Odin DataFormat.Binary).
NAMED_ENTRY_TYPES = {
    1, 3, 9, 11, 13, 15, 17, 19, 21, 23, 25, 27, 29, 31, 33, 35,
    37, 39, 41, 43, 45, 50
}


class OdinDecodeError(Exception):
    pass


class OdinBinaryReader:
    def __init__(self, data):
        self.data = memoryview(data)
        self.pos = 0
        self.types = {}

    def need(self, count):
        if count < 0 or self.pos + count > len(self.data):
            raise OdinDecodeError(
                "unexpected end at offset {} (need {}, size {})".format(
                    self.pos, count, len(self.data)
                )
            )

    def u8(self):
        self.need(1)
        value = self.data[self.pos]
        self.pos += 1
        return int(value)

    def i16(self):
        self.need(2)
        value = struct.unpack_from("<h", self.data, self.pos)[0]
        self.pos += 2
        return value

    def u16(self):
        self.need(2)
        value = struct.unpack_from("<H", self.data, self.pos)[0]
        self.pos += 2
        return value

    def i32(self):
        self.need(4)
        value = struct.unpack_from("<i", self.data, self.pos)[0]
        self.pos += 4
        return value

    def u32(self):
        self.need(4)
        value = struct.unpack_from("<I", self.data, self.pos)[0]
        self.pos += 4
        return value

    def i64(self):
        self.need(8)
        value = struct.unpack_from("<q", self.data, self.pos)[0]
        self.pos += 8
        return value

    def u64(self):
        self.need(8)
        value = struct.unpack_from("<Q", self.data, self.pos)[0]
        self.pos += 8
        return value

    def f32(self):
        self.need(4)
        value = struct.unpack_from("<f", self.data, self.pos)[0]
        self.pos += 4
        return value

    def f64(self):
        self.need(8)
        value = struct.unpack_from("<d", self.data, self.pos)[0]
        self.pos += 8
        return value

    def read_string(self):
        wide = self.u8()
        length = self.i32()
        if length < 0 or length > MAX_STRING_CHARS:
            raise OdinDecodeError("invalid string length {} at {}".format(length, self.pos))
        width = 2 if wide == 1 else 1
        if wide not in (0, 1):
            raise OdinDecodeError("invalid string encoding flag {} at {}".format(wide, self.pos - 5))
        self.need(length * width)
        raw = bytes(self.data[self.pos:self.pos + length * width])
        self.pos += length * width
        return raw.decode("utf-16le" if wide == 1 else "latin-1", errors="surrogatepass")

    def read_guid(self):
        self.need(16)
        raw = bytes(self.data[self.pos:self.pos + 16])
        self.pos += 16
        return str(uuid.UUID(bytes_le=raw))

    def read_type_entry(self):
        entry = self.u8()
        if entry == 46:  # UnnamedNull
            return None
        if entry == 47:  # TypeName
            type_id = self.i32()
            name = self.read_string()
            self.types[type_id] = name
            return name
        if entry == 48:  # TypeID
            type_id = self.i32()
            if type_id not in self.types:
                raise OdinDecodeError("unknown type id {} at {}".format(type_id, self.pos - 4))
            return self.types[type_id]
        raise OdinDecodeError("bad type reference {} at {}".format(entry, self.pos - 1))

    def read_decimal(self):
        self.need(16)
        lo, mid, hi, flags = struct.unpack_from("<IIII", self.data, self.pos)
        self.pos += 16
        scale = (flags >> 16) & 0x7F
        negative = bool(flags & 0x80000000)
        integer = lo | (mid << 32) | (hi << 64)
        value = Decimal(integer).scaleb(-scale)
        return -value if negative else value

    def read_node(self, is_reference, depth):
        if depth > MAX_NESTING:
            raise OdinDecodeError("maximum nesting exceeded")
        type_name = self.read_type_entry()
        node = {"$type": type_name}
        if is_reference:
            node["$id"] = self.i32()
        anon = 0
        while self.pos < len(self.data):
            item = self.read_entry(depth + 1)
            if item.get("end") == "node":
                return node
            if item.get("end"):
                raise OdinDecodeError("unexpected {} end inside node at {}".format(item["end"], self.pos))
            key = item.get("name")
            if key is None:
                key = "$" + str(anon)
                anon += 1
            if key in node:
                raise OdinDecodeError("duplicate member {!r} at {}".format(key, self.pos))
            node[key] = item["value"]
        raise OdinDecodeError("unterminated node")

    def read_array(self, depth):
        if depth > MAX_NESTING:
            raise OdinDecodeError("maximum nesting exceeded")
        declared = self.i64()
        if declared < 0 or declared > MAX_ARRAY_ITEMS:
            raise OdinDecodeError("invalid array length {}".format(declared))
        values = []
        while self.pos < len(self.data):
            if self.data[self.pos] == 7:  # EndOfArray
                self.pos += 1
                break
            item = self.read_entry(depth + 1)
            if item.get("end"):
                raise OdinDecodeError("unexpected {} end inside array".format(item["end"]))
            values.append(item["value"])
            if len(values) > MAX_ARRAY_ITEMS:
                raise OdinDecodeError("array exceeds safety limit")
        if len(values) != declared:
            raise OdinDecodeError(
                "array length mismatch: declared {}, decoded {}".format(declared, len(values))
            )
        return values

    def read_primitive_array(self):
        length = self.i32()
        bytes_per_element = self.i32()
        if length < 0 or bytes_per_element < 0 or length * bytes_per_element > len(self.data):
            raise OdinDecodeError("invalid primitive array length")
        self.need(length * bytes_per_element)
        raw = bytes(self.data[self.pos:self.pos + length * bytes_per_element])
        self.pos += length * bytes_per_element
        return {
            "$primitiveArray": True,
            "length": length,
            "bytesPerElement": bytes_per_element,
            "dataBase64": base64.b64encode(raw).decode("ascii"),
        }

    def read_entry(self, depth=0):
        if depth > MAX_NESTING:
            raise OdinDecodeError("maximum nesting exceeded")
        entry = self.u8()
        name = self.read_string() if entry in NAMED_ENTRY_TYPES else None

        if entry in (1, 2):
            value = self.read_node(True, depth + 1)
        elif entry in (3, 4):
            value = self.read_node(False, depth + 1)
        elif entry == 5:
            return {"name": name, "value": None, "end": "node"}
        elif entry == 6:
            value = self.read_array(depth + 1)
        elif entry == 7:
            return {"name": name, "value": None, "end": "array"}
        elif entry == 8:
            value = self.read_primitive_array()
        elif entry in (9, 10):
            value = {"$ref": self.i32()}
        elif entry in (11, 12):
            value = {"$ext": self.i32()}
        elif entry in (13, 14):
            value = {"$ext": self.read_guid()}
        elif entry in (15, 16):
            raw = self.u8()
            value = raw - 256 if raw >= 128 else raw
        elif entry in (17, 18):
            value = self.u8()
        elif entry in (19, 20):
            value = self.i16()
        elif entry in (21, 22):
            value = self.u16()
        elif entry in (23, 24):
            value = self.i32()
        elif entry in (25, 26):
            value = self.u32()
        elif entry in (27, 28):
            value = self.i64()
        elif entry in (29, 30):
            value = self.u64()
        elif entry in (31, 32):
            value = self.f32()
        elif entry in (33, 34):
            value = self.f64()
        elif entry in (35, 36):
            value = str(self.read_decimal())
        elif entry in (37, 38):
            value = chr(self.u16())
        elif entry in (39, 40):
            value = self.read_string()
        elif entry in (41, 42):
            value = self.read_guid()
        elif entry in (43, 44):
            value = self.u8() == 1
        elif entry in (45, 46):
            value = None
        elif entry == 49:
            return {"name": name, "value": None, "end": "stream"}
        elif entry in (50, 51):
            value = {"$ext": self.read_string()}
        else:
            raise OdinDecodeError("unhandled entry type {} at {}".format(entry, self.pos - 1))
        return {"name": name, "value": value}

    def parse_members(self):
        root = {"$type": None}
        anon = 0
        while self.pos < len(self.data):
            item = self.read_entry()
            if item.get("end") == "stream":
                break
            if item.get("end"):
                raise OdinDecodeError("unexpected {} end at {}".format(item["end"], self.pos))
            key = item.get("name")
            if key is None:
                key = "$" + str(anon)
                anon += 1
            if key in root:
                raise OdinDecodeError("duplicate root member {!r}".format(key))
            root[key] = item["value"]
        if self.pos != len(self.data):
            raise OdinDecodeError("trailing bytes after parse: {}".format(len(self.data) - self.pos))
        return root


def self_test():
    def enc_string(value):
        raw = value.encode("utf-16le")
        return bytes([1]) + struct.pack("<i", len(value)) + raw

    stream = bytearray()
    stream.append(39)  # NamedString
    stream.extend(enc_string("test"))
    stream.extend(enc_string("abc"))
    stream.append(23)  # NamedInt
    stream.extend(enc_string("m_Index"))
    stream.extend(struct.pack("<i", 42))
    stream.append(11)  # NamedExternalReferenceByIndex
    stream.extend(enc_string("m_Prefab"))
    stream.extend(struct.pack("<i", 3))

    parsed = OdinBinaryReader(stream).parse_members()
    assert parsed["test"] == "abc"
    assert parsed["m_Index"] == 42
    assert parsed["m_Prefab"] == {"$ext": 3}

    nested = bytearray()
    nested.append(1)  # NamedStartOfReferenceNode: m_ProtoType
    nested.extend(enc_string("m_ProtoType"))
    nested.append(47)  # TypeName
    nested.extend(struct.pack("<i", 0))
    nested.extend(enc_string("System.Collections.Generic.List" + chr(96) + "1[[TestProto, TestAsm]]"))
    nested.extend(struct.pack("<i", 0))  # Reference node ID
    nested.append(6)  # StartOfArray
    nested.extend(struct.pack("<q", 1))
    nested.append(2)  # UnnamedStartOfReferenceNode
    nested.append(47)  # TypeName
    nested.extend(struct.pack("<i", 1))
    nested.extend(enc_string("TestProto, TestAsm"))
    nested.extend(struct.pack("<i", 1))  # Proto reference node ID
    nested.append(3)  # NamedStartOfStructNode: m_Index
    nested.extend(enc_string("m_Index"))
    nested.append(47)  # TypeName
    nested.extend(struct.pack("<i", 2))
    nested.extend(enc_string("TestIndex, TestAsm"))
    nested.append(24)  # UnnamedInt inside TestIndex
    nested.extend(struct.pack("<i", 7))
    nested.append(5)  # EndOfNode: TestIndex
    nested.append(11)  # NamedExternalReferenceByIndex: m_Prefab
    nested.extend(enc_string("m_Prefab"))
    nested.extend(struct.pack("<i", 0))
    nested.append(5)  # EndOfNode: proto
    nested.append(7)  # EndOfArray
    nested.append(5)  # EndOfNode: List<T>

    parsed_nested = OdinBinaryReader(nested).parse_members()
    protos = list_items(parsed_nested["m_ProtoType"])
    assert len(protos) == 1
    assert scalar_int(protos[0]["m_Index"]) == 7
    assert protos[0]["m_Prefab"] == {"$ext": 0}
    assert protos[0]["$type"] == "TestProto, TestAsm"
    return True

def ptr_pair(value):
    if not isinstance(value, dict):
        return 0, 0
    try:
        return (
            int(value.get("m_FileID", value.get("file_id", 0))),
            int(value.get("m_PathID", value.get("path_id", 0))),
        )
    except Exception:
        return 0, 0


def norm_cab(value):
    match = CAB_RE.search(str(value or ""))
    return match.group(1).lower() if match else ""


def safe_json(value, depth=0):
    if depth > MAX_NESTING:
        return "<MAX_DEPTH>"
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, dict):
        return {str(k): safe_json(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [safe_json(v, depth + 1) for v in value]
    if isinstance(value, bytes):
        return {"$bytesBase64": base64.b64encode(value).decode("ascii")}
    return str(value)[:1000]


def walk(value, path="$", depth=0):
    if depth > MAX_NESTING:
        return
    if isinstance(value, dict):
        for key, child in value.items():
            child_path = path + "." + str(key)
            yield str(key), child_path, child
            yield from walk(child, child_path, depth + 1)
    elif isinstance(value, (list, tuple)):
        for index, child in enumerate(value):
            yield "[{}]".format(index), path + "[{}]".format(index), child
            yield from walk(child, path + "[{}]".format(index), depth + 1)


def list_items(value):
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        for key in ("$0", "items", "m_Items"):
            if isinstance(value.get(key), list):
                return value[key]
    return []


def csv_rows(path):
    with path.open("r", encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def load_reference_indexes(ref_csv, ext_jsonl):
    # The CSV maps each Unity SerializationData.ReferencedUnityObjects slot
    # back to its external CAB and path ID. Keys retain exact Int64 strings.
    refs_by_owner = defaultdict(dict)
    for row in csv_rows(ref_csv):
        match = INDEX_RE.search(row.get("field_path", ""))
        if not match:
            continue
        index = int(match.group(1))
        owner_key = (
            row.get("bundle", ""),
            str(row.get("owner_path_id", "")),
        )
        refs_by_owner[owner_key][index] = row

    object_by_ref = {}
    with ext_jsonl.open("r", encoding="utf-8") as stream:
        for line in stream:
            if not line.strip():
                continue
            row = json.loads(line)
            key = (norm_cab(row.get("cab_key", "")), str(row.get("cab_path_id", "")))
            object_by_ref[key] = {
                "bundle": row.get("bundle", ""),
                "object_type": row.get("object_type", ""),
                "object_name": row.get("object_name", ""),
                "cab_key": norm_cab(row.get("cab_key", "")),
            }
    return refs_by_owner, object_by_ref


def resolve_external_ref(value, slot_rows, object_by_ref):
    if not isinstance(value, dict) or "$ext" not in value:
        return {}
    external = value.get("$ext")
    if not isinstance(external, int):
        return {"external_reference": str(external), "resolution": "NON_INDEX_EXTERNAL_REFERENCE"}
    row = slot_rows.get(external)
    if not row:
        return {
            "external_index": external,
            "resolution": "REFERENCED_UNITY_OBJECT_SLOT_NOT_IN_CSV",
        }
    cab_key = norm_cab(row.get("external_path", ""))
    path_id = str(row.get("path_id", ""))
    target = object_by_ref.get((cab_key, path_id), {})
    return {
        "external_index": external,
        "file_id": row.get("file_id", ""),
        "path_id": path_id,
        "cab_key": cab_key,
        "target_bundle": target.get("bundle", ""),
        "target_type": target.get("object_type", ""),
        "target_name": target.get("object_name", ""),
        "resolution": "RESOLVED" if target else "CAB_PATHID_FOUND_BUT_NAME_NOT_IN_PRIOR_OBJECT_DUMP",
    }


def scalar_int(value, depth=0):
    if depth > MAX_NESTING:
        return ""
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, dict):
        preferred = ("m_Index", "index", "Index", "value", "m_Value", "$0")
        for key in preferred:
            if key in value:
                found = scalar_int(value[key], depth + 1)
                if found != "":
                    return found
        for key, child in value.items():
            if key.startswith("$"):
                continue
            found = scalar_int(child, depth + 1)
            if found != "":
                return found
    if isinstance(value, (list, tuple)):
        for child in value:
            found = scalar_int(child, depth + 1)
            if found != "":
                return found
    return ""


def extract_storage(env, bundle_name, obj, slot_refs, object_by_ref):
    tree = obj.read_typetree()
    if not isinstance(tree, dict):
        raise OdinDecodeError("UNITY_TYPETREE_NOT_DICT")

    path_id = int(getattr(obj, "path_id", 0))
    serialization = tree.get("serializationData", {})
    if not isinstance(serialization, dict):
        raise OdinDecodeError("SERIALIZATION_DATA_NOT_DICT")

    raw = serialization.get("SerializedBytes", [])
    if isinstance(raw, (bytes, bytearray, memoryview)):
        payload = bytes(raw)
    elif isinstance(raw, list):
        if raw and isinstance(raw[-1], dict) and "__truncated_items__" in raw[-1]:
            raise OdinDecodeError("SERIALIZED_BYTES_TRUNCATED_IN_MEMORY_TREE")
        payload = bytes(int(x) & 0xFF for x in raw)
    else:
        raise OdinDecodeError("SERIALIZED_BYTES_UNSUPPORTED_TYPE=" + type(raw).__name__)

    refs = serialization.get("ReferencedUnityObjects", [])
    ref_count = len(refs) if isinstance(refs, (list, tuple)) else 0
    root = OdinBinaryReader(payload).parse_members() if payload else {"$type": None}

    slot_rows = slot_refs.get((bundle_name, str(path_id)), {})
    proto_list_node = root.get("m_ProtoType")
    proto_items = list_items(proto_list_node)
    proto_rows = []
    external_rows = []
    candidate_rows = []

    m_proto_order = tree.get("m_ProtoOrder", [])
    if not isinstance(m_proto_order, list):
        m_proto_order = []

    for position, proto in enumerate(proto_items):
        if not isinstance(proto, dict):
            continue
        proto_type = str(proto.get("$type", ""))
        proto_index_raw = proto.get("m_Index", "")
        proto_index_numeric = scalar_int(proto_index_raw)
        proto_order_value = m_proto_order[position] if position < len(m_proto_order) else ""
        proto_name = proto.get("m_PrefabName", "")
        prefab_ref = proto.get("m_Prefab")
        prefab_resolution = resolve_external_ref(prefab_ref, slot_rows, object_by_ref)

        proto_row = {
            "bundle": bundle_name,
            "storage_path_id": str(path_id),
            "storage_name": str(tree.get("m_Name", "")),
            "proto_position": position,
            "proto_type": proto_type,
            "proto_index": json.dumps(safe_json(proto_index_raw), ensure_ascii=True, separators=(",", ":")),
            "proto_index_numeric": proto_index_numeric,
            "proto_order_value": proto_order_value,
            "prefab_name": proto_name,
            "prefab_external_index": prefab_resolution.get("external_index", ""),
            "prefab_object_name": prefab_resolution.get("target_name", ""),
            "prefab_object_type": prefab_resolution.get("target_type", ""),
            "prefab_bundle": prefab_resolution.get("target_bundle", ""),
            "prefab_cab_key": prefab_resolution.get("cab_key", ""),
            "prefab_path_id": prefab_resolution.get("path_id", ""),
            "prefab_resolution": prefab_resolution.get("resolution", "NO_DIRECT_M_PREFAB"),
            "field_names": ";".join(sorted(k for k in proto.keys() if not k.startswith("$"))),
            "fields_json": json.dumps(safe_json(proto), ensure_ascii=False, separators=(",", ":")),
        }
        proto_rows.append(proto_row)

        for key, field_path, value in walk(proto):
            if isinstance(value, dict) and "$ext" in value:
                resolved = resolve_external_ref(value, slot_rows, object_by_ref)
                external_rows.append({
                    "bundle": bundle_name,
                    "storage_path_id": str(path_id),
                    "storage_name": str(tree.get("m_Name", "")),
                    "proto_position": position,
                    "proto_index": proto_index_numeric,
                    "proto_prefab_name": proto_name,
                    "field_path": field_path,
                    "external_index": resolved.get("external_index", ""),
                    "cab_key": resolved.get("cab_key", ""),
                    "target_path_id": resolved.get("path_id", ""),
                    "target_type": resolved.get("target_type", ""),
                    "target_name": resolved.get("target_name", ""),
                    "target_bundle": resolved.get("target_bundle", ""),
                    "resolution": resolved.get("resolution", ""),
                })
            if CANDIDATE_RE.search(str(key)):
                candidate_rows.append({
                    "bundle": bundle_name,
                    "storage_path_id": str(path_id),
                    "storage_name": str(tree.get("m_Name", "")),
                    "proto_position": position,
                    "proto_index": proto_index_numeric,
                    "prefab_name": proto_name,
                    "field": key,
                    "field_path": field_path,
                    "value": json.dumps(safe_json(value), ensure_ascii=False, separators=(",", ":"))[:12000],
                })

    storage_groups = tree.get("m_VisibilityGroupStorage", {})
    group_rows = []
    if isinstance(storage_groups, dict):
        default_name = str(storage_groups.get("m_DefaultGroupName", "Default"))
        default_indices = storage_groups.get("m_DefaultGroupVegetationIndices", [])
        if isinstance(default_indices, list):
            for order, index_value in enumerate(default_indices):
                group_rows.append({
                    "bundle": bundle_name,
                    "storage_path_id": str(path_id),
                    "storage_name": str(tree.get("m_Name", "")),
                    "group_kind": "DEFAULT",
                    "group_name": default_name,
                    "group_visible": "",
                    "group_order": order,
                    "vegetation_index": index_value,
                    "matched_proto_positions_by_index": ";".join(
                        str(p["proto_position"]) for p in proto_rows
                        if str(p["proto_index_numeric"]) == str(index_value)
                    ),
                    "matched_proto_positions_by_order": ";".join(
                        str(p["proto_position"]) for p in proto_rows
                        if str(p["proto_order_value"]) == str(index_value)
                    ),
                    "matched_prefab_names": ";".join(
                        str(p["prefab_name"]) for p in proto_rows
                        if str(p["proto_index_numeric"]) == str(index_value)
                        or str(p["proto_order_value"]) == str(index_value)
                    ),
                })
        state_groups = storage_groups.get("m_StateGroups", [])
        if isinstance(state_groups, list):
            for group_no, group in enumerate(state_groups):
                if not isinstance(group, dict):
                    continue
                indices = group.get("m_VegetationIndices", [])
                if not isinstance(indices, list):
                    continue
                for order, index_value in enumerate(indices):
                    group_rows.append({
                        "bundle": bundle_name,
                        "storage_path_id": str(path_id),
                        "storage_name": str(tree.get("m_Name", "")),
                        "group_kind": "STATE",
                        "group_name": str(group.get("m_GroupName", "")),
                        "group_visible": group.get("m_IsVisible", ""),
                        "group_order": order,
                        "vegetation_index": index_value,
                        "matched_proto_positions_by_index": ";".join(
                            str(p["proto_position"]) for p in proto_rows
                            if str(p["proto_index_numeric"]) == str(index_value)
                        ),
                        "matched_proto_positions_by_order": ";".join(
                            str(p["proto_position"]) for p in proto_rows
                            if str(p["proto_order_value"]) == str(index_value)
                        ),
                        "matched_prefab_names": ";".join(
                            str(p["prefab_name"]) for p in proto_rows
                            if str(p["proto_index_numeric"]) == str(index_value)
                            or str(p["proto_order_value"]) == str(index_value)
                        ),
                    })

    storage_row = {
        "bundle": bundle_name,
        "path_id": str(path_id),
        "storage_name": str(tree.get("m_Name", "")),
        "serialized_format": serialization.get("SerializedFormat", ""),
        "serialized_bytes": len(payload),
        "referenced_unity_objects": ref_count,
        "proto_type_list_count": len(proto_items),
        "proto_order_count": len(m_proto_order),
        "default_group_count": len(storage_groups.get("m_DefaultGroupVegetationIndices", []))
            if isinstance(storage_groups, dict) and isinstance(storage_groups.get("m_DefaultGroupVegetationIndices", []), list) else 0,
        "state_group_count": len(storage_groups.get("m_StateGroups", []))
            if isinstance(storage_groups, dict) and isinstance(storage_groups.get("m_StateGroups", []), list) else 0,
        "proto_list_type": str(proto_list_node.get("$type", "")) if isinstance(proto_list_node, dict) else "",
    }
    decoded_row = {
        "bundle": bundle_name,
        "path_id": str(path_id),
        "storage_name": str(tree.get("m_Name", "")),
        "serialized_format": serialization.get("SerializedFormat", ""),
        "serialized_bytes": len(payload),
        "referenced_unity_objects": safe_json(refs),
        "proto_order": safe_json(m_proto_order),
        "odin_root": safe_json(root),
    }
    return storage_row, proto_rows, group_rows, external_rows, candidate_rows, decoded_row


def write_csv(path, fields, rows):
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def write_jsonl(path, rows):
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=True, separators=(",", ":")) + "\n")


def main():
    import UnityPy

    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--reference-csv", required=True)
    parser.add_argument("--external-objects-jsonl", required=True)
    args = parser.parse_args()

    version = str(getattr(UnityPy, "__version__", "unknown"))
    if version != UNITYPY_EXPECTED:
        raise SystemExit("UNITYPY_VERSION_MISMATCH=" + version)
    if not self_test():
        raise SystemExit("ODIN_PARSER_SELF_TEST_FAILED")

    root = Path(args.root)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    slot_refs, object_by_ref = load_reference_indexes(
        Path(args.reference_csv), Path(args.external_objects_jsonl)
    )

    bundle_names = [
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

    storages = []
    proto_rows = []
    group_rows = []
    external_rows = []
    candidate_rows = []
    decoded_rows = []
    errors = []
    bundles_done = 0

    print("MODE=ODIN_VEGETATION_PROTO_DECODE", flush=True)
    print("UNITYPY=" + version, flush=True)
    print("ODIN_FORMAT=Sirenix.DataFormat.Binary (SerializedFormat=0)", flush=True)
    print("BUNDLES_REQUESTED=" + str(len(bundle_names)), flush=True)

    for bundle_name in bundle_names:
        path = root / bundle_name
        if not path.is_file():
            errors.append({"bundle": bundle_name, "path_id": "", "error": "BUNDLE_MISSING", "traceback": ""})
            continue
        env = None
        bundle_storage_count = 0
        try:
            env = UnityPy.load(str(path))
            for obj in env.objects:
                if str(getattr(getattr(obj, "type", None), "name", "")) != "MonoBehaviour":
                    continue
                try:
                    raw_tree = obj.read_typetree()
                    if not isinstance(raw_tree, dict):
                        continue
                    script = raw_tree.get("m_Script", {})
                    if not isinstance(script, dict):
                        continue
                    script_path_id = int(script.get("m_PathID", script.get("path_id", 0)))
                    if script_path_id != TARGET_SCRIPT_ID:
                        continue
                    result = extract_storage(env, bundle_name, obj, slot_refs, object_by_ref)
                    storage_row, protos, groups, externals, candidates, decoded = result
                    storages.append(storage_row)
                    proto_rows.extend(protos)
                    group_rows.extend(groups)
                    external_rows.extend(externals)
                    candidate_rows.extend(candidates)
                    decoded_rows.append(decoded)
                    bundle_storage_count += 1
                except Exception as exc:
                    errors.append({
                        "bundle": bundle_name,
                        "path_id": str(getattr(obj, "path_id", "")),
                        "error": repr(exc),
                        "traceback": traceback.format_exc(),
                    })
            bundles_done += 1
            print(
                "BUNDLE_DONE={} STORAGE={} PROTOS_TOTAL={}".format(
                    bundle_name, bundle_storage_count, len(proto_rows)
                ),
                flush=True,
            )
        except Exception as exc:
            errors.append({
                "bundle": bundle_name,
                "path_id": "",
                "error": "BUNDLE_ERROR=" + repr(exc),
                "traceback": traceback.format_exc(),
            })
            print("BUNDLE_ERROR={} {}".format(bundle_name, repr(exc)), flush=True)
        finally:
            try:
                del env
            except Exception:
                pass

    write_csv(out / "01_ODIN_STORAGE_SUMMARY.csv", [
        "bundle", "path_id", "storage_name", "serialized_format", "serialized_bytes",
        "referenced_unity_objects", "proto_type_list_count", "proto_order_count",
        "default_group_count", "state_group_count", "proto_list_type"
    ], storages)
    write_csv(out / "02_VEGETATION_PROTO_TYPES.csv", [
        "bundle", "storage_path_id", "storage_name", "proto_position", "proto_type",
        "proto_index", "proto_index_numeric", "proto_order_value", "prefab_name", "prefab_external_index", "prefab_object_name",
        "prefab_object_type", "prefab_bundle", "prefab_cab_key", "prefab_path_id",
        "prefab_resolution", "field_names", "fields_json"
    ], proto_rows)
    write_csv(out / "03_VEGETATION_GROUP_MEMBERS.csv", [
        "bundle", "storage_path_id", "storage_name", "group_kind", "group_name",
        "group_visible", "group_order", "vegetation_index", "matched_proto_positions_by_index",
        "matched_proto_positions_by_order", "matched_prefab_names"
    ], group_rows)
    write_csv(out / "04_ODIN_EXTERNAL_REFERENCE_LINKS.csv", [
        "bundle", "storage_path_id", "storage_name", "proto_position", "proto_index",
        "proto_prefab_name", "field_path", "external_index", "cab_key",
        "target_path_id", "target_type", "target_name", "target_bundle", "resolution"
    ], external_rows)
    write_csv(out / "05_PROTO_CANDIDATE_FIELDS.csv", [
        "bundle", "storage_path_id", "storage_name", "proto_position", "proto_index",
        "prefab_name", "field", "field_path", "value"
    ], candidate_rows)
    write_jsonl(out / "06_ODIN_DECODED_STORAGE.jsonl", decoded_rows)
    write_csv(out / "07_ODIN_DECODE_ERRORS.csv", [
        "bundle", "path_id", "error", "traceback"
    ], errors)

    proto_fields = Counter(row["field"] for row in candidate_rows)
    resolved_prefabs = sum(1 for row in proto_rows if row.get("prefab_object_name"))
    direct_prefab_links = sum(1 for row in proto_rows if row.get("prefab_external_index") != "")
    matched_group_members = sum(
        1 for row in group_rows
        if row.get("matched_proto_positions_by_index") or row.get("matched_proto_positions_by_order")
    )
    unique_prefabs = sorted(set(
        row.get("prefab_object_name", "") for row in proto_rows if row.get("prefab_object_name")
    ))
    report = [
        "ANIIMO ODIN VEGETATION PROTOTYPE DECODE",
        "UNITYPY=" + version,
        "MODE=READ_ONLY_UAB_ODIN_BINARY_DECODE",
        "GAME_FILES_MODIFIED=FALSE",
        "SERIALIZATION_FORMAT=Sirenix.Serialization.DataFormat.Binary",
        "SERIALIZED_FORMAT_VALUE=0",
        "BUNDLES_REQUESTED=" + str(len(bundle_names)),
        "BUNDLES_PROCESSED=" + str(bundles_done),
        "STORAGE_OBJECTS_DECODED=" + str(len(storages)),
        "VEGETATION_PROTO_TYPES=" + str(len(proto_rows)),
        "PROTO_ROWS_WITH_DIRECT_PREFAB_EXTERNAL_REF=" + str(direct_prefab_links),
        "PROTO_ROWS_WITH_RESOLVED_PREFAB_NAME=" + str(resolved_prefabs),
        "UNIQUE_RESOLVED_PREFABS=" + str(len(unique_prefabs)),
        "GROUP_MEMBER_ROWS=" + str(len(group_rows)),
        "GROUP_MEMBERS_MATCHED_BY_INDEX_OR_ORDER=" + str(matched_group_members),
        "ODIN_EXTERNAL_REFERENCE_ROWS=" + str(len(external_rows)),
        "PROTO_CANDIDATE_FIELD_ROWS=" + str(len(candidate_rows)),
        "ODIN_PARSE_ERRORS=" + str(len(errors)),
        "",
        "PROTO CANDIDATE FIELD FREQUENCIES:",
    ]
    report.extend("{}={}".format(k, v) for k, v in proto_fields.most_common(120))
    report += ["", "RESOLVED PREFAB SAMPLE:"]
    prefab_sample = [
        "{} | {} | proto_index={} | prefab_name={} | resolved_name={}".format(
            row["storage_name"], row["bundle"], row["proto_index"], row["prefab_name"], row["prefab_object_name"]
        )
        for row in proto_rows if row.get("prefab_object_name")
    ]
    report.extend(prefab_sample[:100])
    report += ["", "PARSE ERROR SAMPLE:"]
    report.extend("{} | {} | {}".format(
        row.get("bundle", ""), row.get("path_id", ""), row.get("error", "")
    ) for row in errors[:100])
    report += [
        "",
        "INTERPRETATION:",
        "- Odin bytes are decoded as a bare member sequence (DeserializeUnityObject layout).",
        "- External $ext indexes are joined to SerializationData.ReferencedUnityObjects using the previously verified PPtr inventory.",
        "- Prefab object names are joined against the already published external object dump; no new 14,336-bundle scan is performed.",
        "- Group indexes are matched against the decoded VegetationProtoType.m_Index values; unmatched indexes remain explicit.",
        "- Density-like fields are candidates only; their runtime semantics still require validation.",
    ]
    (out / "00_ODIN_PROTO_REPORT.txt").write_text("\n".join(report) + "\n", encoding="utf-8")

    print("ODIN_DECODE_DONE=" + str(len(storages) > 0 and len(errors) == 0), flush=True)
    print("BUNDLES_PROCESSED=" + str(bundles_done), flush=True)
    print("STORAGE_OBJECTS_DECODED=" + str(len(storages)), flush=True)
    print("VEGETATION_PROTO_TYPES=" + str(len(proto_rows)), flush=True)
    print("PROTO_ROWS_WITH_DIRECT_PREFAB_EXTERNAL_REF=" + str(direct_prefab_links), flush=True)
    print("PROTO_ROWS_WITH_RESOLVED_PREFAB_NAME=" + str(resolved_prefabs), flush=True)
    print("GROUP_MEMBER_ROWS=" + str(len(group_rows)), flush=True)
    print("ODIN_PARSE_ERRORS=" + str(len(errors)), flush=True)
    print("REPORT=" + str(out / "00_ODIN_PROTO_REPORT.txt"), flush=True)

    if len(storages) == 0:
        raise SystemExit("NO_VEGETATION_STORAGE_OBJECTS_DECODED")
    if errors:
        raise SystemExit("ODIN_PARSE_ERRORS=" + str(len(errors)))


if __name__ == "__main__":
    main()
