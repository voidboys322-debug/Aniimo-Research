import argparse
import csv
import gc
import json
import re
import traceback
from collections import Counter, defaultdict
from pathlib import Path

UNITYPY_EXPECTED = "1.25.4"
TARGET_SCRIPT_ID = -5512893279437466124
TARGET_CLASS = "VegetationStorageAsset"
TARGET_NAMESPACE = "XRender.Modules.Vegetation"
TARGET_ASSEMBLY = "FunPlus.WorldX.XRender.Runtime"

TARGET_BUNDLES = [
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

CANDIDATE_RE = re.compile(
    r"vegetation|foliage|grass|plant|tree|spawn|distribution|prototype|instance|density|group|detail|chunk|voxel",
    re.IGNORECASE,
)
MAX_DEPTH = 28
MAX_LIST_ITEMS = 20000
MAX_FIELD_TEXT = 6000
MAX_CANDIDATE_ROWS = 20000


def type_name(obj):
    return str(getattr(getattr(obj, "type", None), "name", getattr(obj, "type", "UNKNOWN")))


def norm(value, depth=0):
    if depth > MAX_DEPTH:
        return "<MAX_DEPTH>"
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        if ("m_FileID" in value and "m_PathID" in value):
            try:
                return {
                    "m_FileID": int(value.get("m_FileID", 0)),
                    "m_PathID": int(value.get("m_PathID", 0)),
                }
            except Exception:
                pass
        return {str(k): norm(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        out = [norm(v, depth + 1) for v in value[:MAX_LIST_ITEMS]]
        if len(value) > MAX_LIST_ITEMS:
            out.append({"__truncated_items__": len(value) - MAX_LIST_ITEMS})
        return out
    if hasattr(value, "m_PathID"):
        return {
            "m_FileID": int(getattr(value, "m_FileID", 0)),
            "m_PathID": int(getattr(value, "m_PathID", 0)),
        }
    return str(value)[:1000]


def iter_nodes(value, path="$", depth=0):
    if depth > MAX_DEPTH:
        return
    if isinstance(value, dict):
        for key, child in value.items():
            child_path = path + "." + str(key)
            yield str(key), child_path, child
            yield from iter_nodes(child, child_path, depth + 1)
    elif isinstance(value, (list, tuple)):
        for index, child in enumerate(value[:MAX_LIST_ITEMS]):
            yield "[{}]".format(index), path + "[{}]".format(index), child
        if len(value) > MAX_LIST_ITEMS:
            yield "__truncated_items__", path + ".__truncated_items__", len(value) - MAX_LIST_ITEMS


def get_script_ref(tree):
    if not isinstance(tree, dict):
        return None
    direct = tree.get("m_Script")
    if isinstance(direct, dict):
        try:
            return {
                "file_id": int(direct.get("m_FileID", direct.get("file_id", 0))),
                "path_id": int(direct.get("m_PathID", direct.get("path_id", 0))),
            }
        except Exception:
            pass
    for key, _path, value in iter_nodes(tree):
        if key == "m_Script" and isinstance(value, dict):
            try:
                return {
                    "file_id": int(value.get("m_FileID", value.get("file_id", 0))),
                    "path_id": int(value.get("m_PathID", value.get("path_id", 0))),
                }
            except Exception:
                continue
    return None


def get_external_map(obj):
    result = {}
    assets_file = getattr(obj, "assets_file", None)
    externals = getattr(assets_file, "externals", None)
    if externals is None:
        file_obj = getattr(assets_file, "file", None)
        externals = getattr(file_obj, "externals", None)
    try:
        for index, ext in enumerate(externals or [], start=1):
            result[index] = {
                "path": str(getattr(ext, "path", getattr(ext, "name", ""))),
                "guid": str(getattr(ext, "guid", "")),
                "type": str(getattr(ext, "type", "")),
            }
    except Exception:
        pass
    return result


def value_summary(value):
    if isinstance(value, dict):
        return json.dumps(norm(value), ensure_ascii=False, separators=(",", ":"))[:MAX_FIELD_TEXT]
    if isinstance(value, (list, tuple)):
        brief = norm(value[:64])
        payload = {
            "kind": "array",
            "count": len(value),
            "sample": brief,
        }
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))[:MAX_FIELD_TEXT]
    return json.dumps(norm(value), ensure_ascii=False, separators=(",", ":"))[:MAX_FIELD_TEXT]


def write_csv(path, fields, rows):
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def write_jsonl(path, rows):
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")


def find_named_values(tree, target_key):
    found = []
    for key, field_path, value in iter_nodes(tree):
        if key == target_key:
            found.append((field_path, value))
    return found


def extract_pptrs(tree, bundle_name, object_path_id, external_map, local_by_id):
    rows = []
    for key, field_path, value in iter_nodes(tree):
        if not isinstance(value, dict):
            continue
        if "m_FileID" not in value or "m_PathID" not in value:
            continue
        try:
            file_id = int(value.get("m_FileID", 0))
            path_id = int(value.get("m_PathID", 0))
        except Exception:
            continue
        if not file_id and not path_id:
            continue
        external = external_map.get(file_id, {}) if file_id else {}
        local_obj = local_by_id.get(path_id) if file_id == 0 else None
        local_name = ""
        local_type = ""
        if local_obj is not None:
            local_type = type_name(local_obj)
            try:
                target_tree = local_obj.read_typetree()
                if isinstance(target_tree, dict):
                    local_name = str(target_tree.get("m_Name", target_tree.get("name", "")))
            except Exception:
                pass
        rows.append({
            "bundle": bundle_name,
            "owner_path_id": object_path_id,
            "field_path": field_path,
            "file_id": file_id,
            "path_id": path_id,
            "external_path": external.get("path", ""),
            "external_guid": external.get("guid", ""),
            "local_target_type": local_type,
            "local_target_name": local_name,
        })
    return rows


def self_test():
    sample = {
        "m_Script": {"m_FileID": 1, "m_PathID": TARGET_SCRIPT_ID},
        "m_VisibilityGroupStorage": {"m_DefaultGroupVegetationIndices": [1, 4, 9]},
    }
    assert get_script_ref(sample) == {"file_id": 1, "path_id": TARGET_SCRIPT_ID}
    vals = find_named_values(sample, "m_DefaultGroupVegetationIndices")
    assert len(vals) == 1 and vals[0][1] == [1, 4, 9]
    assert norm({"m_FileID": 2, "m_PathID": 7}) == {"m_FileID": 2, "m_PathID": 7}
    return True


def main():
    import UnityPy

    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    version = str(getattr(UnityPy, "__version__", "unknown"))
    if version != UNITYPY_EXPECTED:
        raise SystemExit("UNITYPY_VERSION_MISMATCH=" + version)
    if not self_test():
        raise SystemExit("SELF_TEST_FAILED")

    root = Path(args.root)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    storage_objects = []
    storage_jsonl = []
    storage_fields = []
    storage_refs = []
    candidate_objects = []
    bundle_rows = []
    errors = []
    field_counts = Counter()
    candidate_field_counts = Counter()
    group_index_lengths = []
    storage_by_bundle = Counter()
    empty_group_lists = 0
    external_script_ids = Counter()

    print("MODE=VEGETATION_STORAGE_DEEP_DIVE", flush=True)
    print("UNITYPY=" + version, flush=True)
    print("TARGET_SCRIPT_ID=" + str(TARGET_SCRIPT_ID), flush=True)
    print("BUNDLES_REQUESTED=" + str(len(TARGET_BUNDLES)), flush=True)

    for bundle_index, bundle_name in enumerate(TARGET_BUNDLES):
        bundle_path = root / bundle_name
        if not bundle_path.is_file():
            errors.append({"bundle": bundle_name, "error": "BUNDLE_MISSING"})
            continue
        env = None
        object_count = 0
        behaviour_count = 0
        storage_count = 0
        candidate_count = 0
        bundle_field_counts = Counter()
        try:
            print("BUNDLE_START={}".format(bundle_name), flush=True)
            env = UnityPy.load(str(bundle_path))
            objects = list(env.objects)
            object_count = len(objects)
            local_by_id = {}
            for obj in objects:
                try:
                    local_by_id[int(getattr(obj, "path_id", 0))] = obj
                except Exception:
                    pass

            for obj in objects:
                typ = type_name(obj)
                if typ not in ("MonoBehaviour", "ScriptableObject"):
                    continue
                behaviour_count += 1
                path_id = int(getattr(obj, "path_id", 0))
                try:
                    tree = obj.read_typetree()
                    if not isinstance(tree, dict):
                        continue
                except Exception as exc:
                    errors.append({
                        "bundle": bundle_name,
                        "path_id": path_id,
                        "type": typ,
                        "error": repr(exc),
                        "traceback": traceback.format_exc(),
                    })
                    continue

                script_ref = get_script_ref(tree)
                script_id = script_ref.get("path_id", 0) if script_ref else 0
                script_file_id = script_ref.get("file_id", 0) if script_ref else 0
                object_name = str(tree.get("m_Name", tree.get("name", "")))
                external_map = get_external_map(obj)

                if script_ref and script_id:
                    external_script_ids[str(script_id)] += 1

                if script_id == TARGET_SCRIPT_ID:
                    storage_count += 1
                    storage_by_bundle[bundle_name] += 1
                    group_fields = find_named_values(tree, "m_DefaultGroupVegetationIndices")
                    group_value = group_fields[0][1] if group_fields else []
                    group_count = len(group_value) if isinstance(group_value, (list, tuple)) else 0
                    if group_count == 0:
                        empty_group_lists += 1
                    group_index_lengths.append(group_count)
                    vis_fields = find_named_values(tree, "m_VisibilityGroupStorage")
                    vis_value = vis_fields[0][1] if vis_fields else {}
                    vis_keys = sorted(str(k) for k in vis_value.keys()) if isinstance(vis_value, dict) else []

                    row = {
                        "bundle": bundle_name,
                        "path_id": path_id,
                        "object_type": typ,
                        "object_name": object_name,
                        "script_file_id": script_file_id,
                        "script_path_id": script_id,
                        "visibility_group_keys": ";".join(vis_keys),
                        "default_group_index_count": group_count,
                        "default_group_indices": json.dumps(norm(group_value), ensure_ascii=False, separators=(",", ":")),
                        "top_level_fields": ";".join(sorted(str(k) for k in tree.keys())),
                    }
                    storage_objects.append(row)
                    storage_jsonl.append({
                        "bundle": bundle_name,
                        "path_id": path_id,
                        "object_type": typ,
                        "object_name": object_name,
                        "script_ref": script_ref,
                        "tree": norm(tree),
                    })

                    for key, field_path, value in iter_nodes(tree):
                        field_counts[key] += 1
                        storage_fields.append({
                            "bundle": bundle_name,
                            "path_id": path_id,
                            "object_name": object_name,
                            "field": key,
                            "field_path": field_path,
                            "value_type": type(value).__name__,
                            "array_count": len(value) if isinstance(value, (list, tuple)) else "",
                            "value": value_summary(value),
                        })

                    storage_refs.extend(extract_pptrs(
                        tree, bundle_name, path_id, external_map, local_by_id
                    ))

                matched_paths = []
                for key, field_path, value in iter_nodes(tree):
                    if CANDIDATE_RE.search(str(key)):
                        matched_paths.append(field_path)
                        candidate_field_counts[str(key)] += 1
                if CANDIDATE_RE.search(object_name):
                    matched_paths.append("$.m_Name")
                if matched_paths and len(candidate_objects) < MAX_CANDIDATE_ROWS:
                    candidate_count += 1
                    candidate_objects.append({
                        "bundle": bundle_name,
                        "path_id": path_id,
                        "object_type": typ,
                        "object_name": object_name,
                        "script_file_id": script_file_id,
                        "script_path_id": script_id,
                        "matched_field_count": len(matched_paths),
                        "matched_field_paths": ";".join(matched_paths[:120]),
                    })

            bundle_rows.append({
                "bundle": bundle_name,
                "objects": object_count,
                "mono_behaviours_and_scriptable_objects": behaviour_count,
                "vegetation_storage_assets": storage_count,
                "candidate_objects": candidate_count,
                "bundle_errors": 0,
            })
            print(
                "BUNDLE_DONE={} OBJECTS={} BEHAVIOURS={} STORAGE={} CANDIDATES={}".format(
                    bundle_name, object_count, behaviour_count, storage_count, candidate_count
                ),
                flush=True,
            )
        except Exception as exc:
            errors.append({
                "bundle": bundle_name,
                "path_id": "",
                "type": "BUNDLE",
                "error": repr(exc),
                "traceback": traceback.format_exc(),
            })
            bundle_rows.append({
                "bundle": bundle_name,
                "objects": object_count,
                "mono_behaviours_and_scriptable_objects": behaviour_count,
                "vegetation_storage_assets": storage_count,
                "candidate_objects": candidate_count,
                "bundle_errors": 1,
            })
            print("BUNDLE_ERROR={} ERROR={}".format(bundle_name, repr(exc)), flush=True)
        finally:
            try:
                del env
            except Exception:
                pass
            gc.collect()

    write_csv(out / "01_STORAGE_OBJECTS.csv", [
        "bundle", "path_id", "object_type", "object_name", "script_file_id",
        "script_path_id", "visibility_group_keys", "default_group_index_count",
        "default_group_indices", "top_level_fields"
    ], storage_objects)
    write_jsonl(out / "02_STORAGE_OBJECTS_FULL.jsonl", storage_jsonl)
    write_csv(out / "03_STORAGE_FIELDS.csv", [
        "bundle", "path_id", "object_name", "field", "field_path",
        "value_type", "array_count", "value"
    ], storage_fields)
    write_csv(out / "04_STORAGE_PPTR_REFERENCES.csv", [
        "bundle", "owner_path_id", "field_path", "file_id", "path_id",
        "external_path", "external_guid", "local_target_type", "local_target_name"
    ], storage_refs)
    write_csv(out / "05_VEGETATION_CANDIDATE_OBJECTS.csv", [
        "bundle", "path_id", "object_type", "object_name", "script_file_id",
        "script_path_id", "matched_field_count", "matched_field_paths"
    ], candidate_objects)
    write_csv(out / "06_BUNDLE_SUMMARY.csv", [
        "bundle", "objects", "mono_behaviours_and_scriptable_objects",
        "vegetation_storage_assets", "candidate_objects", "bundle_errors"
    ], bundle_rows)
    write_csv(out / "07_PARSE_ERRORS.csv", [
        "bundle", "path_id", "type", "error", "traceback"
    ], errors)

    report = [
        "ANIIMO VEGETATION STORAGE DEEP DIVE",
        "UNITYPY=" + version,
        "MODE=READ_ONLY_UAB_INSPECTION",
        "GAME_FILES_MODIFIED=FALSE",
        "TARGET_CLASS=" + TARGET_CLASS,
        "TARGET_NAMESPACE=" + TARGET_NAMESPACE,
        "TARGET_ASSEMBLY=" + TARGET_ASSEMBLY,
        "TARGET_MONOSCRIPT_PATH_ID=" + str(TARGET_SCRIPT_ID),
        "BUNDLES_REQUESTED=" + str(len(TARGET_BUNDLES)),
        "BUNDLES_PROCESSED=" + str(len(bundle_rows)),
        "TOTAL_OBJECTS=" + str(sum(int(r["objects"]) for r in bundle_rows)),
        "BEHAVIOUR_AND_SCRIPTABLE_OBJECTS_READ=" + str(sum(int(r["mono_behaviours_and_scriptable_objects"]) for r in bundle_rows)),
        "VEGETATION_STORAGE_ASSETS_FOUND=" + str(len(storage_objects)),
        "CANDIDATE_OBJECTS_FOUND=" + str(len(candidate_objects)),
        "STORAGE_FIELD_ROWS=" + str(len(storage_fields)),
        "STORAGE_PPTR_ROWS=" + str(len(storage_refs)),
        "PARSE_ERRORS=" + str(len(errors)),
        "EMPTY_DEFAULT_GROUP_LISTS=" + str(empty_group_lists),
        "DEFAULT_GROUP_INDEX_COUNTS=" + ",".join(str(x) for x in sorted(group_index_lengths)),
        "DEFAULT_GROUP_INDEX_TOTAL=" + str(sum(group_index_lengths)),
        "MAX_DEFAULT_GROUP_INDEX_COUNT=" + str(max(group_index_lengths) if group_index_lengths else 0),
        "",
        "STORAGE OBJECTS BY BUNDLE:",
    ]
    report.extend("{}={}".format(k, v) for k, v in sorted(storage_by_bundle.items()))
    report += ["", "STORAGE FIELD FREQUENCIES:"]
    report.extend("{}={}".format(k, v) for k, v in field_counts.most_common(120))
    report += ["", "VEGETATION CANDIDATE FIELD FREQUENCIES:"]
    report.extend("{}={}".format(k, v) for k, v in candidate_field_counts.most_common(120))
    report += ["", "KNOWN IL2CPP STRING-POOL LEADS FROM V25 (REFERENCE ONLY):"]
    report += [
        '0x70816C0 "vegetationDensityScale={0:F3}" (V25: CODE_REFS=0)',
        '0x70816D0 "XRenderVegetationDensity" (V25: CODE_REFS=0)',
        '0x7001AB8 "SetVegetationShow" (V25: CODE_REFS=0)',
        '0x7003EC8 "SetVegetationStorageLodDistance" (V25: CODE_REFS=0)',
        '0x7003F20 "GetVegetationStorageLodDistance" (V25: CODE_REFS=0)',
        '0x7009860 "DensityMap" (V25: CODE_REFS=0)',
        '0x7009900 "DensityChunkTask: Invalid instance count..." (V25: CODE_REFS=0)',
        '0x7009A00 "DensityChunkTask: Storage Ref count is 0..." (V25: CODE_REFS=0)',
        '0x700D1E8 "DensityChunk_{0}_{1}.asset" (V25: CODE_REFS=0)',
        '0x700D1F8 "VegetationData" (V25: CODE_REFS=0)',
        '0x7006FC8 "Vegetation Instance Data Grow..." (V25: CODE_REFS=0)',
        "",
        "INTERPRETATION:",
        "- m_DefaultGroupVegetationIndices are group indexes, not direct density values.",
        "- CullDistance and fade fields affect visibility/LOD; they are not proven density controls.",
        "- V25 string-pool entries have zero direct code references in that report; do not treat names as proven callable controls.",
        "- The most useful evidence in this run is the complete serialized storage tree, its PPtrs, and nearby candidate data objects.",
        "",
        "ERROR SAMPLE:",
    ]
    report.extend("{} | path_id={} | {} | {}".format(
        e.get("bundle", ""), e.get("path_id", ""), e.get("type", ""), e.get("error", "")
    ) for e in errors[:100])
    (out / "00_REPORT.txt").write_text("\n".join(report) + "\n", encoding="utf-8")

    print("VEGETATION_STORAGE_DEEP_DIVE_DONE=" + str(len(errors) == 0 and len(storage_objects) > 0), flush=True)
    print("BUNDLES_PROCESSED=" + str(len(bundle_rows)), flush=True)
    print("VEGETATION_STORAGE_ASSETS_FOUND=" + str(len(storage_objects)), flush=True)
    print("STORAGE_FIELD_ROWS=" + str(len(storage_fields)), flush=True)
    print("STORAGE_PPTR_ROWS=" + str(len(storage_refs)), flush=True)
    print("CANDIDATE_OBJECTS_FOUND=" + str(len(candidate_objects)), flush=True)
    print("PARSE_ERRORS=" + str(len(errors)), flush=True)
    print("REPORT=" + str(out / "00_REPORT.txt"), flush=True)

    if len(bundle_rows) != len(TARGET_BUNDLES):
        raise SystemExit("BUNDLE_COVERAGE_MISMATCH")
    if errors:
        raise SystemExit("PARSE_ERRORS=" + str(len(errors)))
    if len(storage_objects) < 10:
        raise SystemExit("EXPECTED_VEGETATION_STORAGE_ASSETS_NOT_FOUND=" + str(len(storage_objects)))


if __name__ == "__main__":
    main()
