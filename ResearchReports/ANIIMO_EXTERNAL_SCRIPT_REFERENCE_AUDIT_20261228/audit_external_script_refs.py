import argparse
import csv
import json
import traceback
from collections import Counter, defaultdict
from pathlib import Path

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
TARGET_FIELDS = {
    "m_EnableVegetation", "drawGrass", "drawVegetation",
    "m_GrassCullDistance", "m_TreeCullDistance", "m_ImpostorCullDistance",
    "m_GrassFadeCurve", "m_EnableGrassProxyShadow",
    "m_DefaultGroupVegetationIndices"
}

def walk(value, path="$", depth=0):
    if depth > 18:
        return
    if isinstance(value, dict):
        for key, child in value.items():
            p = path + "." + str(key)
            yield str(key), p, child
            yield from walk(child, p, depth + 1)
    elif isinstance(value, (list, tuple)):
        for i, child in enumerate(value[:1000]):
            yield from walk(child, path + "[" + str(i) + "]", depth + 1)

def script_ref(tree):
    if not isinstance(tree, dict):
        return None
    for key, _path, value in walk(tree):
        if key == "m_Script" and isinstance(value, dict):
            try:
                ref = {
                    "file_id": int(value.get("m_FileID", value.get("file_id", 0))),
                    "path_id": int(value.get("m_PathID", value.get("path_id", 0))),
                }
                return None if ref["file_id"] == 0 and ref["path_id"] == 0 else ref
            except (TypeError, ValueError):
                pass
    return None

def as_hex(value):
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.hex()
    try:
        return bytes(value).hex()
    except Exception:
        return str(value)

def safe_text(value):
    if value is None:
        return ""
    return str(value)

def write_csv(path, fields, rows):
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)

def main():
    import UnityPy
    from UnityPy.classes.PPtr import PPtr

    parser = argparse.ArgumentParser(description="Audit external MonoScript PPtr references in selected Aniimo bundles.")
    parser.add_argument("--root", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    if str(getattr(UnityPy, "__version__", "unknown")) != "1.25.4":
        raise SystemExit("UNITYPY_VERSION_MISMATCH=" + str(getattr(UnityPy, "__version__", "unknown")))

    root = Path(args.root)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    pointer_rows = []
    external_rows = []
    dependency_rows = []
    type_rows = []
    deref_rows = []
    bundle_rows = []
    errors = []
    missing = []

    print("UNITYPY=" + UnityPy.__version__, flush=True)

    for bundle_name in TARGET_BUNDLES:
        path = root / bundle_name
        if not path.is_file():
            missing.append(bundle_name)
            continue

        print("BUNDLE_START=" + bundle_name, flush=True)
        env = None
        try:
            env = UnityPy.load(str(path))
            objects = list(env.objects)
            type_counts = Counter(
                str(getattr(getattr(o, "type", None), "name", getattr(o, "type", "UNKNOWN")))
                for o in objects
            )

            # Record serialized-file external tables once per actual SerializedFile.
            seen_sf = set()
            for obj in objects:
                sf = getattr(obj, "assets_file", None)
                if sf is None or id(sf) in seen_sf:
                    continue
                seen_sf.add(id(sf))
                for file_id, ext in enumerate(getattr(sf, "externals", []), start=1):
                    external_rows.append({
                        "bundle": bundle_name,
                        "serialized_file": safe_text(getattr(sf, "name", "")),
                        "file_id": file_id,
                        "path": safe_text(getattr(ext, "path", "")),
                        "guid": as_hex(getattr(ext, "guid", None)),
                        "external_type": safe_text(getattr(ext, "type", "")),
                    })

            # AssetBundle-level dependency names.
            for obj in objects:
                typ = str(getattr(getattr(obj, "type", None), "name", getattr(obj, "type", "UNKNOWN")))
                if typ != "AssetBundle":
                    continue
                try:
                    tree = obj.read_typetree()
                    deps = tree.get("m_Dependencies", []) if isinstance(tree, dict) else []
                    for dep in deps or []:
                        dependency_rows.append({"bundle": bundle_name, "dependency": safe_text(dep)})
                except Exception as exc:
                    errors.append({"bundle": bundle_name, "stage": "ASSETBUNDLE_DEPENDENCIES",
                                   "path_id": getattr(obj, "path_id", ""), "error": repr(exc),
                                   "traceback": traceback.format_exc()})

            target_objects = 0
            script_refs = 0
            bundle_sf = {}
            for obj in objects:
                typ = str(getattr(getattr(obj, "type", None), "name", getattr(obj, "type", "UNKNOWN")))
                if typ not in ("MonoBehaviour", "ScriptableObject"):
                    continue
                try:
                    tree = obj.read_typetree()
                except Exception as exc:
                    errors.append({"bundle": bundle_name, "stage": "READ_TYPETREE",
                                   "path_id": getattr(obj, "path_id", ""), "error": repr(exc),
                                   "traceback": traceback.format_exc()})
                    continue

                found = [(key, field_path, value) for key, field_path, value in walk(tree)
                         if key in TARGET_FIELDS]
                if not found:
                    continue
                target_objects += 1

                ref = script_ref(tree)
                sf = getattr(obj, "assets_file", None)
                sf_name = safe_text(getattr(sf, "name", "")) if sf is not None else ""
                serialized_type = getattr(obj, "serialized_type", None)
                script_guid = as_hex(getattr(serialized_type, "script_id", None))
                type_hash = as_hex(getattr(serialized_type, "old_type_hash", None))
                if script_guid or type_hash:
                    type_rows.append({
                        "bundle": bundle_name,
                        "path_id": getattr(obj, "path_id", ""),
                        "class_id": getattr(obj, "class_id", ""),
                        "script_id_guid": script_guid,
                        "old_type_hash": type_hash,
                        "script_type_index": getattr(serialized_type, "script_type_index", ""),
                        "target_fields": ";".join(k for k, _, _ in found),
                    })

                external_path = ""
                external_guid = ""
                external_type = ""
                deref_status = "NO_SCRIPT_POINTER"
                deref_error = ""
                resolved_type = ""
                resolved_name = ""
                resolved_class = ""
                resolved_namespace = ""
                resolved_assembly = ""

                if ref:
                    script_refs += 1
                    fid = ref["file_id"]
                    pid = ref["path_id"]
                    if fid == 0:
                        deref_status = "SAME_FILE_POINTER"
                    elif sf is not None and 0 < fid <= len(getattr(sf, "externals", [])):
                        ext = sf.externals[fid - 1]
                        external_path = safe_text(getattr(ext, "path", ""))
                        external_guid = as_hex(getattr(ext, "guid", None))
                        external_type = safe_text(getattr(ext, "type", ""))
                        deref_status = "EXTERNAL_POINTER"
                    elif fid != 0:
                        deref_status = "EXTERNAL_FILE_ID_OUT_OF_RANGE"

                    # Use UnityPy's native PPtr resolver; this follows the
                    # 1-based external table and attempts to load the matching CAB.
                    try:
                        ptr = PPtr(m_FileID=fid, m_PathID=pid, assetsfile=sf)
                        target = ptr.deref()
                        resolved_type = str(getattr(getattr(target, "type", None), "name",
                                                    getattr(target, "type", "UNKNOWN")))
                        ttree = target.read_typetree()
                        if isinstance(ttree, dict):
                            resolved_name = safe_text(ttree.get("m_Name", ""))
                            resolved_class = safe_text(ttree.get("m_ClassName", ""))
                            resolved_namespace = safe_text(ttree.get("m_Namespace", ""))
                            resolved_assembly = safe_text(ttree.get("m_AssemblyName", ""))
                        deref_status = "DEREF_OK"
                    except Exception as exc:
                        deref_error = repr(exc)
                        if deref_status in ("EXTERNAL_POINTER", "SAME_FILE_POINTER"):
                            deref_status = "DEREF_FAILED"

                obj_name = safe_text(tree.get("m_Name", "")) if isinstance(tree, dict) else ""
                for field, field_path, value in found:
                    pointer_rows.append({
                        "bundle": bundle_name,
                        "serialized_file": sf_name,
                        "path_id": getattr(obj, "path_id", ""),
                        "object_name": obj_name,
                        "class_id": getattr(obj, "class_id", ""),
                        "script_file_id": (ref or {}).get("file_id", ""),
                        "script_path_id": (ref or {}).get("path_id", ""),
                        "external_path": external_path,
                        "external_guid": external_guid,
                        "external_type": external_type,
                        "serialized_type_script_id": script_guid,
                        "serialized_type_hash": type_hash,
                        "field": field,
                        "field_path": field_path,
                        "value": json.dumps(value, ensure_ascii=False, default=str)[:3000],
                        "deref_status": deref_status,
                    })
                if ref:
                    deref_rows.append({
                        "bundle": bundle_name,
                        "path_id": getattr(obj, "path_id", ""),
                        "script_file_id": ref["file_id"],
                        "script_path_id": ref["path_id"],
                        "external_path": external_path,
                        "deref_status": deref_status,
                        "resolved_type": resolved_type,
                        "resolved_name": resolved_name,
                        "resolved_class": resolved_class,
                        "resolved_namespace": resolved_namespace,
                        "resolved_assembly": resolved_assembly,
                        "error": deref_error,
                    })

            # Keep useful environment/CAB names to aid mapping.
            cab_keys = sorted(safe_text(k) for k in getattr(env, "cabs", {}).keys())
            bundle_rows.append({
                "bundle": bundle_name,
                "objects": len(objects),
                "target_objects": target_objects,
                "script_pointers": script_refs,
                "serialized_files": len(seen_sf),
                "external_refs": sum(1 for r in external_rows if r["bundle"] == bundle_name),
                "cab_count": len(cab_keys),
                "cab_keys": ";".join(cab_keys[:40]),
                "types": json.dumps(type_counts, sort_keys=True),
            })
            print("BUNDLE_DONE={} OBJECTS={} TARGET_OBJECTS={} SCRIPT_POINTERS={} EXTERNAL_REFS={}".format(
                bundle_name, len(objects), target_objects, script_refs,
                sum(1 for r in external_rows if r["bundle"] == bundle_name)
            ), flush=True)
        except Exception as exc:
            errors.append({"bundle": bundle_name, "stage": "BUNDLE", "path_id": "",
                           "error": repr(exc), "traceback": traceback.format_exc()})
            print("BUNDLE_ERROR={} ERROR={}".format(bundle_name, repr(exc)), flush=True)
        finally:
            try:
                del env
            except Exception:
                pass

    write_csv(out / "01_SCRIPT_POINTERS.csv",
              ["bundle","serialized_file","path_id","object_name","class_id","script_file_id",
               "script_path_id","external_path","external_guid","external_type",
               "serialized_type_script_id","serialized_type_hash","field","field_path","value","deref_status"],
              pointer_rows)
    write_csv(out / "02_EXTERNAL_REFERENCE_TABLE.csv",
              ["bundle","serialized_file","file_id","path","guid","external_type"], external_rows)
    write_csv(out / "03_ASSETBUNDLE_DEPENDENCIES.csv", ["bundle","dependency"], dependency_rows)
    write_csv(out / "04_SERIALIZED_TYPE_IDENTIFIERS.csv",
              ["bundle","path_id","class_id","script_id_guid","old_type_hash","script_type_index","target_fields"],
              type_rows)
    write_csv(out / "05_DEREFERENCE_ATTEMPTS.csv",
              ["bundle","path_id","script_file_id","script_path_id","external_path","deref_status",
               "resolved_type","resolved_name","resolved_class","resolved_namespace","resolved_assembly","error"],
              deref_rows)
    write_csv(out / "06_BUNDLE_SUMMARY.csv",
              ["bundle","objects","target_objects","script_pointers","serialized_files","external_refs","cab_count","cab_keys","types"],
              bundle_rows)
    write_csv(out / "07_ERRORS.csv", ["bundle","stage","path_id","error","traceback"], errors)

    field_counts = Counter(r["field"] for r in pointer_rows)
    file_ref_counts = Counter((r["script_file_id"], r["external_path"]) for r in pointer_rows
                              if r["script_file_id"] not in ("", 0, "0"))
    status_counts = Counter(r["deref_status"] for r in deref_rows)
    report = [
        "ANIIMO EXTERNAL MONOSCRIPT REFERENCE AUDIT",
        "UNITYPY=" + UnityPy.__version__,
        "BUNDLES_REQUESTED=" + str(len(TARGET_BUNDLES)),
        "BUNDLES_PROCESSED=" + str(len(bundle_rows)),
        "BUNDLES_MISSING=" + str(len(missing)),
        "BUNDLE_ERRORS=" + str(sum(1 for e in errors if e["stage"] == "BUNDLE")),
        "TARGET_FIELD_ROWS=" + str(len(pointer_rows)),
        "TARGET_OBJECTS=" + str(len(set((r["bundle"], r["path_id"]) for r in pointer_rows))),
        "SCRIPT_POINTER_ROWS=" + str(len(deref_rows)),
        "EXTERNAL_TABLE_ROWS=" + str(len(external_rows)),
        "DEPENDENCY_ROWS=" + str(len(dependency_rows)),
        "SERIALIZED_TYPE_ID_ROWS=" + str(len(type_rows)),
        "",
        "FIELD_COUNTS:"
    ]
    report.extend(k + "=" + str(v) for k, v in field_counts.most_common())
    report += ["", "DEREFERENCE_STATUS_COUNTS:"]
    report.extend(k + "=" + str(v) for k, v in status_counts.most_common())
    report += ["", "SCRIPT_EXTERNAL_POINTERS:"]
    report.extend("file_id={} external_path={} rows={}".format(k[0], k[1], v)
                  for k, v in file_ref_counts.most_common(100))
    report += ["", "MISSING_BUNDLES:"] + missing
    report += ["", "ERRORS:"] + [
        "{} {} {} {}".format(e["bundle"], e["stage"], e["path_id"], e["error"])
        for e in errors[:100]
    ]
    (out / "00_REPORT.txt").write_text("\n".join(report) + "\n", encoding="utf-8")

    print("AUDIT_COMPLETE=" + str(len(bundle_rows) > 0 and not any(e["stage"] == "BUNDLE" for e in errors)), flush=True)
    print("BUNDLES_PROCESSED=" + str(len(bundle_rows)), flush=True)
    print("BUNDLES_MISSING=" + str(len(missing)), flush=True)
    print("BUNDLE_ERRORS=" + str(sum(1 for e in errors if e["stage"] == "BUNDLE")), flush=True)
    print("TARGET_FIELD_ROWS=" + str(len(pointer_rows)), flush=True)
    print("SCRIPT_POINTER_ROWS=" + str(len(deref_rows)), flush=True)
    print("DEREFERENCE_OK=" + str(status_counts.get("DEREF_OK", 0)), flush=True)
    print("REPORT=" + str(out / "00_REPORT.txt"), flush=True)

    if missing:
        raise SystemExit("TARGET_BUNDLES_MISSING=" + str(len(missing)))
    if sum(1 for e in errors if e["stage"] == "BUNDLE"):
        raise SystemExit("BUNDLE_ERRORS=" + str(sum(1 for e in errors if e["stage"] == "BUNDLE")))
    if len(pointer_rows) < 100:
        raise SystemExit("EXPECTED_TARGET_ROWS_NOT_FOUND=" + str(len(pointer_rows)))

if __name__ == "__main__":
    main()
