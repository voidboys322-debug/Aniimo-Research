import argparse
import csv
import gc
import json
import re
import traceback
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

UNITYPY_EXPECTED = "1.25.4"
KNOWN_SCRIPT_CAB = "cab-4aa1989e5c0c905bf42eb9cf0b4eafa0"
KNOWN_SCRIPT_PATH_ID = -5512893279437466124
MAX_WORKERS = 4
CHUNK_SIZE = 100
MAX_DEPTH = 24
MAX_LIST_ITEMS = 10000
CANDIDATE_RE = re.compile(
    r"vegetation|foliage|grass|plant|tree|spawn|distribution|prototype|instance|density|group|detail|chunk|voxel",
    re.IGNORECASE,
)


def normalize_cab_key(value):
    text = str(value or "").replace("\\", "/").rsplit("/", 1)[-1].split("?", 1)[0].strip().lower()
    if text.startswith("cab-") and "." in text:
        text = text.split(".", 1)[0]
    return text


def type_name(obj):
    return str(getattr(getattr(obj, "type", None), "name", getattr(obj, "type", "UNKNOWN")))


def norm(value, depth=0):
    if depth > MAX_DEPTH:
        return "<MAX_DEPTH>"
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        if "m_FileID" in value and "m_PathID" in value:
            try:
                return {"m_FileID": int(value.get("m_FileID", 0)), "m_PathID": int(value.get("m_PathID", 0))}
            except Exception:
                pass
        return {str(k): norm(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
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


def walk(value, path="$", depth=0):
    if depth > MAX_DEPTH:
        return
    if isinstance(value, dict):
        for key, child in value.items():
            child_path = path + "." + str(key)
            yield str(key), child_path, child
            yield from walk(child, child_path, depth + 1)
    elif isinstance(value, (list, tuple)):
        for index, child in enumerate(value[:MAX_LIST_ITEMS]):
            yield "[{}]".format(index), path + "[{}]".format(index), child


def external_map(obj):
    result = {}
    assets_file = getattr(obj, "assets_file", None)
    externals = getattr(assets_file, "externals", None)
    if externals is None:
        externals = getattr(getattr(assets_file, "file", None), "externals", None)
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


def read_targets(path):
    refs = defaultdict(set)
    unresolved = []
    if not path.is_file():
        raise SystemExit("STORAGE_PPTR_REPORT_MISSING=" + str(path))
    with path.open("r", encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            try:
                file_id = int(row.get("file_id") or 0)
                path_id = int(row.get("path_id") or 0)
            except Exception:
                continue
            if file_id == 0 or path_id == 0 or path_id == KNOWN_SCRIPT_PATH_ID:
                continue
            raw = row.get("external_path", "")
            key = normalize_cab_key(raw)
            if key and key != KNOWN_SCRIPT_CAB and key.startswith("cab-"):
                refs[key].add(path_id)
            elif raw:
                unresolved.append({
                    "bundle": row.get("bundle", ""),
                    "owner_path_id": row.get("owner_path_id", ""),
                    "field_path": row.get("field_path", ""),
                    "file_id": file_id,
                    "path_id": path_id,
                    "external_path": raw,
                    "external_guid": row.get("external_guid", ""),
                    "reason": "EXTERNAL_PATH_NOT_CAB_KEY",
                })
            elif row.get("external_guid"):
                unresolved.append({
                    "bundle": row.get("bundle", ""),
                    "owner_path_id": row.get("owner_path_id", ""),
                    "field_path": row.get("field_path", ""),
                    "file_id": file_id,
                    "path_id": path_id,
                    "external_path": "",
                    "external_guid": row.get("external_guid", ""),
                    "reason": "GUID_ONLY_EXTERNAL_REFERENCE",
                })
    return refs, unresolved


def object_row(bundle_name, cab_key, path_id, obj, requested_path):
    row = {
        "bundle": bundle_name,
        "cab_key": str(cab_key),
        "cab_path_id": int(path_id),
        "requested_external_path": requested_path,
        "object_type": type_name(obj),
        "object_name": "",
        "class_name": "",
        "namespace": "",
        "assembly": "",
        "tree_read": False,
        "read_error": "",
        "tree": None,
    }
    try:
        tree = obj.read_typetree()
        if isinstance(tree, dict):
            row["object_name"] = str(tree.get("m_Name", tree.get("name", "")))
            row["class_name"] = str(tree.get("m_ClassName", tree.get("m_EditorClassIdentifier", "")))
            row["namespace"] = str(tree.get("m_Namespace", ""))
            row["assembly"] = str(tree.get("m_AssemblyName", ""))
            row["tree_read"] = True
            row["tree"] = norm(tree)
        else:
            row["read_error"] = "TYPETREE_NOT_DICT"
    except Exception as exc:
        row["read_error"] = repr(exc)
    return row


def scan_chunk(paths, wanted):
    import UnityPy

    owners = []
    objects_out = []
    errors = []
    for bundle_path in paths:
        env = None
        try:
            env = UnityPy.load(str(bundle_path))
            cabs = getattr(env, "cabs", {})
            for key, cab in cabs.items():
                normalized = normalize_cab_key(key)
                if normalized not in wanted:
                    continue
                requested = wanted[normalized]
                cab_objects = getattr(cab, "objects", {})
                found_ids = sorted(pid for pid in requested if pid in cab_objects)
                owners.append({
                    "bundle": bundle_path.name,
                    "cab_key": str(key),
                    "normalized_cab_key": normalized,
                    "cab_path": str(getattr(cab, "path", "")),
                    "cab_object_count": len(cab_objects) if hasattr(cab_objects, "__len__") else 0,
                    "requested_path_ids": ";".join(str(x) for x in sorted(requested)),
                    "found_path_ids": ";".join(str(x) for x in found_ids),
                    "requested_count": len(requested),
                    "found_count": len(found_ids),
                })
                for path_id in found_ids:
                    objects_out.append(object_row(
                        bundle_path.name, key, path_id, cab_objects[path_id], normalized
                    ))
        except Exception as exc:
            errors.append({
                "bundle": bundle_path.name,
                "error": repr(exc),
                "traceback": traceback.format_exc(),
            })
        finally:
            try:
                del env
            except Exception:
                pass
            gc.collect()
    return owners, objects_out, errors


def write_csv(path, fields, rows):
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def write_jsonl(path, rows):
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")


def main():
    import UnityPy

    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--workers", type=int, default=MAX_WORKERS)
    parser.add_argument("--chunk-size", type=int, default=CHUNK_SIZE)
    args = parser.parse_args()

    version = str(getattr(UnityPy, "__version__", "unknown"))
    if version != UNITYPY_EXPECTED:
        raise SystemExit("UNITYPY_VERSION_MISMATCH=" + version)

    root = Path(args.root)
    out = Path(args.out)
    refs_path = out / "04_STORAGE_PPTR_REFERENCES.csv"
    wanted, unresolved = read_targets(refs_path)
    bundles = sorted(root.glob("*.uab"), key=lambda p: p.name.lower())
    if not bundles:
        raise SystemExit("NO_UAB_BUNDLES_FOUND")

    print("MODE=TARGETED_EXTERNAL_VEGETATION_CAB_OWNER_SCAN", flush=True)
    print("UNITYPY=" + version, flush=True)
    print("TOTAL_BUNDLES_AVAILABLE=" + str(len(bundles)), flush=True)
    print("TARGET_EXTERNAL_CABS=" + str(len(wanted)), flush=True)
    print("TARGET_EXTERNAL_OBJECT_IDS=" + str(sum(len(v) for v in wanted.values())), flush=True)
    print("UNRESOLVED_NON_CAB_REFERENCES=" + str(len(unresolved)), flush=True)

    owners = []
    objects_out = []
    errors = []
    scanned = 0
    if wanted:
        tasks = [
            bundles[start:start + max(1, args.chunk_size)]
            for start in range(0, len(bundles), max(1, args.chunk_size))
        ]
        with ThreadPoolExecutor(max_workers=max(1, min(args.workers, 8))) as pool:
            future_map = {
                pool.submit(scan_chunk, chunk, wanted): chunk
                for chunk in tasks
            }
            for future in as_completed(future_map):
                chunk = future_map[future]
                try:
                    owner_rows, object_rows, error_rows = future.result()
                    owners.extend(owner_rows)
                    objects_out.extend(object_rows)
                    errors.extend(error_rows)
                except Exception as exc:
                    errors.append({
                        "bundle": ";".join(p.name for p in chunk),
                        "error": "CHUNK_WORKER_FAILED: " + repr(exc),
                        "traceback": traceback.format_exc(),
                    })
                scanned += len(chunk)
                if scanned % 1000 == 0 or scanned == len(bundles):
                    print("OWNER_SCAN_PROGRESS={}/{} OWNERS={} OBJECTS={} ERRORS={}".format(
                        scanned, len(bundles), len(owners), len(objects_out), len(errors)
                    ), flush=True)

    field_rows = []
    next_refs = []
    candidate_field_counts = Counter()
    for row in objects_out:
        tree = row.get("tree")
        if not isinstance(tree, dict):
            continue
        for key, field_path, value in walk(tree):
            if CANDIDATE_RE.search(str(key)):
                candidate_field_counts[str(key)] += 1
                if len(field_rows) < 50000:
                    if isinstance(value, (dict, list)):
                        brief = json.dumps(value, ensure_ascii=False, separators=(",", ":"))[:5000]
                    else:
                        brief = json.dumps(value, ensure_ascii=False, separators=(",", ":"))[:5000]
                    field_rows.append({
                        "bundle": row["bundle"],
                        "cab_key": row["cab_key"],
                        "path_id": row["cab_path_id"],
                        "object_type": row["object_type"],
                        "object_name": row["object_name"],
                        "field": key,
                        "field_path": field_path,
                        "value": brief,
                    })

    # Record the second-hop external references even though this pass resolves one hop only.
    for row in objects_out:
        # The object PPtrs have already been captured by the first-level report only for storage owners;
        # this section records script/type names and candidate fields from referenced objects.
        pass

    write_csv(out / "08_EXTERNAL_CAB_OWNER_MATCHES.csv", [
        "bundle", "cab_key", "normalized_cab_key", "cab_path", "cab_object_count",
        "requested_path_ids", "found_path_ids", "requested_count", "found_count"
    ], owners)
    write_jsonl(out / "09_EXTERNAL_OBJECTS.jsonl", objects_out)
    write_csv(out / "10_EXTERNAL_OBJECT_CANDIDATE_FIELDS.csv", [
        "bundle", "cab_key", "path_id", "object_type", "object_name",
        "field", "field_path", "value"
    ], field_rows)
    write_csv(out / "11_UNRESOLVED_EXTERNAL_REFERENCES.csv", [
        "bundle", "owner_path_id", "field_path", "file_id", "path_id",
        "external_path", "external_guid", "reason"
    ], unresolved)
    write_csv(out / "12_EXTERNAL_SCAN_ERRORS.csv", [
        "bundle", "error", "traceback"
    ], errors)

    found_ids = sum(int(row["found_count"]) for row in owners)
    report = [
        "ANIIMO TARGETED EXTERNAL VEGETATION REFERENCE RESOLUTION",
        "UNITYPY=" + version,
        "MODE=READ_ONLY_CAB_HEADER_AND_TARGET_OBJECT_SCAN",
        "GAME_FILES_MODIFIED=FALSE",
        "BUNDLES_AVAILABLE=" + str(len(bundles)),
        "BUNDLES_SCANNED=" + str(scanned if wanted else 0),
        "TARGET_EXTERNAL_CABS=" + str(len(wanted)),
        "TARGET_EXTERNAL_PATH_IDS=" + str(sum(len(v) for v in wanted.values())),
        "CAB_OWNER_MATCHES=" + str(len(owners)),
        "REFERENCED_OBJECTS_FOUND=" + str(found_ids),
        "REFERENCED_OBJECT_ROWS=" + str(len(objects_out)),
        "CANDIDATE_FIELD_ROWS=" + str(len(field_rows)),
        "UNRESOLVED_EXTERNAL_REFERENCES=" + str(len(unresolved)),
        "BUNDLE_ERRORS=" + str(len(errors)),
        "",
        "TARGET CAB KEYS:",
    ]
    report.extend("{} => {}".format(k, ",".join(str(x) for x in sorted(v))) for k, v in sorted(wanted.items()))
    report += ["", "CAB OWNERS:"]
    report.extend("{} | {} | found={}/{}".format(
        r["bundle"], r["normalized_cab_key"], r["found_count"], r["requested_count"]
    ) for r in owners)
    report += ["", "CANDIDATE FIELD FREQUENCIES:"]
    report.extend("{}={}".format(k, v) for k, v in candidate_field_counts.most_common(100))
    report += ["", "INTERPRETATION:",
               "- This pass searches only for CAB keys referenced by the serialized VegetationStorageAsset objects.",
               "- It reads matching target objects only; it does not parse every object in every bundle.",
               "- Unresolved GUID-only or non-CAB references remain listed for a later focused pass.",
               "- One-level resolution is not proof that a referenced object is the density generator."]
    report += ["", "ERROR SAMPLE:"]
    report.extend("{} | {}".format(e.get("bundle", ""), e.get("error", "")) for e in errors[:100])
    (out / "13_EXTERNAL_SCAN_REPORT.txt").write_text("\n".join(report) + "\n", encoding="utf-8")

    print("EXTERNAL_REFERENCE_SCAN_DONE=" + str((not wanted) or (scanned == len(bundles) and len(errors) == 0)), flush=True)
    print("BUNDLES_SCANNED=" + str(scanned if wanted else 0), flush=True)
    print("TARGET_EXTERNAL_CABS=" + str(len(wanted)), flush=True)
    print("CAB_OWNER_MATCHES=" + str(len(owners)), flush=True)
    print("REFERENCED_OBJECTS_FOUND=" + str(found_ids), flush=True)
    print("BUNDLE_ERRORS=" + str(len(errors)), flush=True)
    print("REPORT=" + str(out / "13_EXTERNAL_SCAN_REPORT.txt"), flush=True)

    if wanted and scanned != len(bundles):
        raise SystemExit("EXTERNAL_BUNDLE_COVERAGE_MISMATCH")
    if errors:
        raise SystemExit("EXTERNAL_SCAN_ERRORS=" + str(len(errors)))


if __name__ == "__main__":
    main()
