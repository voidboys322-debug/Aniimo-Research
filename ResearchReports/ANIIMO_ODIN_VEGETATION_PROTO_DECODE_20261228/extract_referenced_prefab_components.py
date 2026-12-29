import argparse
import csv
import json
import re
import traceback
from collections import Counter, defaultdict, deque
from pathlib import Path

UNITYPY_EXPECTED = "1.25.4"
MAX_DEPTH = 24
MAX_ITEMS = 10000
MAX_HIERARCHY_OBJECTS = 50000
CANDIDATE_RE = re.compile(
    r"density|grass|vegetation|foliage|plant|tree|spawn|instance|"
    r"mesh|material|prefab|lod|distance|scale|amount|count|rate|"
    r"weight|probab|slope|height|radius|spacing|wind|shadow|cutoff",
    re.IGNORECASE,
)
CAB_RE = re.compile(r"(cab-[0-9a-f]{32})", re.IGNORECASE)


def type_name(obj):
    return str(getattr(getattr(obj, "type", None), "name", getattr(obj, "type", "UNKNOWN")))


def normalize_cab(value):
    match = CAB_RE.search(str(value or ""))
    return match.group(1).lower() if match else ""


def safe_json(value, depth=0):
    if depth > MAX_DEPTH:
        return "<MAX_DEPTH>"
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {str(k): safe_json(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        out = [safe_json(v, depth + 1) for v in value[:MAX_ITEMS]]
        if len(value) > MAX_ITEMS:
            out.append({"__truncated_items__": len(value) - MAX_ITEMS})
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
        for index, child in enumerate(value[:MAX_ITEMS]):
            child_path = path + "[{}]".format(index)
            yield "[{}]".format(index), child_path, child
            yield from walk(child, child_path, depth + 1)


def find_pptr(value):
    if not isinstance(value, dict):
        return 0, 0
    try:
        return (
            int(value.get("m_FileID", value.get("file_id", 0))),
            int(value.get("m_PathID", value.get("path_id", 0))),
        )
    except Exception:
        return 0, 0


def unwrap_component(value):
    if not isinstance(value, dict):
        return None
    if isinstance(value.get("component"), dict):
        return value["component"]
    return value


def read_external_map(obj):
    mapping = {}
    assets_file = getattr(obj, "assets_file", None)
    externals = getattr(assets_file, "externals", None)
    if externals is None:
        externals = getattr(getattr(assets_file, "file", None), "externals", None)
    try:
        for index, ext in enumerate(externals or [], start=1):
            mapping[index] = {
                "path": str(getattr(ext, "path", getattr(ext, "name", ""))),
                "guid": str(getattr(ext, "guid", "")),
            }
    except Exception:
        pass
    return mapping


def read_tree(obj):
    try:
        value = obj.read_typetree()
        if isinstance(value, dict):
            return value, ""
        return {}, "TYPETREE_NOT_DICT"
    except Exception as exc:
        return {}, repr(exc)


def write_csv(path, fields, rows):
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def write_jsonl(path, rows):
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=True, separators=(",", ":")) + "\n")


def load_targets(jsonl_path):
    grouped = defaultdict(dict)
    with jsonl_path.open("r", encoding="utf-8") as stream:
        for line in stream:
            if not line.strip():
                continue
            row = json.loads(line)
            if row.get("object_type") != "GameObject":
                continue
            bundle = str(row.get("bundle", ""))
            cab = normalize_cab(row.get("cab_key", ""))
            try:
                path_id = int(row.get("cab_path_id"))
            except Exception:
                continue
            if bundle and cab and path_id:
                grouped[(bundle, cab)][path_id] = str(row.get("object_name", ""))
    return grouped


def main():
    import UnityPy

    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--external-objects-jsonl", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    version = str(getattr(UnityPy, "__version__", "unknown"))
    if version != UNITYPY_EXPECTED:
        raise SystemExit("UNITYPY_VERSION_MISMATCH=" + version)

    root = Path(args.root)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    targets = load_targets(Path(args.external_objects_jsonl))
    if not targets:
        raise SystemExit("NO_REFERENCED_GAMEOBJECT_PREFABS_FOUND")

    print("MODE=TARGETED_VEGETATION_PREFAB_COMPONENT_EXPANSION", flush=True)
    print("UNITYPY=" + version, flush=True)
    print("OWNER_CAB_GROUPS=" + str(len(targets)), flush=True)
    print("ROOT_PREFAB_GAMEOBJECTS=" + str(sum(len(v) for v in targets.values())), flush=True)
    print("FULL_PACKAGE_RESCAN=FALSE", flush=True)

    prefab_rows = []
    component_rows = []
    component_jsonl = []
    candidate_rows = []
    pptr_rows = []
    errors = []
    missing_components = 0
    total_gameobjects = 0
    total_components = 0
    max_hierarchy = 0
    owner_groups_done = 0

    by_bundle = defaultdict(list)
    for (bundle, cab_key), path_ids in targets.items():
        by_bundle[bundle].append((cab_key, path_ids))

    for bundle_name, cab_targets in sorted(by_bundle.items()):
        bundle_path = root / bundle_name
        env = None
        if not bundle_path.is_file():
            errors.append({"bundle": bundle_name, "cab_key": "", "path_id": "", "error": "OWNER_BUNDLE_MISSING", "traceback": ""})
            continue
        try:
            env = UnityPy.load(str(bundle_path))
            cabs = getattr(env, "cabs", {})
            cabs_by_key = {}
            for key, cab in cabs.items():
                normalized = normalize_cab(key)
                if normalized:
                    current = cabs_by_key.get(normalized)
                    current_count = len(getattr(current, "objects", {})) if current is not None else -1
                    candidate_count = len(getattr(cab, "objects", {}))
                    if current is None or candidate_count > current_count:
                        cabs_by_key[normalized] = cab

            for cab_key, root_ids in cab_targets:
                cab = cabs_by_key.get(cab_key)
                if cab is None:
                    errors.append({
                        "bundle": bundle_name,
                        "cab_key": cab_key,
                        "path_id": "",
                        "error": "TARGET_CAB_NOT_FOUND_IN_OWNER_BUNDLE",
                        "traceback": "",
                    })
                    continue

                objects = getattr(cab, "objects", {})
                queue = deque((pid, "", 0) for pid in sorted(root_ids))
                seen_gameobjects = set()
                seen_components = set()
                root_set = set(root_ids)
                root_names = dict(root_ids)

                while queue:
                    go_path_id, parent_name, depth = queue.popleft()
                    if go_path_id in seen_gameobjects:
                        continue
                    if len(seen_gameobjects) >= MAX_HIERARCHY_OBJECTS:
                        errors.append({
                            "bundle": bundle_name,
                            "cab_key": cab_key,
                            "path_id": go_path_id,
                            "error": "HIERARCHY_OBJECT_LIMIT_REACHED",
                            "traceback": "",
                        })
                        break
                    seen_gameobjects.add(go_path_id)
                    max_hierarchy = max(max_hierarchy, depth)
                    go_obj = objects.get(go_path_id) if hasattr(objects, "get") else None
                    if go_obj is None:
                        errors.append({
                            "bundle": bundle_name,
                            "cab_key": cab_key,
                            "path_id": go_path_id,
                            "error": "GAMEOBJECT_PATH_ID_NOT_FOUND",
                            "traceback": "",
                        })
                        continue

                    go_tree, go_error = read_tree(go_obj)
                    if go_error:
                        errors.append({
                            "bundle": bundle_name,
                            "cab_key": cab_key,
                            "path_id": go_path_id,
                            "error": "GAMEOBJECT_READ=" + go_error,
                            "traceback": "",
                        })
                        continue
                    if type_name(go_obj) != "GameObject":
                        errors.append({
                            "bundle": bundle_name,
                            "cab_key": cab_key,
                            "path_id": go_path_id,
                            "error": "TARGET_IS_NOT_GAMEOBJECT:" + type_name(go_obj),
                            "traceback": "",
                        })
                        continue

                    total_gameobjects += 1
                    object_name = str(go_tree.get("m_Name", root_names.get(go_path_id, "")))
                    active = go_tree.get("m_IsActive", "")
                    components = go_tree.get("m_Component", [])
                    if not isinstance(components, (list, tuple)):
                        components = []
                    component_type_names = []
                    child_queue = []

                    for component_entry in components:
                        pptr = unwrap_component(component_entry)
                        file_id, component_path_id = find_pptr(pptr)
                        if not component_path_id:
                            continue
                        if file_id != 0:
                            pptr_rows.append({
                                "bundle": bundle_name,
                                "cab_key": cab_key,
                                "gameobject_path_id": go_path_id,
                                "gameobject_name": object_name,
                                "component_path_id": component_path_id,
                                "file_id": file_id,
                                "external_path": "",
                                "field_path": "$.m_Component[].component",
                                "resolution": "NON_LOCAL_COMPONENT_PPTR",
                            })
                            continue
                        component_obj = objects.get(component_path_id) if hasattr(objects, "get") else None
                        if component_obj is None:
                            missing_components += 1
                            pptr_rows.append({
                                "bundle": bundle_name,
                                "cab_key": cab_key,
                                "gameobject_path_id": go_path_id,
                                "gameobject_name": object_name,
                                "component_path_id": component_path_id,
                                "file_id": file_id,
                                "external_path": "",
                                "field_path": "$.m_Component[].component",
                                "resolution": "LOCAL_COMPONENT_NOT_FOUND",
                            })
                            continue

                        component_type = type_name(component_obj)
                        component_type_names.append(component_type)
                        component_key = (cab_key, component_path_id)
                        component_tree = {}
                        component_error = ""
                        if component_key not in seen_components:
                            component_tree, component_error = read_tree(component_obj)
                            seen_components.add(component_key)
                            total_components += 1
                            if component_error:
                                errors.append({
                                    "bundle": bundle_name,
                                    "cab_key": cab_key,
                                    "path_id": component_path_id,
                                    "error": "COMPONENT_READ=" + component_error,
                                    "traceback": "",
                                })
                            else:
                                script_file_id, script_path_id = find_pptr(component_tree.get("m_Script"))
                                component_name = str(component_tree.get("m_Name", ""))
                                component_rows.append({
                                    "bundle": bundle_name,
                                    "cab_key": cab_key,
                                    "gameobject_path_id": go_path_id,
                                    "gameobject_name": object_name,
                                    "root_prefab": go_path_id in root_set,
                                    "hierarchy_depth": depth,
                                    "component_path_id": component_path_id,
                                    "component_type": component_type,
                                    "component_name": component_name,
                                    "script_file_id": script_file_id,
                                    "script_path_id": script_path_id,
                                    "field_names": ";".join(sorted(str(k) for k in component_tree.keys())),
                                })
                                component_jsonl.append({
                                    "bundle": bundle_name,
                                    "cab_key": cab_key,
                                    "gameobject_path_id": go_path_id,
                                    "gameobject_name": object_name,
                                    "root_prefab": go_path_id in root_set,
                                    "hierarchy_depth": depth,
                                    "component_path_id": component_path_id,
                                    "component_type": component_type,
                                    "tree": safe_json(component_tree),
                                })
                                external_map_for_component = read_external_map(component_obj)
                                for key, field_path, value in walk(component_tree):
                                    if CANDIDATE_RE.search(str(key)):
                                        candidate_rows.append({
                                            "bundle": bundle_name,
                                            "cab_key": cab_key,
                                            "gameobject_path_id": go_path_id,
                                            "gameobject_name": object_name,
                                            "hierarchy_depth": depth,
                                            "component_path_id": component_path_id,
                                            "component_type": component_type,
                                            "field": key,
                                            "field_path": field_path,
                                            "value": json.dumps(safe_json(value), ensure_ascii=True, separators=(",", ":"))[:12000],
                                        })
                                    if isinstance(value, dict) and "m_FileID" in value and "m_PathID" in value:
                                        ref_file_id, ref_path_id = find_pptr(value)
                                        if ref_path_id:
                                            ext = external_map_for_component.get(ref_file_id, {}) if ref_file_id else {}
                                            pptr_rows.append({
                                                "bundle": bundle_name,
                                                "cab_key": cab_key,
                                                "gameobject_path_id": go_path_id,
                                                "gameobject_name": object_name,
                                                "component_path_id": component_path_id,
                                                "component_type": component_type,
                                                "field_path": field_path,
                                                "file_id": ref_file_id,
                                                "path_id": ref_path_id,
                                                "external_path": ext.get("path", ""),
                                                "resolution": "LOCAL" if ref_file_id == 0 else "EXTERNAL_PPTR_CAPTURED",
                                            })

                        if component_type in ("Transform", "RectTransform") and component_tree:
                            children = component_tree.get("m_Children", [])
                            if isinstance(children, (list, tuple)):
                                for child in children:
                                    child_file_id, child_transform_id = find_pptr(child)
                                    if child_file_id != 0 or not child_transform_id:
                                        continue
                                    child_transform_obj = objects.get(child_transform_id) if hasattr(objects, "get") else None
                                    if child_transform_obj is None:
                                        continue
                                    child_tree, child_error = read_tree(child_transform_obj)
                                    if child_error:
                                        continue
                                    child_go_file_id, child_go_id = find_pptr(child_tree.get("m_GameObject"))
                                    if child_go_file_id == 0 and child_go_id and child_go_id not in seen_gameobjects:
                                        child_queue.append((child_go_id, object_name, depth + 1))

                    prefab_rows.append({
                        "bundle": bundle_name,
                        "cab_key": cab_key,
                        "gameobject_path_id": go_path_id,
                        "gameobject_name": object_name,
                        "root_prefab": go_path_id in root_set,
                        "hierarchy_depth": depth,
                        "is_active": active,
                        "layer": go_tree.get("m_Layer", ""),
                        "tag": go_tree.get("m_Tag", ""),
                        "component_count": len(components),
                        "component_types": ";".join(component_type_names),
                        "child_gameobjects_queued": len(child_queue),
                    })
                    for child in child_queue:
                        queue.append(child)

                owner_groups_done += 1
                print(
                    "CAB_PREFAB_DONE={} CAB={} ROOTS={} HIERARCHY_GOS={} COMPONENTS={} MISSING_COMPONENTS={}".format(
                        bundle_name, cab_key, len(root_ids), len(seen_gameobjects),
                        len(seen_components), missing_components
                    ),
                    flush=True,
                )
        except Exception as exc:
            errors.append({
                "bundle": bundle_name,
                "cab_key": "",
                "path_id": "",
                "error": "OWNER_BUNDLE_ERROR=" + repr(exc),
                "traceback": traceback.format_exc(),
            })
            print("OWNER_BUNDLE_ERROR={} {}".format(bundle_name, repr(exc)), flush=True)
        finally:
            try:
                del env
            except Exception:
                pass

    candidate_counts = Counter(row["field"] for row in candidate_rows)
    component_counts = Counter(row["component_type"] for row in component_rows)
    root_count = sum(1 for row in prefab_rows if row["root_prefab"])
    report = [
        "ANIIMO REFERENCED VEGETATION PREFAB COMPONENT EXPANSION",
        "UNITYPY=" + version,
        "MODE=READ_ONLY_TARGETED_PREFAB_HIERARCHY_AND_COMPONENT_SCAN",
        "GAME_FILES_MODIFIED=FALSE",
        "FULL_PACKAGE_RESCAN=FALSE",
        "ROOT_PREFAB_CAB_GROUPS=" + str(len(targets)),
        "ROOT_PREFAB_GAMEOBJECTS=" + str(sum(len(v) for v in targets.values())),
        "OWNER_CAB_GROUPS_PROCESSED=" + str(owner_groups_done),
        "HIERARCHY_GAMEOBJECTS_READ=" + str(total_gameobjects),
        "ROOT_PREFABS_READ=" + str(root_count),
        "UNIQUE_COMPONENT_OBJECTS_READ=" + str(total_components),
        "MISSING_LOCAL_COMPONENTS=" + str(missing_components),
        "CANDIDATE_FIELD_ROWS=" + str(len(candidate_rows)),
        "PPTR_ROWS=" + str(len(pptr_rows)),
        "MAX_HIERARCHY_DEPTH=" + str(max_hierarchy),
        "ERRORS=" + str(len(errors)),
        "",
        "COMPONENT TYPE FREQUENCIES:",
    ]
    report.extend("{}={}".format(k, v) for k, v in component_counts.most_common(100))
    report += ["", "CANDIDATE FIELD FREQUENCIES:"]
    report.extend("{}={}".format(k, v) for k, v in candidate_counts.most_common(120))
    report += ["", "ERROR SAMPLE:"]
    report.extend("{} | {} | {}".format(e.get("bundle", ""), e.get("path_id", ""), e.get("error", "")) for e in errors[:100])
    report += [
        "",
        "INTERPRETATION:",
        "- This phase reopens only the CAB owner bundles already identified by the previous reference scan.",
        "- It reads GameObjects directly referenced by VegetationStorageAsset and follows local Transform children.",
        "- Components are read once per CAB/path ID and their serialized fields/references are retained.",
        "- A component field with a density-like name is a candidate only; runtime semantics are not asserted.",
    ]

    write_csv(out / "08_REFERENCED_PREFAB_GAMEOBJECTS.csv", [
        "bundle", "cab_key", "gameobject_path_id", "gameobject_name", "root_prefab",
        "hierarchy_depth", "is_active", "layer", "tag", "component_count",
        "component_types", "child_gameobjects_queued"
    ], prefab_rows)
    write_csv(out / "09_REFERENCED_PREFAB_COMPONENTS.csv", [
        "bundle", "cab_key", "gameobject_path_id", "gameobject_name", "root_prefab",
        "hierarchy_depth", "component_path_id", "component_type", "component_name",
        "script_file_id", "script_path_id", "field_names"
    ], component_rows)
    write_jsonl(out / "10_REFERENCED_PREFAB_COMPONENT_TREES.jsonl", component_jsonl)
    write_csv(out / "11_REFERENCED_PREFAB_CANDIDATE_FIELDS.csv", [
        "bundle", "cab_key", "gameobject_path_id", "gameobject_name", "hierarchy_depth",
        "component_path_id", "component_type", "field", "field_path", "value"
    ], candidate_rows)
    write_csv(out / "12_REFERENCED_PREFAB_PPTRS.csv", [
        "bundle", "cab_key", "gameobject_path_id", "gameobject_name", "component_path_id",
        "component_type", "field_path", "file_id", "path_id", "external_path", "resolution"
    ], pptr_rows)
    write_csv(out / "13_REFERENCED_PREFAB_ERRORS.csv", [
        "bundle", "cab_key", "path_id", "error", "traceback"
    ], errors)
    (out / "07_PREFAB_COMPONENT_REPORT.txt").write_text("\n".join(report) + "\n", encoding="utf-8")

    print("PREFAB_COMPONENT_EXPANSION_DONE=" + str(len(errors) == 0), flush=True)
    print("OWNER_CAB_GROUPS_PROCESSED=" + str(owner_groups_done), flush=True)
    print("HIERARCHY_GAMEOBJECTS_READ=" + str(total_gameobjects), flush=True)
    print("UNIQUE_COMPONENT_OBJECTS_READ=" + str(total_components), flush=True)
    print("CANDIDATE_FIELD_ROWS=" + str(len(candidate_rows)), flush=True)
    print("ERRORS=" + str(len(errors)), flush=True)
    print("REPORT=" + str(out / "07_PREFAB_COMPONENT_REPORT.txt"), flush=True)

    if owner_groups_done != len(targets):
        raise SystemExit("PREFAB_OWNER_CAB_COVERAGE_MISMATCH")
    if errors:
        raise SystemExit("PREFAB_COMPONENT_ERRORS=" + str(len(errors)))


if __name__ == "__main__":
    main()
