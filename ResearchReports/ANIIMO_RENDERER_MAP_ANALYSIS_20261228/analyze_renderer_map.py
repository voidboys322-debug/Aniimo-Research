import csv
import gzip
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path("ResearchReports/ANIIMO_RENDERER_MAP_RESILIENT_20261228/RESULTS_20261228_170016_806")
OUT = Path("ResearchReports/ANIIMO_RENDERER_MAP_ANALYSIS_20261228")
NAME_RE = re.compile(r"grass|foliage|vegetation|tree|bush|plant|reed|shrub|flower|blade|turf|lawn", re.I)
CONTROL_RE = re.compile(
    r"density|grass|foliage|vegetation|cull|scatter|spawn|generate|instance|"
    r"prototype|terrain|detail|tree|blade|wind|voxel|plant|shrub|reed|flower|"
    r"lawn|turf|slope|shoulder|toe|blackclip|whiteclip",
    re.I
)
EXACT_CONTROL_RE = re.compile(
    r"density|grass|foliage|vegetation|cull|scatter|spawn|generate|instance|"
    r"treeprototypes?|detailprototypes?|blade|voxel|slope|shoulder|toe|blackclip|whiteclip",
    re.I
)
RENDER_TYPES = {
    "GameObject", "Transform", "MeshRenderer", "MeshFilter", "Material",
    "Terrain", "TerrainData", "ParticleSystemRenderer", "LODGroup",
    "PrefabInstance", "TerrainCollider"
}
TARGET_BUNDLE_RE = re.compile(
    r"grass|foliage|vegetation|tree|bush|plant|reed|shrub|flower|blade|"
    r"terrain|xrenderdat|xchunk|static_replac",
    re.I
)
MAX_DETAIL_ROWS = 50000
MAX_LINK_ROWS = 100000
STRONG_CONTROL_RE = re.compile(
    r"drawGrass|drawVegetation|m_GrassCullDistance|m_TreeCullDistance|"
    r"m_ImpostorCullDistance|m_EnableGrassProxyShadow|m_BladeCount|"
    r"m_GrowDensity|m_MeshSpawnDensity|m_PlantDensity|densityCurve|"
    r"segmentsDensity|m_CullDst|m_DefaultGroupVegetationIndices|"
    r"m_DetailPrototypes|m_TreePrototypes|m_WavingGrassStrength|"
    r"m_WavingGrassAmount|m_DetailScatterMode|m_SpawnParamsList|"
    r"spawnCount|spawnRate",
    re.I
)

def iter_jsonl_gzip(path):
    with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
        for line_no, line in enumerate(f, 1):
            if line.strip():
                try:
                    yield json.loads(line)
                except Exception as exc:
                    yield {"_json_error": repr(exc), "_line": line_no, "_file": path.name}

def all_records(prefix):
    for path in sorted(ROOT.glob(prefix + "*.jsonl.gz")):
        yield from iter_jsonl_gzip(path)

def walk(obj, depth=0):
    if depth > 20:
        return
    if isinstance(obj, dict):
        for key, value in obj.items():
            yield str(key), value
            yield from walk(value, depth + 1)
    elif isinstance(obj, list):
        for value in obj[:3000]:
            yield from walk(value, depth + 1)

def name_from_record(rec):
    if rec.get("name"):
        return str(rec["name"])
    tree = rec.get("selected_tree") or rec.get("tree") or {}
    if isinstance(tree, dict):
        return str(tree.get("m_Name", ""))
    return ""

def control_hits(rec):
    found = []
    for hit in rec.get("hits", []) or []:
        path = str(hit.get("path", ""))
        value = str(hit.get("value", ""))
        key = path.rsplit(".", 1)[-1]
        if EXACT_CONTROL_RE.search(key) or NAME_RE.search(value):
            found.append((key, path, value[:350], str(hit.get("kind", ""))))
    tree = rec.get("selected_tree") or rec.get("tree") or {}
    for key, value in walk(tree):
        if EXACT_CONTROL_RE.search(key):
            try:
                sample = json.dumps(value, ensure_ascii=False, separators=(",", ":"))[:350]
            except Exception:
                sample = str(value)[:350]
            found.append((key, "$." + key, sample, "TREE_FIELD"))
    # De-duplicate identical evidence while keeping order.
    seen = set()
    unique = []
    for item in found:
        marker = (item[0], item[1], item[2])
        if marker not in seen:
            seen.add(marker)
            unique.append(item)
    return unique

def ref_from(value):
    if isinstance(value, dict):
        path_key = next((k for k in ("path_id", "m_PathID", "pathID", "pathId") if k in value), None)
        file_key = next((k for k in ("file_id", "m_FileID", "fileID", "fileId") if k in value), None)
        if path_key is not None:
            try:
                return {
                    "path_id": int(value.get(path_key, 0)),
                    "file_id": int(value.get(file_key, 0)) if file_key is not None else 0,
                    "type": str(value.get("type", "PPtr"))
                }
            except Exception:
                return None
    return None

def find_key(tree, key):
    if isinstance(tree, dict):
        if key in tree:
            return tree[key]
        for value in tree.values():
            got = find_key(value, key)
            if got is not None:
                return got
    elif isinstance(tree, list):
        for value in tree:
            got = find_key(value, key)
            if got is not None:
                return got
    return None

def collect_refs(value):
    refs = []
    if isinstance(value, dict):
        r = ref_from(value)
        if r is not None:
            refs.append(r)
        else:
            for v in value.values():
                refs.extend(collect_refs(v))
    elif isinstance(value, list):
        for v in value:
            refs.extend(collect_refs(v))
    return refs

def write_csv(path, fields, rows):
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for row in rows:
            w.writerow(row)

def main():
    if not ROOT.is_dir():
        raise SystemExit("PUBLISHED_RESULT_DIRECTORY_NOT_FOUND=" + str(ROOT))
    OUT.mkdir(parents=True, exist_ok=True)

    type_counts = Counter()
    bundle_stats = defaultdict(lambda: {
        "named_records": 0, "named_hits": 0, "control_records": 0,
        "control_fields": 0, "renderer_records": 0, "gameobjects": 0,
        "materials": 0, "scripts": 0
    })
    field_counts = Counter()
    control_rows = []
    strong_control_rows = []
    reference_diag_rows = []
    candidate_bundles = set()
    named_count = 0
    name_count = 0
    control_count = 0
    renderer_type_candidate_bundles = set()

    print("PASS_1=NAMED_MATCHES", flush=True)
    for rec in all_records("02_NAMED_MATCHES_"):
        if "_json_error" in rec:
            continue
        named_count += 1
        typ = str(rec.get("type", ""))
        bundle = str(rec.get("bundle", ""))
        name = name_from_record(rec)
        is_name = bool(NAME_RE.search(name))
        hits = control_hits(rec)
        if not bundle:
            continue
        stats = bundle_stats[bundle]
        stats["named_records"] += 1
        if typ in {"MonoBehaviour", "ScriptableObject"}:
            stats["scripts"] += 1
        type_counts[typ] += 1
        if is_name:
            name_count += 1
            stats["named_hits"] += 1
        if hits:
            control_count += 1
            stats["control_records"] += 1
            stats["control_fields"] += len(hits)
            for key, hit_path, value, kind in hits:
                field_counts[(key, kind)] += 1
                if STRONG_CONTROL_RE.search(key):
                    strong_control_rows.append({
                        "bundle": bundle,
                        "path_id": rec.get("path_id", ""),
                        "type": typ,
                        "name": name,
                        "field": key,
                        "field_path": hit_path,
                        "kind": kind,
                        "value": value[:1200]
                    })
        high_signal = is_name or bool(hits)
        if high_signal and typ in {
            "MonoBehaviour", "ScriptableObject", "GameObject", "Material",
            "Terrain", "TerrainData", "ParticleSystemRenderer", "MeshRenderer",
            "MeshFilter", "Transform", "ComputeShader"
        }:
            candidate_bundles.add(bundle)
        if (is_name or any(EXACT_CONTROL_RE.search(x[0]) for x in hits)) and len(control_rows) < MAX_DETAIL_ROWS:
            control_rows.append({
                "bundle": bundle,
                "path_id": rec.get("path_id", ""),
                "type": typ,
                "name": name,
                "name_match": is_name,
                "hit_count": len(hits),
                "hit_keys": " | ".join(x[0] for x in hits[:30]),
                "hit_evidence": " || ".join((x[1] + "=" + x[2]) for x in hits[:8])
            })

    print("NAMED_RECORDS_READ={}".format(named_count), flush=True)
    print("NAME_MATCH_RECORDS={}".format(name_count), flush=True)
    print("CONTROL_FIELD_RECORDS={}".format(control_count), flush=True)
    print("CANDIDATE_BUNDLES={}".format(len(candidate_bundles)), flush=True)

    # Pass 2: stream the renderer map once. Records are ordered by bundle,
    # so retain only one candidate bundle's objects at a time.
    print("PASS_2=RENDERER_REFERENCE_LINKS", flush=True)
    graph_candidates = {b for b in candidate_bundles if TARGET_BUNDLE_RE.search(b)}
    graph_bundle_count = 0
    links = []
    material_rows = []

    def property_pairs(value, found=None, depth=0):
        if found is None:
            found = []
        if depth > 20:
            return found
        if isinstance(value, dict):
            if "first" in value and "second" in value:
                prop_name = str(value.get("first", ""))
                if re.search(r"density|grass|foliage|vegetation|blade|alpha|clip|wind|cull|spawn|growth|plant|tree|flower", prop_name, re.I):
                    found.append((prop_name, json.dumps(value.get("second"), ensure_ascii=False)[:700]))
            for v in value.values():
                property_pairs(v, found, depth + 1)
        elif isinstance(value, list):
            for v in value[:2000]:
                property_pairs(v, found, depth + 1)
        return found

    def process_bundle_graph(bundle, objects):
        nonlocal graph_bundle_count
        if not objects:
            return
        graph_bundle_count += 1

        for mat_id, material in objects.items():
            if material["type"] != "Material":
                continue
            material_tree = material["tree"]
            shader = ref_from(find_key(material_tree, "m_Shader"))
            saved = find_key(material_tree, "m_SavedProperties") or material_tree
            pair_hits = property_pairs(saved)
            field_hits = []
            for key, value in walk(saved):
                if re.search(r"density|grass|foliage|vegetation|blade|alpha|clip|wind|cull|spawn|growth|plant|tree|flower", key, re.I):
                    field_hits.append(key + "=" + json.dumps(value, ensure_ascii=False)[:500])
            material_rows.append({
                "bundle": bundle,
                "material_path_id": mat_id,
                "material_name": material["name"],
                "shader_path_id": (shader or {}).get("path_id", ""),
                "shader_file_id": (shader or {}).get("file_id", ""),
                "named_property_pairs": " || ".join(k + "=" + v for k, v in pair_hits[:60]),
                "named_tree_fields": " || ".join(field_hits[:60])
            })

        for comp_id, comp in objects.items():
            if comp["type"] not in {
                "MeshRenderer", "ParticleSystemRenderer", "MeshFilter",
                "Terrain", "TerrainCollider", "LODGroup"
            }:
                continue
            comp_tree = comp["tree"]
            go_ref = ref_from(find_key(comp_tree, "m_GameObject"))
            go = objects.get((go_ref or {}).get("path_id", 0), {})
            go_name = go.get("name", "")
            mats = collect_refs(find_key(comp_tree, "m_Materials"))
            mesh = ref_from(find_key(comp_tree, "m_Mesh"))
            terrain_data = ref_from(find_key(comp_tree, "m_TerrainData"))
            detail_prototypes = find_key(comp_tree, "m_DetailPrototypes")
            tree_prototypes = find_key(comp_tree, "m_TreePrototypes")
            detail_count = len(detail_prototypes) if isinstance(detail_prototypes, list) else ""
            tree_count = len(tree_prototypes) if isinstance(tree_prototypes, list) else ""
            terrain_data_detail_count = ""
            terrain_data_tree_count = ""
            if terrain_data:
                terrain_data_obj = objects.get(terrain_data["path_id"])
                if terrain_data_obj and terrain_data_obj["type"] == "TerrainData":
                    td_detail = find_key(terrain_data_obj["tree"], "m_DetailPrototypes")
                    td_tree = find_key(terrain_data_obj["tree"], "m_TreePrototypes")
                    terrain_data_detail_count = len(td_detail) if isinstance(td_detail, list) else ""
                    terrain_data_tree_count = len(td_tree) if isinstance(td_tree, list) else ""
            mat_names = []
            shader_refs = []
            for mr in mats:
                material = objects.get(mr["path_id"])
                if material and material["type"] == "Material":
                    mat_names.append(material["name"])
                    shader = ref_from(find_key(material["tree"], "m_Shader"))
                    if shader:
                        shader_refs.append(str(shader["path_id"]))
            if len(links) < MAX_LINK_ROWS:
                links.append({
                    "bundle": bundle,
                    "gameobject_path_id": (go_ref or {}).get("path_id", ""),
                    "gameobject_name": go_name,
                    "component_path_id": comp_id,
                    "component_type": comp["type"],
                    "component_name": comp["name"],
                    "material_names": " | ".join(mat_names[:20]),
                    "material_path_ids": " | ".join("{}:{}".format(x["file_id"],x["path_id"]) for x in mats[:30]),
                    "shader_path_ids": " | ".join(shader_refs[:30]),
                    "mesh_path_id": (mesh or {}).get("path_id", ""),
                    "terrain_data_path_id": (terrain_data or {}).get("path_id", ""),
                    "detail_prototype_count": detail_count,
                    "tree_prototype_count": tree_count,
                    "terrain_data_detail_prototype_count": terrain_data_detail_count,
                    "terrain_data_tree_prototype_count": terrain_data_tree_count,
                    "evidence": "component in target vegetation/terrain bundle"
                })

        type_counter = Counter(x["type"] for x in objects.values())
        file_id_counts = Counter()
        ref_total = 0
        ref_resolved = 0
        go_samples = []
        for pid, obj in objects.items():
            if obj["type"] != "GameObject":
                continue
            raw_components = find_key(obj["tree"], "m_Component")
            refs = collect_refs(raw_components)
            for ref in refs:
                ref_total += 1
                file_id_counts[str(ref["file_id"])] += 1
                if ref["path_id"] in objects:
                    ref_resolved += 1
            if raw_components and len(go_samples) < 3:
                go_samples.append({
                    "bundle": bundle,
                    "gameobject_path_id": pid,
                    "gameobject_name": obj["name"],
                    "m_Component_preview": json.dumps(raw_components, ensure_ascii=False)[:2500],
                    "found_refs": json.dumps(refs[:30], ensure_ascii=False)
                })
        reference_diag_rows.extend(go_samples)
        print("GRAPH_BUNDLE={} OBJECTS={} TYPES={} COMPONENT_REFS={} RESOLVED_BY_PATHID={} FILE_IDS={} TOTAL_LINKS={} MATERIALS={}".format(
            bundle, len(objects), dict(type_counter), ref_total, ref_resolved,
            dict(file_id_counts), len(links), len(material_rows)
        ), flush=True)

    current_bundle = None
    objects = {}
    renderer_seen = 0
    for rec in all_records("01_RENDERER_MAP_"):
        bundle = str(rec.get("bundle", ""))
        if current_bundle is None:
            current_bundle = bundle
        if bundle != current_bundle:
            if current_bundle in graph_candidates:
                bundle_stats[current_bundle]["renderer_records"] = len(objects)
                bundle_stats[current_bundle]["gameobjects"] = sum(1 for x in objects.values() if x["type"] == "GameObject")
                bundle_stats[current_bundle]["materials"] = sum(1 for x in objects.values() if x["type"] == "Material")
                process_bundle_graph(current_bundle, objects)
            objects = {}
            current_bundle = bundle
        if bundle not in graph_candidates:
            continue
        typ = str(rec.get("type", ""))
        path_id = int(rec.get("path_id", 0) or 0)
        tree = rec.get("tree") or {}
        objects[path_id] = {
            "type": typ,
            "name": str(rec.get("name") or (tree.get("m_Name", "") if isinstance(tree, dict) else "")),
            "tree": tree
        }
        renderer_seen += 1
        if renderer_seen % 250000 == 0:
            print("RENDERER_RECORDS_SCANNED={} CURRENT_BUNDLE={}".format(
                renderer_seen, current_bundle
            ), flush=True)
    if current_bundle in graph_candidates:
        bundle_stats[current_bundle]["renderer_records"] = len(objects)
        bundle_stats[current_bundle]["gameobjects"] = sum(1 for x in objects.values() if x["type"] == "GameObject")
        bundle_stats[current_bundle]["materials"] = sum(1 for x in objects.values() if x["type"] == "Material")
        process_bundle_graph(current_bundle, objects)

    write_csv(
        OUT / "01_STRONG_NAMED_OBJECTS.csv",
        ["bundle", "path_id", "type", "name", "name_match", "hit_count", "hit_keys", "hit_evidence"],
        control_rows
    )
    write_csv(
        OUT / "02_CONTROL_FIELD_FREQUENCY.csv",
        ["field", "evidence_kind", "count"],
        [{"field": k[0], "evidence_kind": k[1], "count": v} for k, v in field_counts.most_common()]
    )
    write_csv(
        OUT / "03_BUNDLE_RELEVANCE.csv",
        ["bundle", "named_records", "named_hits", "control_records", "control_fields",
         "renderer_records", "gameobjects", "materials", "scripts"],
        [{"bundle": b, **v} for b, v in sorted(
            bundle_stats.items(),
            key=lambda x: (x[1]["control_records"], x[1]["named_hits"], x[1]["renderer_records"]),
            reverse=True
        ) if v["named_hits"] or v["control_records"] or v["renderer_records"]]
    )
    write_csv(
        OUT / "05_STRONG_DENSITY_FIELDS.csv",
        ["bundle", "path_id", "type", "name", "field", "field_path", "kind", "value"],
        strong_control_rows
    )
    write_csv(
        OUT / "06_COMPONENT_REFERENCE_DIAGNOSTICS.csv",
        ["bundle", "gameobject_path_id", "gameobject_name", "m_Component_preview", "found_refs"],
        reference_diag_rows
    )
    write_csv(
        OUT / "07_VEGETATION_MATERIAL_PROPERTIES.csv",
        ["bundle", "material_path_id", "material_name", "shader_path_id",
         "shader_file_id", "named_property_pairs", "named_tree_fields"],
        material_rows
    )
    write_csv(
        OUT / "04_RENDERER_MATERIAL_LINKS.csv",
        ["bundle", "gameobject_path_id", "gameobject_name", "component_path_id",
         "component_type", "component_name", "material_names", "material_path_ids",
         "shader_path_ids", "mesh_path_id", "terrain_data_path_id",
         "detail_prototype_count", "tree_prototype_count",
         "terrain_data_detail_prototype_count", "terrain_data_tree_prototype_count",
         "evidence"],
        links
    )

    report = [
        "ANIIMO VEGETATION RENDERER MAP - SECONDARY ANALYSIS",
        "SOURCE_COMMIT=1c075c0e924800be710343343a423872536ca067",
        "SOURCE_BUNDLES=14336",
        "NAMED_MATCH_RECORDS_READ={}".format(named_count),
        "NAME_MATCH_RECORDS={}".format(name_count),
        "CONTROL_FIELD_RECORDS={}".format(control_count),
        "CANDIDATE_BUNDLES={}".format(len(candidate_bundles)),
        "BUNDLES_WITH_RENDERER_GRAPHS={}".format(graph_bundle_count),
        "TARGET_RENDERER_MATERIAL_LINK_ROWS_WRITTEN={}".format(len(links)),
        "TARGET_RENDERER_MATERIAL_LINK_ROW_LIMIT={}".format(MAX_LINK_ROWS),
        "STRONG_OBJECT_ROWS_WRITTEN={}".format(len(control_rows)),
        "STRONG_DENSITY_FIELD_ROWS={}".format(len(strong_control_rows)),
        "REFERENCE_DIAGNOSTIC_ROWS={}".format(len(reference_diag_rows)),
        "VEGETATION_MATERIAL_ROWS={}".format(len(material_rows)),
        "",
        "TOP CONTROL FIELDS:"
    ]
    report.extend("{} [{}] = {}".format(k[0], k[1], v) for k, v in field_counts.most_common(100))
    report += ["", "TOP BUNDLES BY CONTROL EVIDENCE:"]
    for b, v in sorted(bundle_stats.items(), key=lambda x: (x[1]["control_records"], x[1]["named_hits"]), reverse=True)[:100]:
        report.append("{} | named={} | names={} | controls={} | renderer_records={}".format(
            b, v["named_records"], v["named_hits"], v["control_records"], v["renderer_records"]
        ))
    report += ["", "TOP RENDERER / MATERIAL LINKS:"]
    for row in links[:500]:
        report.append("{} | GO={} ({}) | {}={} | materials={} | shaders={}".format(
            row["bundle"], row["gameobject_path_id"], row["gameobject_name"],
            row["component_type"], row["component_path_id"],
            row["material_names"], row["shader_path_ids"]
        ))
    (OUT / "00_ANALYSIS_REPORT.txt").write_text("\n".join(report) + "\n", encoding="utf-8")
    print("ANALYSIS_DONE=TRUE", flush=True)
    print("REPORT=" + str(OUT / "00_ANALYSIS_REPORT.txt"), flush=True)
    print("LINKS=" + str(len(links)), flush=True)

if __name__ == "__main__":
    main()
