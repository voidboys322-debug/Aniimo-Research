import argparse
import csv
import gzip
import hashlib
import json
import re
import sys
import traceback
from collections import Counter
from pathlib import Path

import UnityPy

NAME_RE = re.compile(r"grass|foliage|vegetation|tree|bush|plant|reed|shrub|flower|blade|turf|lawn", re.I)
FIELD_RE = re.compile(r"grass|foliage|vegetation|density|instance|cull|scatter|detail|lod|spawn|generate|seed|radius|distance|amount|count|draw|renderer|wind|blade|patch|prototype|mesh|chunk|reference|bounds|batch|material|terrain|splat|detailprototype", re.I)
PARSE_TYPES = {
    "GameObject", "Transform", "MeshRenderer", "MeshFilter", "Material",
    "MonoBehaviour", "ScriptableObject", "Terrain", "TerrainData",
    "TerrainCollider", "ParticleSystemRenderer", "LODGroup", "PrefabInstance"
}
RENDER_TYPES = {"GameObject", "Transform", "MeshRenderer", "MeshFilter", "Material", "Terrain", "TerrainData", "ParticleSystemRenderer", "LODGroup", "PrefabInstance"}

def safe_name(obj):
    try:
        return str(obj.peek_name() or "")
    except Exception:
        return ""

def norm(v, depth=0):
    if depth > 24:
        return "<MAX_DEPTH>"
    if v is None or isinstance(v, (str, int, float, bool)):
        return v
    if isinstance(v, bytes):
        return {"bytes": len(v), "sha256": hashlib.sha256(v).hexdigest()}
    if isinstance(v, dict):
        return {str(k): norm(x, depth + 1) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [norm(x, depth + 1) for x in v[:5000]]
    if hasattr(v, "m_PathID"):
        try:
            return {
                "file_id": int(getattr(v, "m_FileID", 0)),
                "path_id": int(getattr(v, "m_PathID", 0)),
                "type": type(v).__name__
            }
        except Exception:
            pass
    if hasattr(v, "path_id"):
        try:
            return {"path_id": int(v.path_id), "type": type(v).__name__}
        except Exception:
            pass
    return str(v)[:500]

def walk_hits(v, path="$", hits=None, depth=0):
    if hits is None:
        hits = []
    if depth > 18 or len(hits) >= 300:
        return hits
    if isinstance(v, dict):
        for k, x in v.items():
            key = str(k)
            p = path + "." + key
            if FIELD_RE.search(key):
                hits.append({"kind": "FIELD", "path": p, "value": json.dumps(norm(x), ensure_ascii=False)[:900]})
            walk_hits(x, p, hits, depth + 1)
    elif isinstance(v, (list, tuple)):
        for i, x in enumerate(v[:2000]):
            walk_hits(x, path + "[" + str(i) + "]", hits, depth + 1)
    elif isinstance(v, str) and NAME_RE.search(v):
        hits.append({"kind": "STRING", "path": path, "value": v[:900]})
    return hits

def compact_tree(typ, tree):
    if not isinstance(tree, dict):
        return norm(tree)
    if typ in {"MeshRenderer", "MeshFilter", "GameObject", "Transform", "Material", "Terrain", "TerrainCollider", "ParticleSystemRenderer", "LODGroup", "PrefabInstance"}:
        return norm(tree)
    # For behaviour/scriptable objects, keep only identity, reference, and vegetation-related fields.
    out = {}
    for k, v in tree.items():
        if FIELD_RE.search(str(k)) or str(k) in {
            "m_Name", "m_GameObject", "m_Script", "m_Enabled", "m_Component",
            "m_Father", "m_Children", "m_Materials", "m_Mesh", "m_Shader",
            "m_TreePrototypes", "m_DetailPrototypes", "m_TerrainData"
        }:
            out[str(k)] = norm(v)
    return out

def main():
    ap = argparse.ArgumentParser(description="Read-only UnityPy inventory of Aniimo grass/foliage renderer and asset references.")
    ap.add_argument("--root", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    root = Path(args.root)
    out = Path(args.out)
    if not root.is_dir():
        raise SystemExit("ROOT_NOT_FOUND=" + str(root))
    out.mkdir(parents=True, exist_ok=True)
    bundles = sorted(root.glob("*.uab"))
    if not bundles:
        raise SystemExit("NO_UAB_BUNDLES_FOUND")
    type_counts = Counter()
    bundle_rows = []
    renderer_rows = []
    named_rows = []
    parse_errors = 0
    parsed = 0

    print("ANIIMO_RENDERER_MAP_READ_ONLY=TRUE", flush=True)
    print("UNITYPY=" + str(getattr(UnityPy, "__version__", "unknown")), flush=True)
    print("BUNDLES=" + str(len(bundles)), flush=True)

    for n, bundle in enumerate(bundles, 1):
        row = {"bundle": bundle.name, "size": bundle.stat().st_size, "objects": 0, "parsed": 0, "errors": 0, "renderer_records": 0, "named_records": 0}
        try:
            env = UnityPy.load(str(bundle))
            objects = list(env.objects)
            row["objects"] = len(objects)
            for obj in objects:
                typ = str(getattr(getattr(obj, "type", None), "name", getattr(obj, "type", "UNKNOWN")))
                type_counts[typ] += 1
                name = safe_name(obj)
                name_hit = bool(NAME_RE.search(name))
                if typ not in PARSE_TYPES and not name_hit:
                    continue
                try:
                    tree = obj.read_typetree()
                    parsed += 1
                    row["parsed"] += 1
                    hits = walk_hits(tree)
                    if typ in RENDER_TYPES:
                        record = {
                            "bundle": bundle.name, "path_id": int(getattr(obj, "path_id", 0)),
                            "type": typ, "name": name, "tree": compact_tree(typ, tree)
                        }
                        renderer_rows.append(record)
                        row["renderer_records"] += 1
                    if name_hit or hits:
                        record = {
                            "bundle": bundle.name, "path_id": int(getattr(obj, "path_id", 0)),
                            "type": typ, "name": name, "hits": hits[:100],
                            "selected_tree": compact_tree(typ, tree)
                        }
                        named_rows.append(record)
                        row["named_records"] += 1
                except Exception as exc:
                    parse_errors += 1
                    row["errors"] += 1
                    if row["errors"] <= 10:
                        named_rows.append({
                            "bundle": bundle.name, "path_id": int(getattr(obj, "path_id", 0)),
                            "type": typ, "name": name, "parse_error": repr(exc)[:700]
                        })
        except Exception as exc:
            row["bundle_error"] = repr(exc)[:1000]
            row["errors"] += 1
            parse_errors += 1
        bundle_rows.append(row)
        if n == 1 or n % 100 == 0 or n == len(bundles):
            print("[{}/{}] parsed={} errors={} renderer_records={} named_records={}".format(
                n, len(bundles), parsed, parse_errors, len(renderer_rows), len(named_rows)
            ), flush=True)

    with gzip.open(out / "01_RENDERER_MAP.jsonl.gz", "wt", encoding="utf-8") as f:
        for record in renderer_rows:
            f.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
    with gzip.open(out / "02_NAMED_MATCHES.jsonl.gz", "wt", encoding="utf-8") as f:
        for record in named_rows:
            f.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
    with (out / "03_BUNDLE_SUMMARY.csv").open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=sorted({k for r in bundle_rows for k in r.keys()}))
        w.writeheader()
        w.writerows(bundle_rows)
    with (out / "04_TYPE_COUNTS.csv").open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["type", "count"])
        w.writerows(type_counts.most_common())

    report = [
        "ANIIMO GRASS / FOLIAGE RENDERER REFERENCE MAP",
        "READ_ONLY=True",
        "UNITYPY=" + str(getattr(UnityPy, "__version__", "unknown")),
        "ROOT=" + str(root),
        "BUNDLES=" + str(len(bundles)),
        "OBJECTS=" + str(sum(x["objects"] for x in bundle_rows)),
        "OBJECTS_PARSED=" + str(parsed),
        "PARSE_ERRORS=" + str(parse_errors),
        "RENDERER_REFERENCE_RECORDS=" + str(len(renderer_rows)),
        "NAMED_OR_FIELD_MATCH_RECORDS=" + str(len(named_rows)),
        "OUTPUTS=01_RENDERER_MAP.jsonl.gz;02_NAMED_MATCHES.jsonl.gz;03_BUNDLE_SUMMARY.csv;04_TYPE_COUNTS.csv",
        "",
        "TOP OBJECT TYPES:"
    ]
    report.extend("{}={}".format(k, v) for k, v in type_counts.most_common(60))
    report += ["", "BUNDLES WITH MATCHES:"]
    report.extend("{} | renderers={} | named={} | errors={}".format(
        x["bundle"], x["renderer_records"], x["named_records"], x["errors"]
    ) for x in bundle_rows if x["renderer_records"] or x["named_records"] or x["errors"])
    (out / "00_REPORT.txt").write_text("\n".join(report) + "\n", encoding="utf-8")
    print("DONE=TRUE", flush=True)
    print("OBJECTS=" + str(sum(x["objects"] for x in bundle_rows)), flush=True)
    print("OBJECTS_PARSED=" + str(parsed), flush=True)
    print("PARSE_ERRORS=" + str(parse_errors), flush=True)
    print("RENDERER_REFERENCE_RECORDS=" + str(len(renderer_rows)), flush=True)
    print("NAMED_OR_FIELD_MATCH_RECORDS=" + str(len(named_rows)), flush=True)
    print("REPORT=" + str(out / "00_REPORT.txt"), flush=True)

if __name__ == "__main__":
    main()
