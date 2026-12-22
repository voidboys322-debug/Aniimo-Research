import sys, json, re, csv, gzip, hashlib, traceback
from pathlib import Path
from collections import Counter

root = Path(sys.argv[1])
out = Path(sys.argv[2])

import UnityPy

name_re = re.compile(
    r"grass|foliage|vegetation|tree|bush|plant|reed|lavender|"
    r"shrub|flower|xrender|meshdata|compressedmesh",
    re.I
)

field_re = re.compile(
    r"density|grass|foliage|vegetation|instance|cull|scatter|"
    r"detail|lod|spawn|generate|seed|radius|distance|amount|"
    r"count|draw|renderer|wind|blade|patch|prototype|mesh|"
    r"chunk|reference|bounds|batch|material",
    re.I
)

special_types = {
    "MonoBehaviour", "TextAsset", "AssetBundle",
    "ScriptableObject", "MonoScript", "Material"
}

bundles = sorted(
    list(root.glob("mexp_xrendermeshdata_pc_exasset_*.uab")) +
    list(root.glob("ae_xren_xrendermes_pc_*.uab"))
)

mesh_bundles = list(root.glob("mexp_xrendermeshdata_pc_exasset_*.uab"))
if len(mesh_bundles) != 8:
    raise RuntimeError(
        "Esperados 8 pacotes mexp_xrendermeshdata_pc_exasset; encontrados "
        + str(len(mesh_bundles))
    )

if not bundles:
    raise RuntimeError("Nenhum bundle encontrado.")

def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024*1024), b""):
            h.update(block)
    return h.hexdigest()

def get_name(obj):
    try:
        return str(obj.peek_name() or "")
    except Exception:
        return ""

def safe(v, limit=500):
    try:
        s = json.dumps(v, ensure_ascii=False, default=str)
    except Exception:
        s = str(v)
    return s[:limit] + ("..." if len(s) > limit else "")

def walk(v, path="$", found=None, depth=0):
    if found is None:
        found = []
    if depth > 18:
        return found

    if isinstance(v, dict):
        for k, x in v.items():
            key = str(k)
            p = path + "." + key
            if field_re.search(key):
                found.append({
                    "kind": "FIELD",
                    "path": p,
                    "value": safe(x)
                })
            walk(x, p, found, depth+1)

    elif isinstance(v, (list, tuple)):
        for i, x in enumerate(v[:1000]):
            walk(x, path + "[" + str(i) + "]", found, depth+1)

    elif isinstance(v, str) and name_re.search(v):
        found.append({
            "kind": "STRING",
            "path": path,
            "value": v[:500]
        })

    return found

report = [
    "ANIIMO - XRENDER MESHDATA SCAN",
    "UNITYPY=" + str(getattr(UnityPy, "__version__", "unknown")),
    "ROOT=" + str(root),
    "BUNDLES=" + str(len(bundles)),
    ""
]

index = []
matches = []
type_counts = Counter()
bundle_summaries = []

for n, path in enumerate(bundles, 1):
    print("[{}/{}] {}".format(n, len(bundles), path.name))

    before = digest(path)
    env = UnityPy.load(str(path))
    objects = list(env.objects)

    summary = {
        "bundle": path.name,
        "size": path.stat().st_size,
        "sha256_before": before,
        "objects": len(objects),
        "parsed": 0,
        "errors": 0,
        "matches": 0
    }

    report.extend([
        "="*75,
        "BUNDLE=" + path.name,
        "SIZE=" + str(path.stat().st_size),
        "OBJECTS=" + str(len(objects))
    ])

    for obj in objects:
        typ = str(getattr(obj.type, "name", obj.type))
        name = get_name(obj)
        type_counts[typ] += 1

        row = {
            "bundle": path.name,
            "path_id": str(getattr(obj, "path_id", "")),
            "type": typ,
            "name": name
        }
        index.append(row)

        should_parse = (
            typ in special_types or
            bool(name_re.search(name))
        )

        if not should_parse:
            continue

        try:
            tree = obj.read_typetree()
            summary["parsed"] += 1
            hits = walk(tree)

            name_hit = bool(name_re.search(name))
            include = bool(hits) or name_hit or typ in special_types

            if not include:
                continue

            summary["matches"] += 1

            record = {
                **row,
                "matched_fields": hits[:150]
            }

            # Mantém o typetree completo de componentes e textos.
            # Evita serializar grandes buffers de malha.
            if typ in special_types:
                encoded = json.dumps(
                    tree, ensure_ascii=False, default=str
                )
                if len(encoded) <= 250000:
                    record["full_typetree"] = json.loads(encoded)
                else:
                    record["full_typetree_size"] = len(encoded)

            matches.append(record)

            report.extend([
                "",
                "OBJECT=" + (name or "(sem nome)"),
                "TYPE=" + typ,
                "PATH_ID=" + row["path_id"],
                "HITS=" + str(len(hits))
            ])

            for h in hits[:25]:
                report.append(
                    "  " + h["kind"] + " " + h["path"] +
                    " = " + h["value"]
                )

        except Exception as e:
            summary["errors"] += 1
            row["parse_error"] = str(e)[:500]

    after = digest(path)
    summary["sha256_after"] = after
    summary["unchanged"] = before == after
    bundle_summaries.append(summary)

    report.extend([
        "",
        "PARSED=" + str(summary["parsed"]),
        "ERRORS=" + str(summary["errors"]),
        "MATCHES=" + str(summary["matches"]),
        "INPUT_UNCHANGED=" + str(summary["unchanged"]),
        ""
    ])

report.extend([
    "="*75,
    "========== SUMMARY ==========",
    "TOTAL_OBJECTS=" + str(len(index)),
    "TOTAL_MATCH_RECORDS=" + str(len(matches)),
    "TOTAL_PARSE_ERRORS=" + str(sum(x["errors"] for x in bundle_summaries)),
    "",
    "========== OBJECT TYPES =========="
])

for typ, count in type_counts.most_common():
    report.append(typ + "=" + str(count))

report.extend(["", "========== BUNDLE SUMMARY =========="])

for x in bundle_summaries:
    report.append(json.dumps(x, ensure_ascii=False))

report.append("")
report.append("END")

with gzip.open(out / "01_OBJECT_INDEX.csv.gz", "wt",
               encoding="utf-8", newline="") as f:
    w = csv.DictWriter(
        f, fieldnames=["bundle","path_id","type","name"],
        extrasaction="ignore"
    )
    w.writeheader()
    w.writerows(index)

with gzip.open(out / "02_MATCHES.json.gz", "wt",
               encoding="utf-8") as f:
    json.dump(matches, f, ensure_ascii=False, separators=(",",":"))

(out / "00_REPORT.txt").write_text(
    "\n".join(report), encoding="utf-8"
)

print("")
print("BUNDLES=" + str(len(bundles)))
print("OBJECTS=" + str(len(index)))
print("MATCH_RECORDS=" + str(len(matches)))
print("PARSE_ERRORS=" + str(sum(x["errors"] for x in bundle_summaries)))
print("REPORT=" + str(out / "00_REPORT.txt"))
