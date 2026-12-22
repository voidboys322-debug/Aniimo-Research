import sys, os, re, json, hashlib, traceback
from pathlib import Path

root = Path(sys.argv[1])
out = Path(sys.argv[2])

try:
    import UnityPy
except Exception as e:
    print("ERRO_IMPORT_UNITYPY=" + str(e))
    sys.exit(2)

pattern = re.compile(
    r"grass|foliage|vegetation|density|instance|cull|scatter|detail|"
    r"lod|batch|xrender|wind|blade|patch|chunk|tree|draw",
    re.I
)

target_types = {
    "MonoBehaviour",
    "TextAsset",
    "GameObject",
    "AssetBundle",
    "MonoScript"
}

files = set()
for pat in (
    "ar_leve_xrenderdat_xchunk_*.uab",
    "mexp_xrenderchunkdata_*.uab",
    "ae_xren_xrendermes_pc_*.uab"
):
    files.update(root.glob(pat))

files = sorted(files)

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024*1024), b""):
            h.update(block)
    return h.hexdigest()

def typename(obj):
    try:
        return obj.type.name
    except Exception:
        return str(getattr(obj, "type", "UNKNOWN"))

def objname(obj):
    try:
        return str(obj.peek_name() or "")
    except Exception:
        return ""

def walk(value, path="$", hits=None):
    if hits is None:
        hits = []

    if isinstance(value, dict):
        for k, v in value.items():
            key = str(k)
            child = path + "." + key

            if pattern.search(key):
                try:
                    preview = json.dumps(v, ensure_ascii=False, default=str)
                except Exception:
                    preview = str(v)

                hits.append({
                    "path": child,
                    "kind": "FIELD_NAME",
                    "value": preview[:1000]
                })

            walk(v, child, hits)

    elif isinstance(value, (list, tuple)):
        for i, v in enumerate(value):
            walk(v, path + "[" + str(i) + "]", hits)

    elif isinstance(value, str):
        if pattern.search(value):
            hits.append({
                "path": path,
                "kind": "STRING_VALUE",
                "value": value[:1000]
            })

    return hits

report = []
index = []
matches = []

report.append("ANIIMO - XRENDER CHUNK DATA SCAN")
report.append("UNITYPY=" + str(getattr(UnityPy, "__version__", "unknown")))
report.append("ROOT=" + str(root))
report.append("BUNDLES_FOUND=" + str(len(files)))
report.append("")

for n, path in enumerate(files, 1):
    print("[{}/{}] {}".format(n, len(files), path.name))

    entry = {
        "bundle": path.name,
        "size": path.stat().st_size,
        "sha256_before": sha256(path),
        "objects": 0,
        "parsed": 0,
        "errors": 0,
        "hits": 0
    }

    report.append("=" * 80)
    report.append("BUNDLE=" + path.name)
    report.append("SIZE=" + str(entry["size"]))

    try:
        env = UnityPy.load(str(path))
        objects = list(env.objects)
        entry["objects"] = len(objects)

        report.append("OBJECT_COUNT=" + str(len(objects)))

        for obj in objects:
            typ = typename(obj)
            name = objname(obj)

            row = {
                "bundle": path.name,
                "path_id": str(getattr(obj, "path_id", "")),
                "type": typ,
                "name": name
            }

            should_parse = (
                typ in target_types or
                bool(pattern.search(name))
            )

            if not should_parse:
                index.append(row)
                continue

            try:
                tree = obj.read_typetree()
                entry["parsed"] += 1

                hits = walk(tree)
                row["hits"] = len(hits)
                row["top_fields"] = (
                    list(tree.keys())[:100]
                    if isinstance(tree, dict) else []
                )

                if hits or pattern.search(name):
                    entry["hits"] += len(hits)

                    record = {
                        **row,
                        "matched_fields": hits[:50]
                    }

                    try:
                        full = json.dumps(
                            tree,
                            ensure_ascii=False,
                            default=str
                        )

                        if len(full) <= 150000:
                            record["full_typetree"] = json.loads(full)
                        else:
                            record["full_typetree"] = (
                                "OMITTED_SIZE_" + str(len(full))
                            )
                    except Exception:
                        pass

                    matches.append(record)

                    report.append("")
                    report.append("OBJECT=" + name)
                    report.append("TYPE=" + typ)
                    report.append("PATH_ID=" + row["path_id"])
                    report.append("MATCH_COUNT=" + str(len(hits)))
                    report.append("TOP_FIELDS=" + json.dumps(
                        row["top_fields"], ensure_ascii=False
                    ))

                    for hit in hits[:20]:
                        report.append(
                            "HIT " + hit["kind"] + " " +
                            hit["path"] + " = " + hit["value"]
                        )

            except Exception as e:
                entry["errors"] += 1
                row["parse_error"] = str(e)[:500]

            index.append(row)

    except Exception as e:
        entry["bundle_error"] = str(e)
        report.append("BUNDLE_ERROR=" + str(e))

    entry["sha256_after"] = sha256(path)
    entry["unchanged"] = (
        entry["sha256_before"] == entry["sha256_after"]
    )

    report.append("OBJECTS_PARSED=" + str(entry["parsed"]))
    report.append("OBJECT_ERRORS=" + str(entry["errors"]))
    report.append("MATCHED_FIELDS=" + str(entry["hits"]))
    report.append("INPUT_UNCHANGED=" + str(entry["unchanged"]))
    report.append("")

    index.append({"BUNDLE_SUMMARY": entry})

report.append("=" * 80)
report.append("TOTAL_OBJECTS=" + str(sum(
    x.get("objects", 0) for x in index if "BUNDLE_SUMMARY" in x
)))
report.append("TOTAL_MATCHES=" + str(len(matches)))
report.append("")

# Save complete structured results separately.
(out / "01_INDEX.json").write_text(
    json.dumps(index, ensure_ascii=False, indent=2),
    encoding="utf-8"
)

(out / "02_MATCHES.json").write_text(
    json.dumps(matches, ensure_ascii=False, indent=2),
    encoding="utf-8"
)

# Limit clipboard report size without losing the detailed JSON files.
text = "\n".join(report)
if len(text) > 180000:
    text = text[:180000] + "\nREPORT_TRUNCATED=SEE_01_INDEX_AND_02_MATCHES"

(out / "00_REPORT.txt").write_text(text, encoding="utf-8")

print("")
print("BUNDLES=" + str(len(files)))
print("MATCHED_OBJECTS=" + str(len(matches)))
print("REPORT=" + str(out / "00_REPORT.txt"))
print("INDEX=" + str(out / "01_INDEX.json"))
print("MATCHES=" + str(out / "02_MATCHES.json"))
