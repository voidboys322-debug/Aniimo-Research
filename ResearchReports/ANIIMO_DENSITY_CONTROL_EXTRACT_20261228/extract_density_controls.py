import csv
import gzip
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path("ResearchReports/ANIIMO_RENDERER_MAP_RESILIENT_20261228/RESULTS_20261228_170016_806")
OUT = Path("ResearchReports/ANIIMO_DENSITY_CONTROL_EXTRACT_20261228")
CONTROL_RE = re.compile(
    r"^(?:drawGrass|drawVegetation|m_GrassCullDistance|m_TreeCullDistance|"
    r"m_ImpostorCullDistance|m_EnableGrassProxyShadow|m_BladeCount|"
    r"m_BladeCurvature|m_BladeRotation|m_GrowDensity|m_MeshSpawnDensity|"
    r"m_PlantDensity|densityCurve|segmentsDensity|m_CullDst|"
    r"m_DefaultGroupVegetationIndices|m_DetailPrototypes|m_TreePrototypes|"
    r"m_WavingGrassStrength|m_WavingGrassAmount|m_DetailScatterMode|"
    r"m_SpawnParamsList|m_GrassFadeCurve|m_EnableGrass|m_EnableVegetation|"
    r"m_VegetationDensity|m_GrassDensity|m_TreeDensity|m_PlantDensityScale|"
    r"m_GrassDensityScale|m_VegetationDensityScale|spawnCount|spawnRate)$",
    re.I
)
PRIORITY = {
    "drawgrass": 1, "drawvegetation": 1,
    "m_growdensity": 2, "m_plantdensity": 2, "m_meshspawndensity": 2,
    "m_vegetationdensity": 2, "m_grassdensity": 2,
    "m_vegetationdensityscale": 2, "m_grassdensityscale": 2,
    "m_plantdensityscale": 2,
    "m_grassculldistance": 3, "m_treeculldistance": 3,
    "m_impostorculldistance": 3, "m_culldst": 3,
    "m_bladecount": 3, "m_bladecurvature": 4, "m_bladerotation": 4,
    "m_detailprototypes": 4, "m_treeprototypes": 4,
    "m_wavinggrassamount": 4, "m_wavinggrassstrength": 4,
    "m_detailscattermode": 4
}

def records():
    files = sorted(ROOT.glob("02_NAMED_MATCHES_*.jsonl.gz"))
    if not files:
        raise SystemExit("NAMED_MATCH_SHARDS_NOT_FOUND")
    for path in files:
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
            for line_no, line in enumerate(f, 1):
                if not line.strip():
                    continue
                try:
                    yield json.loads(line), path.name, line_no
                except Exception as exc:
                    yield {"_error": repr(exc)}, path.name, line_no

def write_csv(path, fields, rows):
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)

def main():
    OUT.mkdir(parents=True, exist_ok=True)
    rows = []
    counts = Counter()
    values = defaultdict(Counter)
    types = defaultdict(Counter)
    bundles = defaultdict(Counter)
    read_count = 0
    parse_errors = 0

    print("MODE=EXACT_VEGETATION_DENSITY_FIELD_EXTRACTION", flush=True)
    print("SOURCE_NAMED_SHARDS=" + ";".join(p.name for p in sorted(ROOT.glob("02_NAMED_MATCHES_*.jsonl.gz"))), flush=True)

    for rec, source, line_no in records():
        read_count += 1
        if "_error" in rec:
            parse_errors += 1
            continue
        bundle = str(rec.get("bundle", ""))
        typ = str(rec.get("type", ""))
        name = str(rec.get("name", ""))
        path_id = rec.get("path_id", "")
        hits = rec.get("hits", []) or []
        for hit in hits:
            field_path = str(hit.get("path", ""))
            field = field_path.rsplit(".", 1)[-1]
            if field.startswith("$"):
                field = field.rsplit(".", 1)[-1]
            if not CONTROL_RE.match(field):
                continue
            value = str(hit.get("value", ""))[:1500]
            kind = str(hit.get("kind", ""))
            key = field.lower()
            row = {
                "priority": PRIORITY.get(key, 9),
                "field": field,
                "value": value,
                "bundle": bundle,
                "path_id": path_id,
                "type": typ,
                "object_name": name,
                "field_path": field_path,
                "evidence_kind": kind,
                "source_shard": source,
                "source_line": line_no
            }
            rows.append(row)
            counts[field] += 1
            values[field][value] += 1
            types[field][typ] += 1
            bundles[field][bundle] += 1
        if read_count % 250000 == 0:
            print("NAMED_RECORDS_SCANNED={}".format(read_count), flush=True)

    rows.sort(key=lambda x: (x["priority"], x["field"].lower(), x["bundle"], x["path_id"]))
    fields = ["priority","field","value","bundle","path_id","type","object_name","field_path","evidence_kind","source_shard","source_line"]
    write_csv(OUT / "01_EXACT_DENSITY_CONTROL_CANDIDATES.csv", fields, rows)

    freq_rows = []
    for field, count in counts.most_common():
        for value, n in values[field].most_common(30):
            freq_rows.append({
                "field": field, "occurrences": count, "value_occurrences": n,
                "value": value,
                "types": " | ".join("{}:{}".format(k,v) for k,v in types[field].most_common(8)),
                "bundles": " | ".join("{}:{}".format(k,v) for k,v in bundles[field].most_common(12))
            })
    write_csv(OUT / "02_CONTROL_VALUE_FREQUENCY.csv",
              ["field","occurrences","value_occurrences","value","types","bundles"],
              freq_rows)

    toggles = [r for r in rows if r["field"].lower() in {"drawgrass","drawvegetation"}]
    density = [r for r in rows if r["field"].lower() in {
        "m_growdensity","m_plantdensity","m_meshspawndensity",
        "m_vegetationdensity","m_grassdensity","m_vegetationdensityscale",
        "m_grassdensityscale","m_plantdensityscale"
    }]
    culling = [r for r in rows if r["priority"] == 3]
    write_csv(OUT / "03_DRAW_TOGGLE_CANDIDATES.csv", fields, toggles)
    write_csv(OUT / "04_DENSITY_VALUE_CANDIDATES.csv", fields, density)
    write_csv(OUT / "05_CULL_AND_BLADE_CANDIDATES.csv", fields, culling)

    report = [
        "ANIIMO VEGETATION DENSITY CONTROL EXTRACTION",
        "SOURCE_COMMIT=1c075c0e924800be710343343a423872536ca067",
        "NAMED_MATCH_RECORDS_SCANNED={}".format(read_count),
        "JSON_PARSE_ERRORS={}".format(parse_errors),
        "EXACT_CONTROL_ROWS={}".format(len(rows)),
        "DRAW_TOGGLE_ROWS={}".format(len(toggles)),
        "DENSITY_ROWS={}".format(len(density)),
        "CULL_OR_BLADE_ROWS={}".format(len(culling)),
        "",
        "CONTROL FIELD COUNTS:"
    ]
    report.extend("{}={}".format(k,v) for k,v in counts.most_common())
    report += ["", "PRIORITY 1-2 CANDIDATES:"]
    for row in rows:
        if row["priority"] <= 2:
            report.append("{} | {} | value={} | bundle={} | path_id={} | type={} | name={}".format(
                row["priority"], row["field"], row["value"], row["bundle"],
                row["path_id"], row["type"], row["object_name"]
            ))
    report += ["", "OUTPUTS=01_EXACT_DENSITY_CONTROL_CANDIDATES.csv;02_CONTROL_VALUE_FREQUENCY.csv;03_DRAW_TOGGLE_CANDIDATES.csv;04_DENSITY_VALUE_CANDIDATES.csv;05_CULL_AND_BLADE_CANDIDATES.csv"]
    (OUT / "00_DENSITY_CONTROL_REPORT.txt").write_text("\n".join(report)+"\n",encoding="utf-8")
    print("DENSITY_EXTRACTION_DONE=TRUE", flush=True)
    print("EXACT_CONTROL_ROWS={}".format(len(rows)), flush=True)
    print("DRAW_TOGGLE_ROWS={}".format(len(toggles)), flush=True)
    print("DENSITY_ROWS={}".format(len(density)), flush=True)
    print("REPORT=" + str(OUT / "00_DENSITY_CONTROL_REPORT.txt"), flush=True)

if __name__ == "__main__":
    main()
