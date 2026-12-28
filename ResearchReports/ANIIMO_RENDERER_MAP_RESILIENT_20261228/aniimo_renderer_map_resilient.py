import argparse
import csv
import gc
import gzip
import hashlib
import json
import re
import shutil
import subprocess
import sys
import uuid
from collections import Counter
from pathlib import Path

NAME_RE = re.compile(r"grass|foliage|vegetation|tree|bush|plant|reed|shrub|flower|blade|turf|lawn", re.I)
FIELD_RE = re.compile(r"grass|foliage|vegetation|density|instance|cull|scatter|detail|lod|spawn|generate|seed|radius|distance|amount|count|draw|renderer|wind|blade|patch|prototype|mesh|chunk|reference|bounds|batch|material|terrain|splat|detailprototype", re.I)
PARSE_TYPES = {
    "GameObject", "Transform", "MeshRenderer", "MeshFilter", "Material",
    "MonoBehaviour", "ScriptableObject", "Terrain", "TerrainData",
    "TerrainCollider", "ParticleSystemRenderer", "LODGroup", "PrefabInstance"
}
RENDER_TYPES = {"GameObject", "Transform", "MeshRenderer", "MeshFilter", "Material", "Terrain", "TerrainData", "ParticleSystemRenderer", "LODGroup", "PrefabInstance"}
BUNDLE_FIELDS = ["index", "bundle", "size", "objects", "parsed", "errors", "renderer_records", "named_records", "bundle_error"]
WORKER_MAX_BYTES = 85_000_000
FINAL_SHARD_MAX_BYTES = 90_000_000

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
    out = {}
    for k, v in tree.items():
        if FIELD_RE.search(str(k)) or str(k) in {
            "m_Name", "m_GameObject", "m_Script", "m_Enabled", "m_Component",
            "m_Father", "m_Children", "m_Materials", "m_Mesh", "m_Shader",
            "m_TreePrototypes", "m_DetailPrototypes", "m_TerrainData"
        }:
            out[str(k)] = norm(v)
    return out

def load_bundles(root):
    return sorted(Path(root).glob("*.uab"))

def worker(args):
    import UnityPy

    root = Path(args.root)
    bundles = load_bundles(root)
    start = args.worker_start
    end = args.worker_end
    if start < 0 or end <= start or end > len(bundles):
        raise SystemExit("INVALID_WORKER_RANGE={}:{}".format(start, end))

    part = Path(args.part_out)
    part.mkdir(parents=True, exist_ok=True)
    renderer_path = part / "01_RENDERER_MAP.jsonl.gz"
    named_path = part / "02_NAMED_MATCHES.jsonl.gz"
    summary_path = part / "03_BUNDLE_SUMMARY.csv"
    types_path = part / "04_TYPE_COUNTS.csv"

    type_counts = Counter()
    bundle_rows = []
    totals = {"objects": 0, "parsed": 0, "errors": 0, "renderer_records": 0, "named_records": 0}

    print("WORKER_RANGE={}..{}".format(start, end - 1), flush=True)
    print("UNITYPY=" + str(getattr(UnityPy, "__version__", "unknown")), flush=True)

    with gzip.open(renderer_path, "wt", encoding="utf-8") as renderer_file, \
         gzip.open(named_path, "wt", encoding="utf-8") as named_file:
        for index in range(start, end):
            bundle = bundles[index]
            row = {
                "index": index, "bundle": bundle.name, "size": bundle.stat().st_size,
                "objects": 0, "parsed": 0, "errors": 0, "renderer_records": 0,
                "named_records": 0, "bundle_error": ""
            }
            env = None
            objects = None
            obj = None
            tree = None
            hits = None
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
                        row["parsed"] += 1
                        totals["parsed"] += 1
                        hits = walk_hits(tree)
                        path_id = int(getattr(obj, "path_id", 0))
                        if typ in RENDER_TYPES:
                            record = {
                                "bundle": bundle.name, "path_id": path_id,
                                "type": typ, "name": name, "tree": compact_tree(typ, tree)
                            }
                            renderer_file.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
                            row["renderer_records"] += 1
                        if name_hit or hits:
                            record = {
                                "bundle": bundle.name, "path_id": path_id,
                                "type": typ, "name": name, "hits": hits[:100],
                                "selected_tree": compact_tree(typ, tree)
                            }
                            named_file.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
                            row["named_records"] += 1
                        tree = None
                        hits = None
                    except Exception as exc:
                        row["errors"] += 1
                        totals["errors"] += 1
                        if row["errors"] <= 10:
                            err_record = {
                                "bundle": bundle.name, "path_id": int(getattr(obj, "path_id", 0)),
                                "type": typ, "name": name, "parse_error": repr(exc)[:700]
                            }
                            named_file.write(json.dumps(err_record, ensure_ascii=False, separators=(",", ":")) + "\n")
                            row["named_records"] += 1
                totals["objects"] += row["objects"]
            except Exception as exc:
                row["bundle_error"] = repr(exc)[:1000]
                row["errors"] += 1
                totals["errors"] += 1
            finally:
                try:
                    del obj
                except Exception:
                    pass
                try:
                    del tree
                except Exception:
                    pass
                try:
                    del hits
                except Exception:
                    pass
                try:
                    del objects
                except Exception:
                    pass
                try:
                    del env
                except Exception:
                    pass

            totals["renderer_records"] += row["renderer_records"]
            totals["named_records"] += row["named_records"]
            bundle_rows.append(row)
            renderer_file.flush()
            named_file.flush()
            if (index - start + 1) % 10 == 0 or index + 1 == end:
                print("WORKER_PROGRESS={}/{} parsed={} errors={} renderer_records={} named_records={}".format(
                    index + 1, end, totals["parsed"], totals["errors"],
                    totals["renderer_records"], totals["named_records"]
                ), flush=True)
            gc.collect()

    with summary_path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=BUNDLE_FIELDS)
        writer.writeheader()
        writer.writerows(bundle_rows)

    with types_path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["type", "count"])
        writer.writerows(type_counts.most_common())

    meta = {
        "start": start, "end": end, "unitypy": str(getattr(UnityPy, "__version__", "unknown")),
        **totals,
        "bundle_count": len(bundle_rows)
    }
    marker_tmp = part / "DONE.json.tmp"
    marker_tmp.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    marker_tmp.replace(part / "DONE.json")
    print("WORKER_DONE_MARKER=TRUE", flush=True)
    print("WORKER_TOTALS=" + json.dumps(meta, separators=(",", ":")), flush=True)

def merge_gzip_parts(parts, part_name, prefix, out_dir, max_bytes):
    shard_index = 0
    shard_size = 0
    shard_path = None
    written = []
    for part in parts:
        source = part / part_name
        if not source.exists() or source.stat().st_size == 0:
            continue
        size = source.stat().st_size
        if size > max_bytes:
            raise RuntimeError("PART_STILL_OVER_LIMIT={} bytes={} path={}".format(part_name, size, source))
        if shard_path is None or (shard_size + size > max_bytes):
            shard_index += 1
            shard_size = 0
            shard_path = out_dir / "{}_{:04d}.jsonl.gz".format(prefix, shard_index)
        with source.open("rb") as src, shard_path.open("ab") as dst:
            shutil.copyfileobj(src, dst, length=1024 * 1024)
        shard_size += size
        written.append(shard_path.name)
    return written

def merge_csv(parts, part_name, dest, fields):
    with dest.open("w", encoding="utf-8-sig", newline="") as out_file:
        writer = csv.DictWriter(out_file, fieldnames=fields)
        writer.writeheader()
        for part in parts:
            source = part / part_name
            if not source.exists():
                continue
            with source.open("r", encoding="utf-8-sig", newline="") as in_file:
                reader = csv.DictReader(in_file)
                for row in reader:
                    writer.writerow({field: row.get(field, "") for field in fields})

def run_range(root, start, end, parts_root, crash_root, successful_parts, failed_bundles, scan_log):
    token = uuid.uuid4().hex[:8]
    part = parts_root / "PART_{:05d}_{:05d}_{}".format(start, end, token)
    part.mkdir(parents=True, exist_ok=True)
    cmd = [
        sys.executable, str(Path(__file__).resolve()),
        "--root", str(root),
        "--out", str(part),
        "--worker-start", str(start),
        "--worker-end", str(end),
        "--part-out", str(part)
    ]
    try:
        result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, encoding="utf-8", errors="replace")
        worker_log = result.stdout or ""
        marker = part / "DONE.json"
        valid = marker.exists()
        oversized = []
        if valid:
            oversized = [p for p in part.glob("*") if p.is_file() and p.stat().st_size > WORKER_MAX_BYTES]
        if valid and not oversized:
            meta = json.loads(marker.read_text(encoding="utf-8"))
            successful_parts.append((start, end, part))
            line = "RANGE_OK={}..{} exit={} parsed={} renderer={} named={}".format(
                start, end - 1, result.returncode, meta["parsed"],
                meta["renderer_records"], meta["named_records"]
            )
            scan_log.append(line)
            print(line, flush=True)
            if result.returncode != 0:
                scan_log.append("RANGE_EXIT_NONZERO_AFTER_DONE_MARKER={}..{}".format(start, end - 1))
            return
        reason = "NO_DONE_MARKER_EXIT={}".format(result.returncode)
        if oversized:
            reason = "OUTPUT_PART_OVER_LIMIT=" + ";".join("{}:{}".format(p.name, p.stat().st_size) for p in oversized)
        crash_file = crash_root / "CRASH_{:05d}_{:05d}_{}.txt".format(start, end, token)
        crash_file.write_text(
            "RANGE={}..{}\nREASON={}\nEXIT_CODE={}\n\n{}".format(start, end - 1, reason, result.returncode, worker_log),
            encoding="utf-8"
        )
        scan_log.append("RANGE_RETRY={}..{} reason={} log={}".format(start, end - 1, reason, crash_file.name))
        shutil.rmtree(part, ignore_errors=True)

        if end - start > 1:
            midpoint = start + (end - start) // 2
            print("RANGE_SPLIT={}..{} -> {}..{} + {}..{}".format(
                start, end - 1, start, midpoint - 1, midpoint, end - 1
            ), flush=True)
            run_range(root, start, midpoint, parts_root, crash_root, successful_parts, failed_bundles, scan_log)
            run_range(root, midpoint, end, parts_root, crash_root, successful_parts, failed_bundles, scan_log)
        else:
            bundle = load_bundles(root)[start]
            failed_bundles.append({
                "index": start, "bundle": bundle.name,
                "reason": reason, "crash_log": crash_file.name
            })
            print("BUNDLE_SKIPPED_AFTER_ISOLATION index={} bundle={} reason={}".format(
                start, bundle.name, reason
            ), flush=True)
            scan_log.append("BUNDLE_SKIPPED index={} bundle={} reason={}".format(start, bundle.name, reason))
    except Exception as exc:
        scan_log.append("DRIVER_ERROR_RANGE={}..{} error={}".format(start, end - 1, repr(exc)))
        if part.exists():
            shutil.rmtree(part, ignore_errors=True)
        if end - start > 1:
            midpoint = start + (end - start) // 2
            run_range(root, start, midpoint, parts_root, crash_root, successful_parts, failed_bundles, scan_log)
            run_range(root, midpoint, end, parts_root, crash_root, successful_parts, failed_bundles, scan_log)
        else:
            bundle = load_bundles(root)[start]
            failed_bundles.append({"index": start, "bundle": bundle.name, "reason": repr(exc), "crash_log": ""})

def parent_scan(args):
    root = Path(args.root)
    out = Path(args.out)
    if not root.is_dir():
        raise SystemExit("ROOT_NOT_FOUND=" + str(root))
    bundles = load_bundles(root)
    if not bundles:
        raise SystemExit("NO_UAB_BUNDLES_FOUND")
    out.mkdir(parents=True, exist_ok=True)
    parts_root = out / "_PARTS"
    crash_root = out / "CRASH_LOGS"
    if parts_root.exists():
        shutil.rmtree(parts_root)
    if crash_root.exists():
        shutil.rmtree(crash_root)
    parts_root.mkdir(parents=True)
    crash_root.mkdir(parents=True)

    print("ANIIMO_RENDERER_MAP_READ_ONLY=TRUE", flush=True)
    print("CRASH_ISOLATION=SUBPROCESS_CHUNKS_WITH_BINARY_SPLIT", flush=True)
    print("BUNDLES=" + str(len(bundles)), flush=True)
    print("BATCH_SIZE=" + str(args.batch_size), flush=True)

    successful_parts = []
    failed_bundles = []
    scan_log = [
        "ANIIMO RESILIENT RENDERER MAP",
        "READ_ONLY=True",
        "BUNDLES={}".format(len(bundles)),
        "BATCH_SIZE={}".format(args.batch_size),
        "WORKER_MAX_BYTES={}".format(WORKER_MAX_BYTES)
    ]

    for start in range(0, len(bundles), args.batch_size):
        end = min(start + args.batch_size, len(bundles))
        run_range(root, start, end, parts_root, crash_root,
                  successful_parts, failed_bundles, scan_log)
        completed = sum((b - a) for a, b, _ in successful_parts) + len(failed_bundles)
        print("OVERALL_PROGRESS={}/{} completed_or_isolated={}".format(
            min(end, len(bundles)), len(bundles), completed
        ), flush=True)

    successful_parts.sort(key=lambda x: x[0])
    part_dirs = [x[2] for x in successful_parts]
    renderer_shards = merge_gzip_parts(part_dirs, "01_RENDERER_MAP.jsonl.gz",
                                       "01_RENDERER_MAP", out, FINAL_SHARD_MAX_BYTES)
    named_shards = merge_gzip_parts(part_dirs, "02_NAMED_MATCHES.jsonl.gz",
                                    "02_NAMED_MATCHES", out, FINAL_SHARD_MAX_BYTES)
    merge_csv(part_dirs, "03_BUNDLE_SUMMARY.csv", out / "03_BUNDLE_SUMMARY.csv", BUNDLE_FIELDS)

    type_totals = Counter()
    stats = Counter()
    for part in part_dirs:
        meta = json.loads((part / "DONE.json").read_text(encoding="utf-8"))
        for key in ["objects", "parsed", "errors", "renderer_records", "named_records", "bundle_count"]:
            stats[key] += int(meta.get(key, 0))
        with (part / "04_TYPE_COUNTS.csv").open("r", encoding="utf-8-sig", newline="") as f:
            for row in csv.DictReader(f):
                type_totals[row["type"]] += int(row["count"])

    with (out / "04_TYPE_COUNTS.csv").open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["type", "count"])
        writer.writerows(type_totals.most_common())

    with (out / "05_FAILED_BUNDLES.csv").open("w", encoding="utf-8-sig", newline="") as f:
        fields = ["index", "bundle", "reason", "crash_log"]
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(failed_bundles)

    scan_log.extend([
        "SUCCESSFUL_RANGES={}".format(len(successful_parts)),
        "SKIPPED_BUNDLES={}".format(len(failed_bundles)),
        "OBJECTS={}".format(stats["objects"]),
        "OBJECTS_PARSED={}".format(stats["parsed"]),
        "PARSE_ERRORS={}".format(stats["errors"]),
        "RENDERER_REFERENCE_RECORDS={}".format(stats["renderer_records"]),
        "NAMED_OR_FIELD_MATCH_RECORDS={}".format(stats["named_records"])
    ])
    (out / "SCAN_LOG.txt").write_text("\n".join(scan_log) + "\n", encoding="utf-8")

    report = [
        "ANIIMO GRASS / FOLIAGE RENDERER REFERENCE MAP - RESILIENT SCAN",
        "READ_ONLY=True",
        "CRASH_ISOLATION=SUBPROCESS_CHUNKS_WITH_BINARY_SPLIT",
        "ROOT=" + str(root),
        "BUNDLES_TOTAL={}".format(len(bundles)),
        "BUNDLES_COMPLETED={}".format(stats["bundle_count"]),
        "BUNDLES_SKIPPED={}".format(len(failed_bundles)),
        "OBJECTS={}".format(stats["objects"]),
        "OBJECTS_PARSED={}".format(stats["parsed"]),
        "PARSE_ERRORS={}".format(stats["errors"]),
        "RENDERER_REFERENCE_RECORDS={}".format(stats["renderer_records"]),
        "NAMED_OR_FIELD_MATCH_RECORDS={}".format(stats["named_records"]),
        "RENDERER_SHARDS={}".format(";".join(renderer_shards)),
        "NAMED_SHARDS={}".format(";".join(named_shards)),
        "OTHER_OUTPUTS=03_BUNDLE_SUMMARY.csv;04_TYPE_COUNTS.csv;05_FAILED_BUNDLES.csv;SCAN_LOG.txt;CRASH_LOGS/",
        "",
        "TOP OBJECT TYPES:"
    ]
    report.extend("{}={}".format(k, v) for k, v in type_totals.most_common(60))
    report += ["", "BUNDLES WITH MATCHES:"]
    with (out / "03_BUNDLE_SUMMARY.csv").open("r", encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            if int(row["renderer_records"] or 0) or int(row["named_records"] or 0) or int(row["errors"] or 0):
                report.append("{} | renderers={} | named={} | errors={}".format(
                    row["bundle"], row["renderer_records"], row["named_records"], row["errors"]
                ))
    if failed_bundles:
        report += ["", "SKIPPED BUNDLES:"]
        report.extend("{} | {} | {} | log={}".format(
            x["index"], x["bundle"], x["reason"], x["crash_log"]
        ) for x in failed_bundles)
    (out / "00_REPORT.txt").write_text("\n".join(report) + "\n", encoding="utf-8")

    # The per-range temporary gzip members have been merged into bounded shards.
    shutil.rmtree(parts_root, ignore_errors=True)
    output_files = [p for p in out.rglob("*") if p.is_file()]
    too_large = [p for p in output_files if p.stat().st_size > 100_000_000]
    if too_large:
        raise SystemExit("FILE_OVER_100MB=" + ";".join("{}:{}".format(p.name, p.stat().st_size) for p in too_large))

    print("DONE=TRUE", flush=True)
    print("FULL_COVERAGE=" + str(len(failed_bundles) == 0), flush=True)
    print("BUNDLES_COMPLETED=" + str(stats["bundle_count"]), flush=True)
    print("BUNDLES_SKIPPED=" + str(len(failed_bundles)), flush=True)
    print("OBJECTS_PARSED=" + str(stats["parsed"]), flush=True)
    print("PARSE_ERRORS=" + str(stats["errors"]), flush=True)
    print("RENDERER_REFERENCE_RECORDS=" + str(stats["renderer_records"]), flush=True)
    print("NAMED_OR_FIELD_MATCH_RECORDS=" + str(stats["named_records"]), flush=True)
    print("REPORT=" + str(out / "00_REPORT.txt"), flush=True)

def main():
    ap = argparse.ArgumentParser(description="Resilient read-only Aniimo vegetation renderer map with crash-isolated workers and incremental bundle checkpoints.")
    ap.add_argument("--root", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--batch-size", type=int, default=100)
    ap.add_argument("--worker-start", type=int)
    ap.add_argument("--worker-end", type=int)
    ap.add_argument("--part-out")
    args = ap.parse_args()
    if args.worker_start is not None:
        if args.worker_end is None or not args.part_out:
            raise SystemExit("WORKER_ARGUMENTS_INCOMPLETE")
        worker(args)
    else:
        if args.batch_size < 1 or args.batch_size > 500:
            raise SystemExit("BATCH_SIZE_OUT_OF_RANGE")
        parent_scan(args)

if __name__ == "__main__":
    main()
