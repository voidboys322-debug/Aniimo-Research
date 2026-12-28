import argparse
import csv
import gc
import json
import subprocess
import sys
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

TARGET_CAB = "cab-4aa1989e5c0c905bf42eb9cf0b4eafa0"
TARGET_SCRIPT_IDS = {
    3829710433768389365: "m_EnableVegetation MonoScript",
    655924731241630425: "drawGrass/drawVegetation MonoScript",
    -5512893279437466124: "VegetationStorage MonoScript",
}
MAX_WORKERS = 4
CHUNK_SIZE = 100

def bundle_list(root):
    return sorted(Path(root).glob("*.uab"), key=lambda p: p.name.lower())

def norm_cab_key(value):
    text = str(value).replace("\\", "/").rsplit("/", 1)[-1].lower()
    return text

def is_target_cab_key(value):
    key = norm_cab_key(value)
    return key == TARGET_CAB or key.startswith(TARGET_CAB + ".")

def get_type_name(obj):
    return str(getattr(getattr(obj, "type", None), "name", getattr(obj, "type", "UNKNOWN")))

def inspect_cab(bundle_name, key, cab):
    rows = []
    objects = getattr(cab, "objects", {})
    for path_id, label in TARGET_SCRIPT_IDS.items():
        obj = objects.get(path_id) if hasattr(objects, "get") else None
        row = {
            "bundle": bundle_name,
            "cab_key": str(key),
            "cab_name": str(getattr(cab, "name", "")),
            "cab_path": str(getattr(cab, "path", "")),
            "cab_object_count": len(objects) if hasattr(objects, "__len__") else "",
            "target_path_id": path_id,
            "target_label": label,
            "object_found": bool(obj),
            "object_type": get_type_name(obj) if obj else "",
            "m_Name": "",
            "m_ClassName": "",
            "m_Namespace": "",
            "m_AssemblyName": "",
            "read_error": "",
        }
        if obj:
            try:
                tree = obj.read_typetree()
                if isinstance(tree, dict):
                    row["m_Name"] = str(tree.get("m_Name", ""))
                    row["m_ClassName"] = str(tree.get("m_ClassName", ""))
                    row["m_Namespace"] = str(tree.get("m_Namespace", ""))
                    row["m_AssemblyName"] = str(tree.get("m_AssemblyName", ""))
                else:
                    row["read_error"] = "TYPETREE_NOT_DICT"
            except Exception as exc:
                row["read_error"] = repr(exc)
        rows.append(row)
    return rows

def write_jsonl(path, rows):
    with path.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")

def read_jsonl(path):
    if not path.exists():
        return []
    rows = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                rows.append(json.loads(line))
    return rows

def write_csv(path, fields, rows):
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)

def worker(args):
    import UnityPy
    if str(getattr(UnityPy, "__version__", "unknown")) != "1.25.4":
        raise SystemExit("UNITYPY_VERSION_MISMATCH=" + str(getattr(UnityPy, "__version__", "unknown")))

    root = Path(args.root)
    bundles = bundle_list(root)
    start, end = args.worker_start, args.worker_end
    if start < 0 or end <= start or end > len(bundles):
        raise SystemExit("INVALID_WORKER_RANGE={}:{}".format(start, end))

    part = Path(args.part_out)
    part.mkdir(parents=True, exist_ok=True)
    matches, scripts, errors = [], [], []
    print("WORKER_RANGE={}..{}".format(start, end - 1), flush=True)

    for index in range(start, end):
        bundle = bundles[index]
        env = None
        try:
            env = UnityPy.load(str(bundle))
            cabs = getattr(env, "cabs", {})
            hit_keys = [key for key in cabs.keys() if is_target_cab_key(key)]
            for key in hit_keys:
                cab = cabs[key]
                match = {
                    "bundle": bundle.name,
                    "bundle_index": index,
                    "cab_key": str(key),
                    "cab_name": str(getattr(cab, "name", "")),
                    "cab_path": str(getattr(cab, "path", "")),
                    "cab_object_count": len(getattr(cab, "objects", {})),
                    "env_cab_count": len(cabs),
                    "target_script_ids_found": sum(
                        1 for pid in TARGET_SCRIPT_IDS
                        if pid in getattr(cab, "objects", {})
                    ),
                }
                matches.append(match)
                scripts.extend(inspect_cab(bundle.name, key, cab))
                print("TARGET_CAB_MATCH={} CAB_KEY={} OBJECTS={} SCRIPT_IDS_FOUND={}".format(
                    bundle.name, key, match["cab_object_count"], match["target_script_ids_found"]
                ), flush=True)
        except Exception as exc:
            errors.append({
                "bundle": bundle.name,
                "bundle_index": index,
                "error": repr(exc),
                "traceback": traceback.format_exc(),
            })
        finally:
            try:
                del env
            except Exception:
                pass
        if (index - start + 1) % 25 == 0:
            print("WORKER_PROGRESS={}/{} CAB_MATCHES={} ERRORS={}".format(
                index + 1, end, len(matches), len(errors)
            ), flush=True)
            gc.collect()

    write_jsonl(part / "MATCHES.jsonl", matches)
    write_jsonl(part / "SCRIPTS.jsonl", scripts)
    write_jsonl(part / "ERRORS.jsonl", errors)
    meta = {
        "start": start, "end": end,
        "unitypy": UnityPy.__version__,
        "bundle_count": end - start,
        "cab_matches": len(matches),
        "script_rows": len(scripts),
        "bundle_errors": len(errors),
    }
    (part / "DONE.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print("WORKER_DONE=" + json.dumps(meta, separators=(",", ":")), flush=True)

def invoke_range(root, start, end, parts_root, crash_root):
    token = "{}_{}".format(start, end)
    part = parts_root / ("PART_" + token)
    if part.exists():
        import shutil
        shutil.rmtree(part, ignore_errors=True)
    part.mkdir(parents=True, exist_ok=True)
    cmd = [
        sys.executable, str(Path(__file__).resolve()),
        "--root", str(root),
        "--worker-start", str(start),
        "--worker-end", str(end),
        "--part-out", str(part),
    ]
    result = subprocess.run(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, encoding="utf-8", errors="replace"
    )
    marker = part / "DONE.json"
    if marker.exists():
        meta = json.loads(marker.read_text(encoding="utf-8"))
        return [part], [], meta

    log_path = crash_root / ("CRASH_" + token + ".txt")
    log_path.write_text(
        "RANGE={}..{}\nEXIT_CODE={}\n\n{}".format(start, end - 1, result.returncode, result.stdout or ""),
        encoding="utf-8"
    )
    if end - start > 1:
        midpoint = start + (end - start) // 2
        left = invoke_range(root, start, midpoint, parts_root, crash_root)
        right = invoke_range(root, midpoint, end, parts_root, crash_root)
        return left[0] + right[0], left[1] + right[1], {
            "start": start, "end": end, "bundle_count": left[2]["bundle_count"] + right[2]["bundle_count"],
            "cab_matches": left[2]["cab_matches"] + right[2]["cab_matches"],
            "script_rows": left[2]["script_rows"] + right[2]["script_rows"],
            "bundle_errors": left[2]["bundle_errors"] + right[2]["bundle_errors"],
        }
    failure = {
        "bundle_index": start,
        "bundle": bundle_list(root)[start].name,
        "error": "WORKER_PROCESS_CRASH_EXIT={}".format(result.returncode),
        "log": str(log_path),
    }
    return [], [failure], {
        "start": start, "end": end, "bundle_count": 0,
        "cab_matches": 0, "script_rows": 0, "bundle_errors": 1,
    }

def parent_scan(args):
    root = Path(args.root)
    out = Path(args.out)
    bundles = bundle_list(root)
    if not bundles:
        raise SystemExit("NO_UAB_BUNDLES_FOUND")
    out.mkdir(parents=True, exist_ok=True)
    parts_root = out / "_PARTS"
    crash_root = out / "CRASH_LOGS"
    parts_root.mkdir(parents=True, exist_ok=True)
    crash_root.mkdir(parents=True, exist_ok=True)

    tasks = [(start, min(start + CHUNK_SIZE, len(bundles)))
             for start in range(0, len(bundles), CHUNK_SIZE)]
    successful_parts, failures, range_rows = [], [], []
    print("MODE=TARGET_CAB_OWNER_DISCOVERY", flush=True)
    print("UNITYPY_EXPECTED=1.25.4", flush=True)
    print("TARGET_CAB=" + TARGET_CAB, flush=True)
    print("BUNDLES=" + str(len(bundles)), flush=True)
    print("CHUNK_SIZE=" + str(CHUNK_SIZE), flush=True)
    print("MAX_WORKERS=" + str(MAX_WORKERS), flush=True)

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        for offset in range(0, len(tasks), MAX_WORKERS):
            wave = tasks[offset:offset + MAX_WORKERS]
            future_map = {
                pool.submit(invoke_range, root, start, end, parts_root, crash_root): (start, end)
                for start, end in wave
            }
            for future in as_completed(future_map):
                start, end = future_map[future]
                parts, failed, meta = future.result()
                successful_parts.extend(parts)
                failures.extend(failed)
                range_rows.append({
                    "start": start, "end": end, "processed": meta["bundle_count"],
                    "cab_matches": meta["cab_matches"],
                    "script_rows": meta["script_rows"],
                    "bundle_errors": meta["bundle_errors"],
                    "range_crashes": len(failed),
                })
            completed = sum(r["processed"] for r in range_rows) + sum(1 for f in failures)
            print("OVERALL_PROGRESS={}/{} MATCHES={} ERRORS={}".format(
                min(min(offset + len(wave), len(tasks)) * CHUNK_SIZE, len(bundles)),
                len(bundles),
                sum(r["cab_matches"] for r in range_rows),
                sum(r["bundle_errors"] for r in range_rows) + len(failures)
            ), flush=True)

    all_matches, all_scripts, all_errors = [], [], []
    for part in successful_parts:
        all_matches.extend(read_jsonl(part / "MATCHES.jsonl"))
        all_scripts.extend(read_jsonl(part / "SCRIPTS.jsonl"))
        all_errors.extend(read_jsonl(part / "ERRORS.jsonl"))
    all_errors.extend(failures)

    write_csv(out / "01_CAB_OWNER_MATCHES.csv",
              ["bundle","bundle_index","cab_key","cab_name","cab_path","cab_object_count",
               "env_cab_count","target_script_ids_found"], all_matches)
    write_csv(out / "02_SCRIPT_OBJECT_RESOLUTION.csv",
              ["bundle","cab_key","cab_name","cab_path","cab_object_count","target_path_id",
               "target_label","object_found","object_type","m_Name","m_ClassName","m_Namespace",
               "m_AssemblyName","read_error"], all_scripts)
    write_csv(out / "03_BUNDLE_ERRORS.csv",
              ["bundle","bundle_index","error","traceback","log"], all_errors)
    write_csv(out / "04_RANGE_SUMMARY.csv",
              ["start","end","processed","cab_matches","script_rows","bundle_errors","range_crashes"],
              sorted(range_rows, key=lambda r: r["start"]))

    error_count = len(all_errors)
    processed_count = sum(r["processed"] for r in range_rows)
    scan_complete = processed_count == len(bundles) and error_count == 0
    report = [
        "ANIIMO TARGET CAB OWNER DISCOVERY",
        "UNITYPY_EXPECTED=1.25.4",
        "TARGET_CAB=" + TARGET_CAB,
        "TARGET_SCRIPT_IDS=" + ";".join(str(x) for x in TARGET_SCRIPT_IDS),
        "BUNDLES_FOUND=" + str(len(bundles)),
        "BUNDLES_ATTEMPTED=" + str(processed_count),
        "BUNDLES_SUCCESSFUL=" + str(max(0, processed_count - error_count)),
        "CAB_SEARCH_COMPLETE=" + str(scan_complete),
        "RANGES_COMPLETED=" + str(len(range_rows)),
        "CAB_OWNER_MATCHES=" + str(len(all_matches)),
        "SCRIPT_OBJECT_ROWS=" + str(len(all_scripts)),
        "SCRIPT_OBJECTS_FOUND=" + str(sum(1 for r in all_scripts if r["object_found"])),
        "SCRIPT_MONOSCRIPT_ROWS=" + str(sum(1 for r in all_scripts if r["object_type"] == "MonoScript")),
        "BUNDLE_ERRORS=" + str(error_count),
        "",
        "CAB OWNER MATCHES:"
    ]
    report.extend("{} | cab={} | objects={} | script_ids_found={}".format(
        r["bundle"], r["cab_key"], r["cab_object_count"], r["target_script_ids_found"]
    ) for r in all_matches)
    report += ["", "SCRIPT OBJECTS:"]
    report.extend("{} | path_id={} | type={} | name={} | class={} | namespace={} | assembly={} | found={} | error={}".format(
        r["bundle"], r["target_path_id"], r["object_type"], r["m_Name"], r["m_ClassName"],
        r["m_Namespace"], r["m_AssemblyName"], r["object_found"], r["read_error"]
    ) for r in all_scripts)
    report += ["", "ERROR_SAMPLE:"]
    report.extend("{} | {} | {}".format(e.get("bundle",""),e.get("bundle_index",""),e.get("error",""))
                  for e in all_errors[:100])
    (out / "00_REPORT.txt").write_text("\n".join(report) + "\n", encoding="utf-8")

    print("CAB_OWNER_DISCOVERY_DONE=TRUE", flush=True)
    print("BUNDLES_FOUND=" + str(len(bundles)), flush=True)
    print("BUNDLES_ATTEMPTED=" + str(processed_count), flush=True)
    print("CAB_SEARCH_COMPLETE=" + str(scan_complete), flush=True)
    print("CAB_OWNER_MATCHES=" + str(len(all_matches)), flush=True)
    print("SCRIPT_OBJECT_ROWS=" + str(len(all_scripts)), flush=True)
    print("SCRIPT_OBJECTS_FOUND=" + str(sum(1 for r in all_scripts if r["object_found"])), flush=True)
    print("SCRIPT_MONOSCRIPT_ROWS=" + str(sum(1 for r in all_scripts if r["object_type"] == "MonoScript")), flush=True)
    print("BUNDLE_ERRORS=" + str(error_count), flush=True)
    print("REPORT=" + str(out / "00_REPORT.txt"), flush=True)

    import shutil
    shutil.rmtree(parts_root, ignore_errors=True)
    output_files = [p for p in out.rglob("*") if p.is_file()]
    too_large = [p for p in output_files if p.stat().st_size > 100_000_000]
    if too_large:
        raise SystemExit("OUTPUT_OVER_100MB=" + ";".join(p.name for p in too_large))

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--out")
    parser.add_argument("--worker-start", type=int)
    parser.add_argument("--worker-end", type=int)
    parser.add_argument("--part-out")
    args = parser.parse_args()
    if args.worker_start is not None:
        if args.worker_end is None or not args.part_out:
            raise SystemExit("WORKER_ARGUMENTS_INCOMPLETE")
        worker(args)
    else:
        if not args.out:
            raise SystemExit("--out is required for parent scan")
        parent_scan(args)

if __name__ == "__main__":
    main()
