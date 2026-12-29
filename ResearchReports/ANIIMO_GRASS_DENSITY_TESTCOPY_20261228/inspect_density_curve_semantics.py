# Read-only audit; intentionally never opens the game process or writes a bundle.
import argparse
import csv
import hashlib
import json
import math
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
for dependency_dir in (
    SCRIPT_DIR,
    SCRIPT_DIR.parent / "ANIIMO_ODIN_VEGETATION_PROTO_DECODE_20261228",
    SCRIPT_DIR.parent / "ANIIMO_ODIN_DENSITY_OFFSETS_20261228",
):
    if dependency_dir.is_dir() and str(dependency_dir) not in sys.path:
        sys.path.insert(0, str(dependency_dir))

from patch_odin_grass_density_copy import (
    TARGET_BUNDLE,
    TARGET_STORAGE_NAME,
    TARGET_NAME_PREFIX,
    EXPECTED_TARGETS,
    find_storage,
    decode_storage,
)
from decode_vegetation_prototypes import list_items

PRESERVED_FIELDS = (
    "m_OverrideDensityCurve",
    "m_DensityCurve",
    "m_ScaleMin",
    "m_ScaleMax",
    "m_EnableCustomCullDistance",
    "m_CustomCullDistance",
    "m_InfluenceGrassTex",
    "m_GrassTexHeightScale",
    "m_VegetationType",
    "m_PrefabName",
    "m_Index",
)


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def safe_value(value):
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if math.isnan(value):
            return "NaN"
        if math.isinf(value):
            return "Infinity" if value > 0 else "-Infinity"
        return value
    if isinstance(value, bytes):
        return {"bytes_hex": value.hex()}
    if isinstance(value, (list, tuple)):
        return [safe_value(item) for item in value]
    if isinstance(value, dict):
        return {str(key): safe_value(item) for key, item in value.items()}
    return {"python_type": type(value).__name__, "repr": repr(value)[:500]}


def numeric_leaves(value, path="$"):
    found = []
    if isinstance(value, bool) or value is None:
        return found
    if isinstance(value, (int, float)):
        found.append({"path": path, "value": safe_value(value), "type": type(value).__name__})
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found.extend(numeric_leaves(item, "{}[{}]".format(path, index)))
    elif isinstance(value, dict):
        for key, item in value.items():
            found.extend(numeric_leaves(item, "{}.{}".format(path, key)))
    return found


def inspect_bundle(path):
    import UnityPy

    path = Path(path)
    before_hash = sha256_file(path)
    env = UnityPy.load(str(path))
    try:
        obj, tree = find_storage(env)
        payload, reader, root, protos = decode_storage(tree)
        selected = []
        for position, proto in enumerate(protos):
            if not isinstance(proto, dict):
                continue
            name = str(proto.get("m_PrefabName", ""))
            if not name.startswith(TARGET_NAME_PREFIX):
                continue
            curve = proto.get("m_DensityCurve")
            curve_container = curve.get("$0", {}) if isinstance(curve, dict) else {}
            points = list_items(curve_container)
            selected.append({
                "position": position,
                "prefab_name": name,
                "density": float(proto.get("m_Density")),
                "override_density_curve": bool(proto.get("m_OverrideDensityCurve", False)),
                "curve_point_count": len(points),
                "curve": safe_value(curve),
                "curve_numeric_leaves": numeric_leaves(curve),
                "preserved_fields": {
                    field: safe_value(proto.get(field))
                    for field in PRESERVED_FIELDS
                },
            })
        if len(selected) != EXPECTED_TARGETS:
            raise RuntimeError(
                "EXPECTED_GRASS_COUNT_{}_FOUND_{}".format(EXPECTED_TARGETS, len(selected))
            )
        after_hash = sha256_file(path)
        if before_hash != after_hash:
            raise RuntimeError("INPUT_BUNDLE_HASH_CHANGED")
        return {
            "path": str(path),
            "sha256_before": before_hash,
            "sha256_after": after_hash,
            "hash_unchanged": before_hash == after_hash,
            "prototype_count": len(protos),
            "grass_count": len(selected),
            "grass": selected,
        }
    finally:
        del env


def self_test():
    data = {"$0": [{"time": 0.0, "value": 1.0}, {"time": 1.0, "value": 0.25}]}
    encoded = safe_value(data)
    leaves = numeric_leaves(data)
    assert len(leaves) == 4
    assert encoded["$0"][1]["value"] == 0.25
    return True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source")
    parser.add_argument("--copy025")
    parser.add_argument("--copy010")
    parser.add_argument("--out-dir")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        assert self_test()
        print("DENSITY_CURVE_AUDIT_SELF_TEST=PASS")
        return
    if not all((args.source, args.copy025, args.copy010, args.out_dir)):
        parser.error("--source, --copy025, --copy010 and --out-dir are required")

    inputs = [
        ("original", Path(args.source), None),
        ("variant_0.25", Path(args.copy025), 0.25),
        ("variant_0.10", Path(args.copy010), 0.10),
    ]
    results = {}
    for label, path, expected_density in inputs:
        if not path.is_file():
            raise SystemExit("INPUT_NOT_FOUND={}".format(path))
        result = inspect_bundle(path)
        if expected_density is not None:
            bad = [
                row["prefab_name"] for row in result["grass"]
                if not math.isclose(row["density"], expected_density, rel_tol=0, abs_tol=1e-7)
            ]
            if bad:
                raise RuntimeError("{}_DENSITY_READBACK_FAILED={}".format(label, bad))
        results[label] = result
        print(
            "INPUT_DONE={} GRASS={} HASH_UNCHANGED={}".format(
                label, result["grass_count"], result["hash_unchanged"]
            ),
            flush=True,
        )

    original = {x["position"]: x for x in results["original"]["grass"]}
    for label in ("variant_0.25", "variant_0.10"):
        tested = {x["position"]: x for x in results[label]["grass"]}
        if set(original) != set(tested):
            raise RuntimeError("{}_GRASS_POSITIONS_CHANGED".format(label))
        for position, base in original.items():
            variant = tested[position]
            if base["prefab_name"] != variant["prefab_name"]:
                raise RuntimeError("{}_PREFAB_MAPPING_CHANGED_AT_{}".format(label, position))
            if base["curve"] != variant["curve"]:
                raise RuntimeError("{}_DENSITY_CURVE_CHANGED_AT_{}".format(label, position))
            if base["override_density_curve"] != variant["override_density_curve"]:
                raise RuntimeError("{}_CURVE_OVERRIDE_FLAG_CHANGED_AT_{}".format(label, position))
            if base["preserved_fields"] != variant["preserved_fields"]:
                raise RuntimeError("{}_PRESERVED_FIELD_CHANGED_AT_{}".format(label, position))

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    curve_overrides = sum(
        1 for row in results["original"]["grass"] if row["override_density_curve"]
    )
    total_curve_points = sum(
        row["curve_point_count"] for row in results["original"]["grass"]
    )
    report = [
        "ANIIMO DENSITY CURVE OFFLINE AUDIT",
        "MODE=READ_ONLY_COMPARE_ORIGINAL_AND_TWO_TEST_COPIES",
        "GAME_PROCESS_ACCESSED=FALSE",
        "GAME_FILES_MODIFIED=FALSE",
        "INPUT_BUNDLES_MODIFIED=FALSE",
        "FULL_PACKAGE_SCAN=FALSE",
        "TARGET_STORAGE=" + TARGET_STORAGE_NAME,
        "TARGET_GRASS=" + str(EXPECTED_TARGETS),
        "CURVE_OVERRIDE_TRUE=" + str(curve_overrides),
        "CURVE_OVERRIDE_FALSE=" + str(EXPECTED_TARGETS - curve_overrides),
        "TOTAL_CURVE_POINTS=" + str(total_curve_points),
        "CURVES_IDENTICAL_TO_ORIGINAL=True",
        "OVERRIDE_FLAGS_IDENTICAL_TO_ORIGINAL=True",
        "OTHER_PRESERVED_FIELDS_IDENTICAL=True",
        "",
    ]
    for label, path, expected in inputs:
        item = results[label]
        report.extend([
            "INPUT=" + label,
            "PATH=" + str(path),
            "SHA256=" + item["sha256_before"],
            "HASH_UNCHANGED_DURING_AUDIT=" + str(item["hash_unchanged"]),
            "PROTOTYPES=" + str(item["prototype_count"]),
            "GRASS=" + str(item["grass_count"]),
            "",
        ])
    report.extend([
        "INTERPRETATION_LIMIT:",
        "- This audit exposes serialized curve values and compares them across the original and both copies.",
        "- It does not establish how the live game combines m_Density with m_DensityCurve.",
        "- No modified client, process injection, bundle replacement, or game launch is performed.",
    ])
    (out_dir / "00_DENSITY_CURVE_AUDIT.txt").write_text(
        "\n".join(report) + "\n", encoding="utf-8"
    )
    (out_dir / "01_DENSITY_CURVE_VALUES.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=2, allow_nan=False) + "\n",
        encoding="utf-8",
    )
    with (out_dir / "02_DENSITY_CURVE_VALUES.csv").open(
        "w", encoding="utf-8-sig", newline=""
    ) as stream:
        writer = csv.DictWriter(stream, fieldnames=[
            "variant", "position", "prefab_name", "density",
            "override_density_curve", "curve_point_count",
            "curve_numeric_leaves_json",
        ])
        writer.writeheader()
        for label in results:
            for row in results[label]["grass"]:
                writer.writerow({
                    "variant": label,
                    "position": row["position"],
                    "prefab_name": row["prefab_name"],
                    "density": row["density"],
                    "override_density_curve": row["override_density_curve"],
                    "curve_point_count": row["curve_point_count"],
                    "curve_numeric_leaves_json": json.dumps(
                        row["curve_numeric_leaves"], ensure_ascii=False
                    ),
                })

    print("BUNDLES_AUDITED=3")
    print("GRASS_ROWS=" + str(EXPECTED_TARGETS * 3))
    print("CURVE_OVERRIDE_TRUE=" + str(curve_overrides))
    print("CURVES_IDENTICAL_TO_ORIGINAL=True")
    print("PRESERVED_FIELDS_IDENTICAL=True")
    print("REPORT_DIR=" + str(out_dir))


if __name__ == "__main__":
    main()
