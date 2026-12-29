import argparse
import copy
import csv
import hashlib
import json
import math
import re
import struct
import sys
from pathlib import Path

# CI stores the decoder and offset tracer in sibling research folders.
# The local runner downloads all three scripts into one temporary folder.
SCRIPT_DIR = Path(__file__).resolve().parent
for dependency_dir in (
    SCRIPT_DIR,
    SCRIPT_DIR.parent / "ANIIMO_ODIN_VEGETATION_PROTO_DECODE_20261228",
    SCRIPT_DIR.parent / "ANIIMO_ODIN_DENSITY_OFFSETS_20261228",
):
    if dependency_dir.is_dir() and str(dependency_dir) not in sys.path:
        sys.path.insert(0, str(dependency_dir))

from decode_vegetation_prototypes import TARGET_SCRIPT_ID, list_items
from trace_odin_density_offsets import OdinOffsetReader, payload_bytes

TARGET_BUNDLE = "ar_rexp_entlv_bw_countryoftime_ass_0_c1f9363ad9cab52fb3fbe32eb6ac1974.uab"
TARGET_STORAGE_NAME = "Level_BW_CountryOfTime_ExportVegetationStorage"
TARGET_NAME_PREFIX = "EPrefab_Grass_"
EXPECTED_TARGETS = 18
MAX_OUTPUT_BYTES = 100_000_000
PROTO_DENSITY_RE = re.compile(r"^\$\.m_ProtoType\[(\d+)\]\.m_Density$")


def sha256_file(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def find_storage(env):
    matches = []
    for obj in env.objects:
        if str(getattr(getattr(obj, "type", None), "name", "")) != "MonoBehaviour":
            continue
        tree = obj.read_typetree()
        if not isinstance(tree, dict):
            continue
        script = tree.get("m_Script", {})
        if not isinstance(script, dict):
            continue
        try:
            script_id = int(script.get("m_PathID", script.get("path_id", 0)))
        except Exception:
            continue
        if script_id == TARGET_SCRIPT_ID and str(tree.get("m_Name", "")) == TARGET_STORAGE_NAME:
            matches.append((obj, tree))
    if len(matches) != 1:
        raise RuntimeError("EXPECTED_ONE_TARGET_STORAGE_FOUND={}".format(len(matches)))
    return matches[0]


def patch_payload(payload, offsets, new_value):
    if not math.isfinite(new_value) or new_value < 0.0 or new_value > 100.0:
        raise ValueError("DENSITY_VALUE_OUT_OF_ALLOWED_RANGE")
    out = bytearray(payload)
    for offset in offsets:
        if offset < 0 or offset + 4 > len(out):
            raise ValueError("DENSITY_OFFSET_OUT_OF_RANGE={}".format(offset))
        struct.pack_into("<f", out, offset, float(new_value))
    return bytes(out)


def decode_storage(tree):
    serialization = tree.get("serializationData", {})
    if not isinstance(serialization, dict):
        raise RuntimeError("SERIALIZATION_DATA_NOT_DICT")
    payload = payload_bytes(serialization.get("SerializedBytes", []))
    reader = OdinOffsetReader(payload)
    root = reader.parse()
    protos = list_items(root.get("m_ProtoType"))
    if not protos:
        raise RuntimeError("TARGET_STORAGE_HAS_NO_PROTOTYPES")
    return payload, reader, root, protos


def non_target_bytes_unchanged(before, after, patched_offsets):
    """Verify every Odin payload byte outside the selected float32 slots."""
    if len(before) != len(after):
        return False
    allowed = set()
    for offset in patched_offsets:
        if offset < 0 or offset + 4 > len(before):
            return False
        allowed.update(range(offset, offset + 4))
    return all(before[i] == after[i] for i in range(len(before)) if i not in allowed)


def build_variant(source_path, output_path, density_value):
    import UnityPy

    source_path = Path(source_path)
    output_path = Path(output_path)
    source_sha_before = sha256_file(source_path)
    if source_path.stat().st_size > MAX_OUTPUT_BYTES:
        raise RuntimeError("SOURCE_BUNDLE_OVER_100MB_ABORTED")

    env = UnityPy.load(str(source_path))
    target_rows = []
    try:
        obj, tree = find_storage(env)
        payload, reader, root, protos = decode_storage(tree)

        density_offsets = {}
        for hit in reader.offsets:
            match = PROTO_DENSITY_RE.match(hit["path"])
            if not match:
                continue
            pos = int(match.group(1))
            if hit["entry_type"] not in (31, 32) or hit["length"] != 4:
                raise RuntimeError("UNEXPECTED_DENSITY_ENCODING_AT_PROTO={}".format(pos))
            if pos in density_offsets:
                raise RuntimeError("DUPLICATE_DENSITY_OFFSET_AT_PROTO={}".format(pos))
            density_offsets[pos] = hit

        selected = []
        for pos, proto in enumerate(protos):
            if not isinstance(proto, dict):
                continue
            prefab_name = str(proto.get("m_PrefabName", ""))
            if prefab_name.startswith(TARGET_NAME_PREFIX):
                selected.append((pos, proto, prefab_name))

        if len(selected) != EXPECTED_TARGETS:
            raise RuntimeError(
                "TARGET_GRASS_COUNT_CHANGED expected={} actual={}".format(
                    EXPECTED_TARGETS, len(selected)
                )
            )

        selected_offsets = []
        for pos, proto, prefab_name in selected:
            hit = density_offsets.get(pos)
            if hit is None:
                raise RuntimeError("MISSING_DENSITY_OFFSET_AT_PROTO={}".format(pos))
            old_value = float(proto.get("m_Density"))
            selected_offsets.append(int(hit["offset"]))
            curve = proto.get("m_DensityCurve")
            curve_container = curve.get("$0", {}) if isinstance(curve, dict) else {}
            curve_points = list_items(curve_container)
            override = bool(proto.get("m_OverrideDensityCurve", False))
            target_rows.append({
                "variant_density": "{:.6g}".format(float(density_value)),
                "storage_name": TARGET_STORAGE_NAME,
                "proto_position": pos,
                "proto_index": proto.get("m_Index", ""),
                "prefab_name": prefab_name,
                "density_before": "{:.9g}".format(old_value),
                "density_after": "{:.9g}".format(float(density_value)),
                "override_density_curve": override,
                "density_curve_point_count": len(curve_points),
                "density_byte_offset": int(hit["offset"]),
                "density_bytes_before": hit["raw_hex"],
                "density_bytes_after": struct.pack("<f", float(density_value)).hex(),
            })

        if len(selected_offsets) != len(set(selected_offsets)):
            raise RuntimeError("DUPLICATE_SELECTED_DENSITY_OFFSETS")
        patched_payload = patch_payload(payload, selected_offsets, density_value)

        serialization = tree["serializationData"]
        raw_original = serialization.get("SerializedBytes", [])
        serialization["SerializedBytes"] = (
            list(patched_payload) if isinstance(raw_original, list) else patched_payload
        )
        obj.save_typetree(tree)

        output_path.parent.mkdir(parents=True, exist_ok=True)
        saved_bundle = env.file.save()
        if not isinstance(saved_bundle, (bytes, bytearray, memoryview)):
            raise RuntimeError("UNITYPY_BUNDLE_SAVE_DID_NOT_RETURN_BYTES")
        saved_bundle = bytes(saved_bundle)
        if len(saved_bundle) > MAX_OUTPUT_BYTES:
            raise RuntimeError("TEST_COPY_OVER_100MB_ABORTED")
        output_path.write_bytes(saved_bundle)
    finally:
        del env

    source_sha_after = sha256_file(source_path)
    if source_sha_before != source_sha_after:
        raise RuntimeError("ORIGINAL_BUNDLE_HASH_CHANGED")

    # Re-open the generated copy and prove the Odin member stream is exactly
    # the expected original stream with only the selected m_Density floats changed.
    check_env = UnityPy.load(str(output_path))
    try:
        check_obj, check_tree = find_storage(check_env)
        check_payload, check_reader, check_root, check_protos = decode_storage(check_tree)
        if check_payload != patched_payload:
            raise RuntimeError("SAVED_COPY_ODIN_PAYLOAD_MISMATCH")
        non_target_unchanged = non_target_bytes_unchanged(
            payload, check_payload, selected_offsets
        )
        if not non_target_unchanged:
            raise RuntimeError("SAVED_COPY_CHANGED_NON_TARGET_ODIN_BYTES")
        expected_density_bytes = struct.pack("<f", float(density_value))
        for offset in selected_offsets:
            if check_payload[offset:offset + 4] != expected_density_bytes:
                raise RuntimeError("SAVED_COPY_DENSITY_BYTES_MISMATCH_AT_OFFSET={}".format(offset))
        if len(check_protos) != len(protos):
            raise RuntimeError("SAVED_COPY_PROTO_COUNT_MISMATCH")
        check_rows = []
        for pos, proto, prefab_name in selected:
            value = float(check_protos[pos].get("m_Density"))
            if not math.isclose(value, float(density_value), rel_tol=0, abs_tol=1e-7):
                raise RuntimeError("SAVED_COPY_DENSITY_MISMATCH_AT_PROTO={}".format(pos))
            check_rows.append({
                "proto_position": pos,
                "prefab_name": prefab_name,
                "density_value_readback": "{:.9g}".format(value),
            })
        output_sha = sha256_file(output_path)
        result = {
            "variant_density": float(density_value),
            "source_bundle": source_path.name,
            "source_sha256_before": source_sha_before,
            "source_sha256_after": source_sha_after,
            "original_unchanged": source_sha_before == source_sha_after,
            "test_copy_path": str(output_path),
            "test_copy_bytes": output_path.stat().st_size,
            "test_copy_sha256": output_sha,
            "target_storage": TARGET_STORAGE_NAME,
            "prototype_count": len(protos),
            "target_grass_count": len(selected),
            "readback_grass_count": len(check_rows),
            "odin_payload_exact_match": check_payload == patched_payload,
            "all_non_target_odin_fields_unchanged": non_target_unchanged,
            "non_target_odin_bytes_unchanged": non_target_unchanged,
            "density_curve_values_preserved": non_target_unchanged,
            "override_density_curve_flags_preserved": non_target_unchanged,
            "game_files_modified": False,
            "success": True,
        }
        return result, target_rows
    finally:
        del check_env


def write_outputs(out_dir, results, patch_rows):
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    report_lines = [
        "ANIIMO GRASS DENSITY TEST COPIES",
        "MODE=PATCH_TEST_COPIES_ONLY",
        "GAME_FILES_MODIFIED=FALSE",
        "ORIGINAL_BUNDLE_MODIFIED=FALSE",
        "AUTOMATIC_BACKUP_CREATED=FALSE",
        "FULL_14336_BUNDLE_SCAN=FALSE",
        "TARGET_BUNDLE=" + TARGET_BUNDLE,
        "TARGET_STORAGE=" + TARGET_STORAGE_NAME,
        "TARGET_GRASS_NAME_PREFIX=" + TARGET_NAME_PREFIX,
        "VARIANTS=" + str(len(results)),
        "TARGET_GRASS_PER_VARIANT=" + str(results[0]["target_grass_count"]),
        "",
    ]
    for result in results:
        report_lines.extend([
            "VARIANT_DENSITY=" + str(result["variant_density"]),
            "SUCCESS=" + str(result["success"]),
            "TEST_COPY_PATH=" + result["test_copy_path"],
            "TEST_COPY_BYTES=" + str(result["test_copy_bytes"]),
            "TEST_COPY_SHA256=" + result["test_copy_sha256"],
            "SOURCE_SHA256_BEFORE=" + result["source_sha256_before"],
            "SOURCE_SHA256_AFTER=" + result["source_sha256_after"],
            "ORIGINAL_UNCHANGED=" + str(result["original_unchanged"]),
            "PROTOTYPES_IN_STORAGE=" + str(result["prototype_count"]),
            "GRASS_PATCHES=" + str(result["target_grass_count"]),
            "GRASS_READBACK=" + str(result["readback_grass_count"]),
            "ODIN_PAYLOAD_EXACT_MATCH=" + str(result["odin_payload_exact_match"]),
            "NON_TARGET_ODIN_FIELDS_UNCHANGED=" + str(result["all_non_target_odin_fields_unchanged"]),
            "DENSITY_CURVES_PRESERVED=" + str(result["density_curve_values_preserved"]),
            "CURVE_OVERRIDE_FLAGS_PRESERVED=" + str(result["override_density_curve_flags_preserved"]),
            "",
        ])
    report_lines += [
        "INTERPRETATION:",
        "- Two independent copies were built from the same original bundle.",
        "- Only m_Density float32 values on EPrefab_Grass_* prototypes were changed.",
        "- Every Odin payload byte outside the selected 18 float32 density slots was compared against the source and verified unchanged; this includes curves, override flags, prefab references, indexes, scales and all other members.",
        "- The output .uab files are test copies in the local TEMP folder; they were not uploaded to GitHub.",
        "- This validates file construction and re-reading, not the in-game visual effect.",
    ]
    (out_dir / "00_GRASS_DENSITY_TESTCOPY_REPORT.txt").write_text(
        "\n".join(report_lines) + "\n", encoding="utf-8"
    )
    with (out_dir / "01_GRASS_DENSITY_PATCHES.csv").open(
        "w", encoding="utf-8-sig", newline=""
    ) as stream:
        headers = [
            "variant_density", "storage_name", "proto_position", "proto_index",
            "prefab_name", "density_before", "density_after",
            "override_density_curve", "density_curve_point_count",
            "density_byte_offset", "density_bytes_before", "density_bytes_after",
        ]
        writer = csv.DictWriter(stream, fieldnames=headers)
        writer.writeheader()
        writer.writerows(patch_rows)
    (out_dir / "02_VARIANT_VALIDATION.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


def self_test():
    original = bytearray(b"\x00" * 24)
    struct.pack_into("<f", original, 4, 1.25)
    struct.pack_into("<f", original, 16, 2.5)
    patched = patch_payload(bytes(original), [4, 16], 0.1)
    assert len(patched) == len(original)
    assert struct.unpack_from("<f", patched, 4)[0] == struct.unpack("<f", struct.pack("<f", 0.1))[0]
    assert struct.unpack_from("<f", patched, 16)[0] == struct.unpack("<f", struct.pack("<f", 0.1))[0]
    assert patched[:4] == bytes(original[:4])
    assert patched[8:16] == bytes(original[8:16])
    assert patched[20:] == bytes(original[20:])
    assert non_target_bytes_unchanged(bytes(original), patched, [4, 16])
    altered_neighbor = bytearray(patched)
    altered_neighbor[9] ^= 1
    assert not non_target_bytes_unchanged(bytes(original), bytes(altered_neighbor), [4, 16])
    return True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root")
    parser.add_argument("--out-dir")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        assert self_test()
        print("GRASS_DENSITY_PATCH_SELF_TEST=PASS")
        print("PATCHED_FLOATS_ONLY_OTHER_BYTES_UNCHANGED=PASS")
        return
    if not args.root or not args.out_dir:
        parser.error("--root and --out-dir are required unless --self-test is used")

    source_path = Path(args.root) / TARGET_BUNDLE
    if not source_path.is_file():
        raise SystemExit("TARGET_BUNDLE_NOT_FOUND=" + str(source_path))
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    print("MODE=PATCH_TEST_COPIES_ONLY", flush=True)
    print("TARGET_BUNDLE=" + TARGET_BUNDLE, flush=True)
    print("TARGET_STORAGE=" + TARGET_STORAGE_NAME, flush=True)
    print("GAME_FILES_MODIFIED=FALSE", flush=True)
    print("FULL_14336_BUNDLE_SCAN=FALSE", flush=True)

    variants = [
        (0.25, out_dir / "ANIIMO_BW_COUNTRY_GRASS_DENSITY_025_TESTCOPY.uab"),
        (0.10, out_dir / "ANIIMO_BW_COUNTRY_GRASS_DENSITY_010_TESTCOPY.uab"),
    ]
    results = []
    patch_rows = []
    for density, output_path in variants:
        result, rows = build_variant(source_path, output_path, density)
        results.append(result)
        patch_rows.extend(rows)
        print(
            "VARIANT_DONE={} GRASS_PATCHES={} READBACK={} ORIGINAL_UNCHANGED={} COPY_BYTES={}".format(
                density, result["target_grass_count"], result["readback_grass_count"],
                result["original_unchanged"], result["test_copy_bytes"]
            ),
            flush=True,
        )

    if len(results) != 2 or not all(x["success"] for x in results):
        raise SystemExit("TEST_COPY_VARIANT_VALIDATION_FAILED")
    if any(not x["original_unchanged"] for x in results):
        raise SystemExit("ORIGINAL_BUNDLE_WAS_MODIFIED")
    if any(not x["all_non_target_odin_fields_unchanged"] for x in results):
        raise SystemExit("NON_TARGET_FIELDS_CHANGED")
    write_outputs(out_dir, results, patch_rows)
    print("TEST_COPY_VARIANTS=2", flush=True)
    print("GRASS_PATCH_ROWS=" + str(len(patch_rows)), flush=True)
    print("ORIGINAL_BUNDLE_MODIFIED=FALSE", flush=True)
    print("REPORT=" + str(out_dir / "00_GRASS_DENSITY_TESTCOPY_REPORT.txt"), flush=True)


if __name__ == "__main__":
    main()
