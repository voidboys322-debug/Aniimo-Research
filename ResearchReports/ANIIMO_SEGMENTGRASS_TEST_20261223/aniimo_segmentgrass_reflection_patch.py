#!/usr/bin/env python3
"""Experimental, reversible SegmentGrass ComputeShader reflection patch.

The experiment renames the four serialized GenerateCount reflection entries to
DisabledCount while preserving their cbuffer layout and shader bytecode. The
hypothesis is that the game's SetInt(PropertyToID("GenerateCount"), ...) calls
will no longer match the ComputeShader reflection entry, leaving the integer
uniform at its zero-initialized value and suppressing SegmentGrass generation.

This is not a proven engine behavior. The tool writes a separate output bundle;
the PowerShell wrapper performs the backed-up installation only after reload
validation succeeds.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

TARGET_SHADER_NAME = "SegmentGrassInstanceDataGenerator"
OLD_PARAMETER_NAME = "GenerateCount"
NEW_PARAMETER_NAME = "DisabledCount"
EXPECTED_BUNDLE_SHA256 = "018474cbda8f739078aa1a653b8746f215b365e197266c9d7bb52e75567480bc"
EXPECTED_BUNDLE_SIZE = 763178
EXPECTED_RENAMES = 4
MAX_OUTPUT_BYTES = 100_000_000


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def walk_parameters(tree: dict[str, Any]):
    for variant_index, variant in enumerate(tree.get("variants", [])):
        for buffer_index, cbuffer in enumerate(variant.get("constantBuffers", [])):
            for parameter_index, parameter in enumerate(cbuffer.get("params", [])):
                yield variant_index, buffer_index, parameter_index, cbuffer, parameter


def count_parameter(tree: dict[str, Any], name: str) -> int:
    return sum(1 for *_prefix, parameter in walk_parameters(tree)
               if parameter.get("name") == name)


def rename_generate_count(tree: dict[str, Any]) -> tuple[dict[str, Any], int]:
    """Return a copied typetree with exactly four targeted property names changed."""
    if tree.get("m_Name") != TARGET_SHADER_NAME:
        raise ValueError(
            f"Unexpected ComputeShader name: {tree.get('m_Name')!r}"
        )

    patched = copy.deepcopy(tree)
    found = 0
    locations = []

    for variant_index, buffer_index, parameter_index, cbuffer, parameter in walk_parameters(patched):
        if parameter.get("name") != OLD_PARAMETER_NAME:
            continue
        if cbuffer.get("name") != "$Globals":
            raise ValueError("GenerateCount appeared outside the expected $Globals buffer")
        if parameter.get("offset") != 92 or parameter.get("type") != 1:
            raise ValueError(
                "GenerateCount layout changed: expected int32 at cbuffer byte offset 92"
            )
        parameter["name"] = NEW_PARAMETER_NAME
        found += 1
        locations.append((variant_index, buffer_index, parameter_index))

    if found != EXPECTED_RENAMES:
        raise ValueError(
            f"Expected {EXPECTED_RENAMES} GenerateCount entries, found {found}; "
            "refusing to patch an unexpected game build."
        )
    if count_parameter(patched, OLD_PARAMETER_NAME) != 0:
        raise ValueError("Original GenerateCount names remain after patch")
    if count_parameter(patched, NEW_PARAMETER_NAME) != EXPECTED_RENAMES:
        raise ValueError("Patched parameter count does not match expectation")

    return patched, found


def summarize_code_hashes(tree: dict[str, Any]) -> list[str]:
    """Hash bytecode blobs when UnityPy exposes them as bytes-like objects."""
    hashes: list[str] = []
    for variant in tree.get("variants", []):
        for kernel in variant.get("kernels", []):
            for unique in kernel.get("uniqueVariants", []):
                code = unique.get("code")
                if isinstance(code, (bytes, bytearray, memoryview)):
                    hashes.append(sha256_bytes(bytes(code)))
    return hashes


def self_test(fixture: Path) -> None:
    original = json.loads(fixture.read_text(encoding="utf-8"))
    patched, found = rename_generate_count(original)

    assert found == 4
    assert count_parameter(original, OLD_PARAMETER_NAME) == 4
    assert count_parameter(original, NEW_PARAMETER_NAME) == 0
    assert count_parameter(patched, OLD_PARAMETER_NAME) == 0
    assert count_parameter(patched, NEW_PARAMETER_NAME) == 4

    # Reverting only the four changed labels must reproduce the exact fixture.
    reverted = copy.deepcopy(patched)
    for _vi, _bi, _pi, _cb, parameter in walk_parameters(reverted):
        if parameter.get("name") == NEW_PARAMETER_NAME:
            parameter["name"] = OLD_PARAMETER_NAME
    assert reverted == original, "The transformation changed fields beyond the four names"

    try:
        from importlib.metadata import version
        unitypy_version = version("UnityPy")
    except Exception:
        unitypy_version = "not-installed"
    if unitypy_version != "1.25.4":
        raise RuntimeError(
            f"Expected UnityPy 1.25.4 for this experiment; found {unitypy_version}"
        )

    print("SELF_TEST=PASS")
    print(f"UNITYPY_VERSION={unitypy_version}")
    print(f"REFLECTION_RENAMES={found}")
    print("CBUFFER_OFFSET=92")
    print("CBUFFER_TYPE=int32")
    print("NON_TARGET_FIELDS_CHANGED=0")
    print("PATCH_HYPOTHESIS=UNVERIFIED_UNTIL_IN_GAME_TEST")


def find_shader(environment: Any):
    matches = []
    for obj in environment.objects:
        try:
            if obj.type.name == "ComputeShader" and obj.peek_name() == TARGET_SHADER_NAME:
                matches.append(obj)
        except Exception:
            continue
    if len(matches) != 1:
        raise RuntimeError(
            f"Expected exactly one {TARGET_SHADER_NAME} ComputeShader; found {len(matches)}"
        )
    return matches[0]


def patch_bundle(source: Path, output: Path) -> None:
    try:
        import UnityPy
    except Exception as exc:
        raise RuntimeError(
            "UnityPy is unavailable. Install it with: python -m pip install UnityPy==1.25.4"
        ) from exc

    source = source.resolve()
    output = output.resolve()

    if not source.is_file():
        raise FileNotFoundError(source)
    if source.stat().st_size != EXPECTED_BUNDLE_SIZE:
        raise RuntimeError(
            f"Unexpected bundle size {source.stat().st_size}; expected {EXPECTED_BUNDLE_SIZE}. "
            "The game may have updated. No output was written."
        )

    actual_sha = hashlib.sha256(source.read_bytes()).hexdigest()
    if actual_sha.lower() != EXPECTED_BUNDLE_SHA256:
        raise RuntimeError(
            f"Unexpected source SHA-256: {actual_sha}. "
            "Expected {EXPECTED_BUNDLE_SHA256}. No output was written."
        )

    environment = UnityPy.load(str(source))
    shader = find_shader(environment)
    original_tree = shader.parse_as_dict()
    original_code_hashes = summarize_code_hashes(original_tree)
    patched_tree, rename_count = rename_generate_count(original_tree)

    # Only the serialized parameter labels are altered; shader bytecode is not edited.
    shader.patch(patched_tree)

    bundle_file = getattr(environment, "file", None)
    if bundle_file is None or not hasattr(bundle_file, "save"):
        raise RuntimeError("UnityPy did not expose a writable root bundle file")

    payload = bytes(bundle_file.save())
    if not payload or len(payload) > MAX_OUTPUT_BYTES:
        raise RuntimeError(f"Invalid output bundle size: {len(payload)}")

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(payload)

    # Re-open the exact output before it is allowed to replace the live game file.
    check_environment = UnityPy.load(str(output))
    check_shader = find_shader(check_environment)
    check_tree = check_shader.parse_as_dict()

    old_count = count_parameter(check_tree, OLD_PARAMETER_NAME)
    new_count = count_parameter(check_tree, NEW_PARAMETER_NAME)
    if old_count != 0 or new_count != EXPECTED_RENAMES:
        output.unlink(missing_ok=True)
        raise RuntimeError(
            f"Reload validation failed: GenerateCount={old_count}, "
            f"DisabledCount={new_count}. Output removed."
        )

    new_code_hashes = summarize_code_hashes(check_tree)
    if original_code_hashes and new_code_hashes and original_code_hashes != new_code_hashes:
        output.unlink(missing_ok=True)
        raise RuntimeError("Shader bytecode changed unexpectedly. Output removed.")

    print("BUNDLE_PATCH=PASS")
    print(f"UNITYPY_VERSION={getattr(UnityPy, '__version__', '1.25.4')}")
    print(f"SOURCE_SHA256={actual_sha}")
    print(f"OUTPUT_SHA256={hashlib.sha256(payload).hexdigest()}")
    print(f"OUTPUT_BYTES={len(payload)}")
    print(f"SHADER={TARGET_SHADER_NAME}")
    print(f"PARAMETER_RENAMES={rename_count}")
    print(f"RELOAD_VALIDATION=PASS")
    print(f"BYTECODE_HASH_CHECK={'PASS' if original_code_hashes and new_code_hashes else 'NOT_EXPOSED_BY_TYPETREE'}")
    print("GAME_FILE_MODIFIED_BY_PYTHON=False")
    print("PATCH_HYPOTHESIS=UNVERIFIED_UNTIL_IN_GAME_TEST")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--fixture", type=Path)
    parser.add_argument("--input", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    try:
        if args.self_test:
            if not args.fixture:
                parser.error("--self-test requires --fixture")
            self_test(args.fixture)
            return 0
        if not args.input or not args.output:
            parser.error("actual patch requires --input and --output")
        patch_bundle(args.input, args.output)
        return 0
    except Exception as exc:
        print(f"ERROR={type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
