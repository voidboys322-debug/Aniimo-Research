import os
import sys
import json
import csv
import re
import hashlib
import traceback
import zipfile
from datetime import datetime

import UnityPy
from importlib.metadata import version as package_version

ROOT = sys.argv[1]
OUT = sys.argv[2]

OBJ_DIR = os.path.join(OUT, "OBJECTS")
BIN_DIR = os.path.join(OUT, "BINARY")

os.makedirs(OBJ_DIR, exist_ok=True)
os.makedirs(BIN_DIR, exist_ok=True)

# ------------------------------------------------------------
# Alvos identificados no relatório anterior.
# A chave é o nome EXATO do bundle.
# ------------------------------------------------------------

TARGETS = {
    "allshaders_cs_l_5c1dae35c80aa8e779cddece14c41dd9.uab": {
        5565090540497225706: ("ComputeShader", "VegetationUtil"),
        6726514711603263213: ("ComputeShader", "VegetationCull"),
    },

    "allshaders_cs_r_0f31810f2733bb60e95915dd855746c0.uab": {
        -7323951062196972853: ("ComputeShader", "SegmentGrassInstanceDataGenerator"),
    },

    "allshaders_cs_0_50681c9c1ea5fe7f0f5b5d5b16dbbdce.uab": {
        -573603403298850898: ("ComputeShader", "Update_Grass_0_FoliageVoxelParticles_0"),
        5450669085432269151: ("ComputeShader", "Initialize_Grass_0_FoliageVoxelParticles_0"),
    },

    "allshaders_sh_s_dcfa571b93d9614ada3b4da8ada6dda4.uab": {
        -375056108487215714: ("Shader", "XRender/Environment/EV_Grass"),
        -3317264885997573965: ("Shader", "XRender/Environment/ROGUE_Grass"),
        -5123599135408323996: ("Shader", "XRender/Environment/EV_HomeGrass"),
    },

    "allshaders_sh_e_7f1119e33301f83dd203d22db4910087.uab": {
        -1162248835363858650: ("Shader", "XRender/Environment/EV_Foliage"),
        8856751309553070966: ("Shader", "XRender/Environment/ROGUE_Foliage"),
    },

    "allshaders_sh_d_23cf9e16467d45ad36f22bcb2b618eb3.uab": {
        -5214568107387113787: ("Shader", "XRender/Environment/Grass_Billboard"),
        4698187432147682930: ("Shader", "XRender/Environment/Foliage_VirtualBillboard"),
        5161647980613385628: ("Shader", "XRender/Environment/Foliage_Billboard"),
        6006442555003703486: ("Shader", "XRender/Environment/ROGUE_FoliageBillboard"),
    },

    "allshaders_sh_0_70d40abc6e9d327bdc06fda9126ff291.uab": {
        -3898464496530590199: ("Shader", "Hidden/XParticles/FoliageVoxelParticles/0/0/XRender/VFX/Foliage"),
    },

    "allshaders_sh_b_9241b50dc2332c81615fb370267c4c3a.uab": {
        -1188024191113650906: ("Shader", "Hidden/XParticles/FoliageVoxelParticles/0/0_MB/XRender/MobileTerminal/VFX/Foliage"),
    },

    "allshaders_sh_y_90110401354ec757041c71dac7ad7b9e.uab": {
        -1442873115223864067: ("Shader", "Hidden/XRender/Debug/VegetationChunkTreeVisibility"),
    },

    "mres_shader_materiallibrary_exmat_0_c6225f0800ddda78de641ad4fdd42ee3.uab": {
        -6076835298910187754: ("Material", "M_ROGUE_FoliageBillboard"),
        115902760800675571: ("Material", "M_ROGUE_Foliage"),
        3846314852216217125: ("Material", "M_ROGUE_Grass"),
        5420240995246184960: ("Material", "M_EV_Foliage_DissolveDither"),
        627566332361117197: ("Material", "M_VFX_Foliage"),
        8573865314218472288: ("Material", "M_EV_HomeGrass"),
        9077945374047542989: ("Material", "M_EV_Foliage_Impostor"),
    },

    "mres_xparticle_foliagevoxel_exmat_0_294a0654304de280528e20bddb274294.uab": {
        -3797695040869160565: ("Material", "Output_Grass_0_0_FoliageVoxelParticles_0_0"),
        1442586566616958787: ("Material", "Output_Grass_0_0_FoliageVoxelParticles_0_0_MB"),
    },
}

def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def slug(value, limit=90):
    value = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(value))
    value = value.strip("._")
    return (value or "unnamed")[:limit]

def compact(value, limit=500):
    try:
        s = json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)
    except Exception:
        s = str(value)
    return s if len(s) <= limit else s[:limit] + "..."

def is_byte_sequence(value):
    if isinstance(value, (bytes, bytearray)):
        return True
    if isinstance(value, (list, tuple)) and value:
        return all(
            isinstance(x, int) and 0 <= x <= 255
            for x in value
        )
    return False

def as_bytes(value):
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    return bytes(value)

def extract_binary_fields(node, object_slug, records, path="$"):
    """
    Extrai somente campos conhecidos como código binário.
    A estrutura JSON recebe um marcador com arquivo, tamanho e SHA256.
    """
    if isinstance(node, dict):
        result = {}
        for key, value in node.items():
            key_text = str(key)
            next_path = path + "." + key_text

            if key_text.lower() in ("code", "m_subprogramblob") and is_byte_sequence(value):
                blob = as_bytes(value)
                if blob:
                    index = len(records) + 1
                    name = "{}_{:03d}_{}.bin".format(
                        object_slug,
                        index,
                        slug(next_path, 55)
                    )
                    full = os.path.join(BIN_DIR, name)

                    with open(full, "wb") as f:
                        f.write(blob)

                    relative = os.path.relpath(full, OUT).replace("\\", "/")
                    digest = sha256_bytes(blob)

                    records.append({
                        "field_path": next_path,
                        "file": relative,
                        "size": len(blob),
                        "sha256": digest,
                    })

                    result[key] = {
                        "__binary_file": relative,
                        "size_bytes": len(blob),
                        "sha256": digest,
                    }
                    continue

            result[key] = extract_binary_fields(
                value, object_slug, records, next_path
            )
        return result

    if isinstance(node, list):
        return [
            extract_binary_fields(v, object_slug, records, "{}[{}]".format(path, i))
            for i, v in enumerate(node)
        ]

    if isinstance(node, tuple):
        return [
            extract_binary_fields(v, object_slug, records, "{}[{}]".format(path, i))
            for i, v in enumerate(node)
        ]

    if isinstance(node, bytes):
        return {"__bytes_hex": node.hex(), "size_bytes": len(node)}

    if node is None or isinstance(node, (str, int, float, bool)):
        return node

    return repr(node)

def get_name(value):
    if value is None:
        return ""
    if isinstance(value, (str, int, float, bool)):
        return str(value)
    return compact(value, 160)

def collect_kernel_info(node, path="$", inherited_name="", result=None):
    if result is None:
        result = []

    if isinstance(node, dict):
        name = get_name(node.get("name") or node.get("m_Name")) or inherited_name

        if "code" in node:
            code = node.get("code")
            if is_byte_sequence(code):
                size = len(code)
            else:
                size = None

            result.append({
                "path": path,
                "name": name,
                "code_size": size,
                "threadGroupSize": node.get("threadGroupSize"),
                "requirements": node.get("requirements"),
                "constant_resources": len(node.get("cbs") or []),
                "input_buffers": len(node.get("inBuffers") or []),
                "output_buffers": len(node.get("outBuffers") or []),
                "textures": len(node.get("textures") or []),
                "builtin_samplers": len(node.get("builtinSamplers") or []),
            })

        for key, value in node.items():
            collect_kernel_info(
                value,
                path + "." + str(key),
                name,
                result
            )

    elif isinstance(node, (list, tuple)):
        for i, value in enumerate(node):
            collect_kernel_info(
                value,
                "{}[{}]".format(path, i),
                inherited_name,
                result
            )

    return result

def collect_shader_properties(node, path="$", result=None):
    if result is None:
        result = []

    if isinstance(node, dict):
        props = node.get("m_Props")
        if isinstance(props, list):
            for p in props:
                if isinstance(p, dict):
                    result.append({
                        "path": path + ".m_Props",
                        "name": p.get("m_Name"),
                        "description": p.get("m_Description"),
                        "type": p.get("m_Type"),
                        "default": [
                            p.get("m_DefValue_0_"),
                            p.get("m_DefValue_1_"),
                            p.get("m_DefValue_2_"),
                            p.get("m_DefValue_3_"),
                        ],
                    })

        for key, value in node.items():
            collect_shader_properties(
                value,
                path + "." + str(key),
                result
            )

    elif isinstance(node, (list, tuple)):
        for i, value in enumerate(node):
            collect_shader_properties(
                value,
                "{}[{}]".format(path, i),
                result
            )

    return result

def collect_constant_buffers(node, path="$", result=None):
    if result is None:
        result = []

    if isinstance(node, dict):
        if "byteSize" in node and "params" in node:
            result.append({
                "path": path,
                "name": get_name(node.get("name")),
                "byteSize": node.get("byteSize"),
                "params": node.get("params"),
            })

        for key, value in node.items():
            collect_constant_buffers(
                value,
                path + "." + str(key),
                result
            )

    elif isinstance(node, (list, tuple)):
        for i, value in enumerate(node):
            collect_constant_buffers(
                value,
                "{}[{}]".format(path, i),
                result
            )

    return result

def append_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2, default=str)
        f.write("\n")

report = []
index_rows = []
found_total = 0
binary_total = 0
kernel_total = 0
errors = []

report.append("ANIIMO - VEGETATION TARGET DUMP")
report.append("DATE=" + datetime.now().isoformat(timespec="seconds"))
report.append("UNITYPY=" + package_version("UnityPy"))
report.append("ROOT=" + ROOT)
report.append("BUNDLES_TARGETED=" + str(len(TARGETS)))
report.append("")

for bundle_name, object_targets in TARGETS.items():
    bundle_path = os.path.join(ROOT, bundle_name)
    report.append("=" * 78)
    report.append("BUNDLE=" + bundle_name)

    if not os.path.isfile(bundle_path):
        report.append("STATUS=MISSING")
        report.append("")
        errors.append("BUNDLE MISSING: " + bundle_name)
        continue

    before_hash = sha256_file(bundle_path)
    report.append("SIZE=" + str(os.path.getsize(bundle_path)))
    report.append("SHA256_BEFORE=" + before_hash)

    try:
        env = UnityPy.load(bundle_path)
        objects = list(env.objects)
        report.append("OBJECTS_IN_BUNDLE=" + str(len(objects)))

        wanted = set(object_targets.keys())
        matched = 0

        for obj in objects:
            if int(obj.path_id) not in wanted:
                continue

            path_id = int(obj.path_id)
            expected_type, expected_name = object_targets[path_id]
            actual_type = getattr(obj.type, "name", str(obj.type))

            try:
                actual_name = obj.peek_name() or ""
            except Exception:
                actual_name = ""

            label = "{}_{}_{}".format(
                actual_type,
                slug(expected_name, 55),
                str(path_id).replace("-", "neg")
            )
            label = slug(label, 110)

            obj_folder = os.path.join(OBJ_DIR, label)
            os.makedirs(obj_folder, exist_ok=True)

            raw_path = os.path.join(obj_folder, "object_original.raw.bin")
            tree_path = os.path.join(obj_folder, "object_typetree.json")

            try:
                raw = obj.get_raw_data()
                with open(raw_path, "wb") as f:
                    f.write(raw)
                raw_size = len(raw)
                raw_hash = sha256_bytes(raw)
            except Exception as e:
                raw_size = -1
                raw_hash = ""
                errors.append("{} raw export: {}".format(label, repr(e)))

            try:
                tree = obj.parse_as_dict()
                parse_status = "OK"
            except Exception as e:
                tree = None
                parse_status = "ERROR"
                errors.append("{} parse: {}".format(label, repr(e)))
                report.append("OBJECT_PARSE_ERROR={} {}".format(label, repr(e)))

            binary_records = []
            kernel_info = []
            shader_props = []
            constant_buffers = []

            if tree is not None:
                kernel_info = collect_kernel_info(tree)
                shader_props = collect_shader_properties(tree)
                constant_buffers = collect_constant_buffers(tree)

                safe_tree = extract_binary_fields(
                    tree, label, binary_records
                )
                append_json(tree_path, safe_tree)

                binary_total += len(binary_records)
                kernel_total += len(kernel_info)

                if actual_type == "ComputeShader":
                    append_json(
                        os.path.join(obj_folder, "kernel_reflection.json"),
                        {
                            "kernels": kernel_info,
                            "constant_buffers": constant_buffers,
                        }
                    )

                if actual_type == "Shader":
                    append_json(
                        os.path.join(obj_folder, "shader_properties.json"),
                        shader_props
                    )

            found_total += 1
            matched += 1

            report.append("")
            report.append("OBJECT=" + label)
            report.append("TYPE=" + actual_type)
            report.append("PATH_ID=" + str(path_id))
            report.append("EXPECTED_NAME=" + expected_name)
            report.append("PEEK_NAME=" + str(actual_name))
            report.append("TYPE_MATCH=" + str(actual_type == expected_type))
            report.append("PARSE_STATUS=" + parse_status)
            report.append("RAW_SIZE=" + str(raw_size))
            report.append("RAW_SHA256=" + raw_hash)
            report.append("BINARY_FIELDS_EXTRACTED=" + str(len(binary_records)))

            if actual_name and actual_name != expected_name:
                report.append("NAME_NOTE=Nome diferente do esperado no inventario.")

            if actual_type == "ComputeShader":
                report.append("KERNELS_WITH_CODE=" + str(len(kernel_info)))
                for k in kernel_info:
                    report.append(
                        "KERNEL | name={} | path={} | code_bytes={} | threads={} | "
                        "cbs={} | in={} | out={} | textures={} | samplers={}".format(
                            k.get("name"),
                            k.get("path"),
                            k.get("code_size"),
                            compact(k.get("threadGroupSize")),
                            k.get("constant_resources"),
                            k.get("input_buffers"),
                            k.get("output_buffers"),
                            k.get("textures"),
                            k.get("builtin_samplers"),
                        )
                    )

                report.append("CONSTANT_BUFFERS=" + str(len(constant_buffers)))
                for cb in constant_buffers:
                    report.append(
                        "CB | name={} | bytes={} | params={}".format(
                            cb.get("name"),
                            cb.get("byteSize"),
                            compact(cb.get("params"), 1200)
                        )
                    )

            elif actual_type == "Shader":
                report.append("SHADER_PROPERTIES=" + str(len(shader_props)))
                for p in shader_props:
                    report.append(
                        "PROPERTY | {} | type={} | desc={} | default={}".format(
                            p.get("name"),
                            p.get("type"),
                            p.get("description"),
                            compact(p.get("default"))
                        )
                    )

            if binary_records:
                for b in binary_records:
                    report.append(
                        "BINARY | {} | bytes={} | sha256={}".format(
                            b["file"], b["size"], b["sha256"]
                        )
                    )

            report.append("OBJECT_FOLDER=" + os.path.relpath(obj_folder, OUT))

            index_rows.append({
                "bundle": bundle_name,
                "path_id": path_id,
                "type": actual_type,
                "expected_name": expected_name,
                "actual_name": actual_name,
                "parse_status": parse_status,
                "raw_size": raw_size,
                "raw_sha256": raw_hash,
                "binary_fields": len(binary_records),
                "kernels_with_code": len(kernel_info),
                "object_folder": os.path.relpath(obj_folder, OUT),
            })

        missing = wanted - {
            int(o.path_id) for o in objects if int(o.path_id) in wanted
        }

        report.append("TARGET_OBJECTS_FOUND={}/{}".format(matched, len(wanted)))
        if missing:
            report.append("MISSING_PATH_IDS=" + ",".join(map(str, sorted(missing))))
            errors.append(
                "{} missing IDs: {}".format(bundle_name, sorted(missing))
            )

    except Exception as e:
        report.append("BUNDLE_LOAD_ERROR=" + repr(e))
        report.append(traceback.format_exc())
        errors.append("BUNDLE ERROR {}: {}".format(bundle_name, repr(e)))

    after_hash = sha256_file(bundle_path)
    report.append("SHA256_AFTER=" + after_hash)
    report.append("ORIGINAL_UNCHANGED=" + str(before_hash == after_hash))
    report.append("")

# ------------------------------------------------------------
# Índice CSV
# ------------------------------------------------------------

csv_path = os.path.join(OUT, "01_INDEX.csv")
columns = [
    "bundle", "path_id", "type", "expected_name", "actual_name",
    "parse_status", "raw_size", "raw_sha256", "binary_fields",
    "kernels_with_code", "object_folder"
]

with open(csv_path, "w", newline="", encoding="utf-8-sig") as f:
    writer = csv.DictWriter(f, fieldnames=columns)
    writer.writeheader()
    writer.writerows(index_rows)

report.append("=" * 78)
report.append("FINAL SUMMARY")
report.append("OBJECTS_FOUND=" + str(found_total))
report.append("BINARY_FIELDS_EXTRACTED=" + str(binary_total))
report.append("KERNELS_WITH_CODE=" + str(kernel_total))
report.append("ERRORS=" + str(len(errors)))
for e in errors:
    report.append("ERROR=" + e)

report.append("")
report.append("NOTES:")
report.append("- Nenhum arquivo UAB original foi editado.")
report.append("- object_original.raw.bin guarda os bytes originais do objeto.")
report.append("- object_typetree.json guarda os campos estruturados.")
report.append("- Campos code/m_SubProgramBlob foram extraídos separadamente quando eram sequências de bytes.")
report.append("- Os binários extraídos ainda não foram descompilados.")
report.append("- O relatório não presume semântica para campos cujo significado não está documentado.")

report_path = os.path.join(OUT, "00_REPORT.txt")
with open(report_path, "w", encoding="utf-8") as f:
    f.write("\n".join(report) + "\n")

# ------------------------------------------------------------
# ZIP do pacote completo
# ------------------------------------------------------------

zip_path = OUT.rstrip("\\/") + "_PACKAGE.zip"

with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
    for base, dirs, files in os.walk(OUT):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        for name in files:
            full = os.path.join(base, name)
            relative = os.path.relpath(full, OUT)
            z.write(full, arcname=relative)

print("COLETA CONCLUIDA")
print("OBJECTS_FOUND={}".format(found_total))
print("BINARY_FIELDS_EXTRACTED={}".format(binary_total))
print("KERNELS_WITH_CODE={}".format(kernel_total))
print("ERRORS={}".format(len(errors)))
print("REPORT={}".format(report_path))
print("INDEX={}".format(csv_path))
print("PACKAGE={}".format(zip_path))
print("PACKAGE_SIZE={}".format(os.path.getsize(zip_path)))
