# PlatformIO post-build script: produce a single merged image for manual
# flashing (M5Burner / M5Launcher). Version and rogue/AP-less are resolved from
# the environment build flags, so the output is always versioned and the build
# ABORTS (sys.exit(1)) if FW_VERSION is missing.
#
# Canonical output dir: <repo>/dist/
#   dist/hcxdumptool-esp32s3-v<FW_VERSION>-merged.bin          (APLESS_ROGUE_AP=0)
#   dist/hcxdumptool-esp32s3-v<FW_VERSION>-rogueap-merged.bin  (APLESS_ROGUE_AP=1)
Import("env")

import os
import re
import sys

CHIP = "esp32s3"
# Standard Arduino-ESP32 layout: bootloader @ 0x0, partition table @ 0x8000,
# application @ 0x10000.
SEGMENTS = [
    ("0x0", "bootloader.bin"),
    ("0x8000", "partitions.bin"),
    ("0x10000", "firmware.bin"),
]


def _clean(value):
    """Normaliza un valor de macro leído de la config/entorno: quita comillas y
    las comillas escapadas que PlatformIO mantiene en build_flags."""
    v = str(value).strip()
    v = v.replace('\\"', '"')
    return v.strip('"')


def _resolve_define(env, name):
    """Devuelve el valor de un macro -D (o '1' para -DNAME), o None si no está."""
    # 1) Defines ya parseados por SCons (lo más fiable).
    for d in env.get("CPPDEFINES", []) or []:
        if isinstance(d, (tuple, list)) and len(d) == 2 and d[0] == name:
            return _clean(d[1])
        if isinstance(d, str):
            if d == name:
                return "1"
            if d.startswith(name + "="):
                return _clean(d[len(name) + 1:])

    # 2) Build flags crudos ya fusionados.
    for f in env.get("BUILD_FLAGS", []) or []:
        m = re.match(r'^-D%s=(.*)$' % re.escape(name), f)
        if m:
            return _clean(m.group(1))
        if f == '-D' + name:
            return "1"

    # 3) Opción de proyecto cruda (fallback).
    try:
        flags = env.GetProjectOption("build_flags")
    except Exception:
        flags = []
    if isinstance(flags, str):
        flags = [flags]
    for f in flags or []:
        m = re.match(r'^-D%s=(.*)$' % re.escape(name), f)
        if m:
            return _clean(m.group(1))
        if f.strip() == '-D' + name:
            return "1"

    return None


def merge_bin(source, target, env):
    version = _resolve_define(env, "FW_VERSION")
    if not version:
        sys.stderr.write(
            "merge_bin: ERROR: FW_VERSION no definido en build_flags; "
            "abortando (no se emite binario sin versión).\n")
        sys.exit(1)

    rogue = _resolve_define(env, "APLESS_ROGUE_AP") in ("1", "true", "yes")

    build_dir = env.subst("$BUILD_DIR")
    project_dir = env.subst("$PROJECT_DIR")
    # dist/ canónico en la RAÍZ del repo (un nivel por encima de firmware/).
    out_dir = os.path.abspath(os.path.join(project_dir, "..", "dist"))
    os.makedirs(out_dir, exist_ok=True)

    if rogue:
        out_name = "hcxdumptool-esp32s3-v%s-rogueap-merged.bin" % version
    else:
        out_name = "hcxdumptool-esp32s3-v%s-merged.bin" % version
    out = os.path.join(out_dir, out_name)

    py = env.subst("$PYTHONEXE")
    cmd = [py, "-m", "esptool", "--chip", CHIP, "merge_bin", "-o", out]
    for offset, name in SEGMENTS:
        path = os.path.join(build_dir, name)
        if not os.path.isfile(path):
            print("merge_bin: missing %s, skipping merge" % path)
            return
        cmd += [offset, path]

    print("merge_bin: " + " ".join(cmd))
    rc = env.Execute(" ".join(cmd))
    if rc != 0:
        print("merge_bin: FAILED (rc=%s)" % rc)
        return
    print("merged image written to %s" % out)


env.AddPostAction("$BUILD_DIR/${PROGNAME}.bin", merge_bin)
