# PlatformIO post-build script: produce a single merged image for manual
# flashing (M5Burner / M5Launcher). Output: dist/hcxdumptool-esp32s3-merged.bin
Import("env")

import os

CHIP = "esp32s3"
# Standard Arduino-ESP32 layout: bootloader @ 0x0, partition table @ 0x8000,
# application @ 0x10000.
SEGMENTS = [
    ("0x0", "bootloader.bin"),
    ("0x8000", "partitions.bin"),
    ("0x10000", "firmware.bin"),
]


def merge_bin(source, target, env):
    build_dir = env.subst("$BUILD_DIR")
    project_dir = env.subst("$PROJECT_DIR")
    out_dir = os.path.join(project_dir, "dist")
    os.makedirs(out_dir, exist_ok=True)
    out = os.path.join(out_dir, "hcxdumptool-esp32s3-merged.bin")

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
