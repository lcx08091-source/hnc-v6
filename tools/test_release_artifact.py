#!/usr/bin/env python3
"""在临时副本上验证同 ABI 复建比对。输入为只读的两个成品。"""
import argparse
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from zipfile import ZipFile

from runtime_manifest import MANIFEST, process


def compare(first, second, expected, *options):
    command = [sys.executable, "-B", Path(__file__).with_name("release_artifact.py"),
               "compare", first, second, *options]
    run = subprocess.run(command, capture_output=True, timeout=30, text=True)
    if run.returncode != int(bool(expected)) or expected not in run.stdout:
        raise AssertionError((expected, run.returncode, run.stdout, run.stderr))
    print("PASS", first.name, expected or "一致或已解释", *options)


def exercise(path, folder):
    with ZipFile(path) as z:
        files = {f.filename: z.read(f) for f in z.infolist() if not f.is_dir()}
    with_manifest = files.pop(MANIFEST, None) is not None
    changed = folder / "repack.zip"

    def rewrite(name="", content=b""):
        with ZipFile(changed, "w") as out:
            for entry in sorted(files, reverse=True):
                out.writestr(entry, content if entry == name else files[entry])
        if with_manifest:
            process(changed)

    rewrite()
    compare(path, changed, "")
    approve = ("--build-id-reason", "测试中仅改动构建标记的一个字节")
    for name, section, expected in (
        ("bin/hnc_dpid", ".note.go.buildid", "BUILD-ID"),
        ("bin/hnc_dpid", ".note.gnu.build-id", "BUILD-ID"),
        ("bin/hnc_dpid", ".text", "EXEC .text"),
        ("bin/hnc_dpid", ".rodata", "DATA .rodata"),
        ("bin/hnc_clsact.o", "tc", "EXEC tc"),
        ("bin/hnc_applabel.dex", "", "bin/hnc_applabel.dex"),
    ):
        raw = bytearray(files[name])
        offset = 0
        if section:
            elf = folder / "original"
            elf.write_bytes(raw)
            sections = subprocess.check_output(["readelf", "-WS", elf], text=True)
            match = re.search(r"\]\s+" + re.escape(section) + r"\s+\S+\s+\S+\s+([0-9a-f]+)\s+", sections)
            if not match:
                raise AssertionError((name, section))
            offset = int(match[1], 16)
            if expected == "BUILD-ID":
                offset += 16
        raw[offset] ^= 1
        rewrite(name, raw)
        if expected == "BUILD-ID":
            compare(path, changed, expected)
            compare(path, changed, "", *approve)
        else:
            compare(path, changed, expected, *approve)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arm64", type=Path)
    parser.add_argument("armv7", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        exercise(args.arm64, Path(tmp))
        exercise(args.armv7, Path(tmp))
        compare(args.arm64, args.armv7, "ABI")
