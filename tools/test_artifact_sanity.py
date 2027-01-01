#!/usr/bin/env python3
"""只读传入的 arm64、armv7 成品，逐项在临时包上验证 ./bin/artifact_sanity_check.sh。"""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]


def check(path, abi, scenario, expected):
    result = subprocess.run(
        ["sh", ROOT / "bin/artifact_sanity_check.sh", path],
        env=dict(os.environ, HNC_EXPECT_ABI=abi), timeout=45, cwd=ROOT,
        capture_output=True, text=True,
    )
    failures = [s for s in result.stdout.splitlines() if s.startswith("[FAIL]")]
    if result.returncode != int(bool(expected)) or (expected and not any(expected in s for s in failures)):
        raise AssertionError((abi, scenario, result.returncode, failures, result.stderr))
    print("PASS", abi, scenario, *failures)


def exercise(path, abi, other):
    check(path, abi, "完整成品", "")
    with ZipFile(path) as z:
        files = {item.filename: z.read(item) for item in z.infolist() if not item.is_dir()}
    prop = files["module.prop"]
    channel = "update-dev.json" if re.search(rb"^version=.*-(alpha|beta|rc)", prop, re.M) else "update.json"
    mutations = [
        *(("缺失 " + name, name, None, name) for name in
          ("action.sh", "customize.sh", "post-fs-data.sh", "service.sh", "uninstall.sh", "bin/hnc_watchdog")),
        ("空启动脚本", "service.sh", b"", "service.sh"),
        ("空首页", "webroot/index.html", b"", "webroot/index.html"),
        ("错误 ABI 标记", "bin/hnc_pkg_abi", other.encode() + b"\n", "ABI"),
        ("错误 BPF 目标", "bin/hnc_clsact.o", files["bin/hnc_ipc"], "hnc_clsact.o"),
        ("错误 ELF 类", "bin/hnc_ipc", files["bin/hnc_ipc"][:4] + b"\0" + files["bin/hnc_ipc"][5:], "hnc_ipc"),
        ("错误模块 ID", "module.prop", re.sub(rb"(?m)^id=.*", b"id=other", prop), "id"),
        ("错误版本名", "module.prop", re.sub(rb"(?m)^version=.*", b"version=v0.0.0", prop), "version"),
        ("错误版本码", "module.prop", re.sub(rb"(?m)^versionCode=.*", b"versionCode=1", prop), "versionCode"),
        ("清单与版本码不一致", channel, re.sub(rb'("versionCode"\s*:\s*)[0-9]+', rb'\g<1>1', files[channel]), channel),
        ("重复版本码", "module.prop", prop + b"\nversionCode=1\n", "versionCode"),
        ("错误订阅", "module.prop", re.sub(rb"(?m)^updateJson=.*", b"", prop) if abi == "arm64-v8a"
         else prop + b"\nupdateJson=https://example.invalid/update.json\n", "updateJson"),
    ]
    if "bin/hnc_runtime.manifest" in files:
        mutations.extend([
            ("缺运行清单", "bin/hnc_runtime.manifest", None, "hnc_runtime.manifest"),
            ("缺运行清单校验脚本", "bin/hnc_manifest.sh", None, "hnc_runtime.manifest"),
            ("运行文件等长变化", "webroot/index.html", bytes([files["webroot/index.html"][0] ^ 1])
             + files["webroot/index.html"][1:], "hnc_runtime.manifest"),
        ])
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp) / "sample.zip"
        for scenario, name, replacement, expected in mutations:
            with ZipFile(dest, "w") as out:
                for entry, content in files.items():
                    if entry != name:
                        out.writestr(entry, content)
                    elif replacement is not None:
                        out.writestr(name, replacement)
            check(dest, abi, scenario, expected)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arm64", type=Path)
    parser.add_argument("armv7", type=Path)
    args = parser.parse_args()
    exercise(args.arm64.resolve(), "arm64-v8a", "armeabi-v7a")
    exercise(args.armv7.resolve(), "armeabi-v7a", "arm64-v8a")
