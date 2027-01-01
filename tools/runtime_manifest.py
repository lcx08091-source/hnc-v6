#!/usr/bin/env python3
"""按最终 ZIP 内的字节生成运行文件清单。--check 只读核验，目录模式供隔离夹具使用。"""
import argparse
from hashlib import sha256
from pathlib import Path
import re
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

MANIFEST = "bin/hnc_runtime.manifest"
HTTPD = "daemon/hnc_httpd/hnc_httpd"
REQUIRED = {
    HTTPD, "webroot/index.html", "webroot/js/core.js",
    *("bin/" + name for name in (
        "hnc_pkg_abi", "hnc_manifest.sh", "hnc_runtime_sync.sh", "hnc_rollback.sh",
        "hnc_arch.sh", "hnc_dpid", "hnc_watchdog", "hnc_launcher", "fork_probe",
        "hotspotd", "hnc_ipc", "mdns_resolve", "hnc_tc_ingress", "hnc_clsact_ctl",
        "hnc_clsact.o", "hnc_applabel.dex",
    )),
}


def build_manifest(names, read):
    files = {name for name in names if name != MANIFEST and
             (name.startswith(("bin/", "webroot/")) or name == HTTPD)}
    missing = REQUIRED - files
    if missing:
        raise ValueError(f"缺少运行组件 {sorted(missing)}")
    abi = read("bin/hnc_pkg_abi").decode("ascii").strip()
    if abi not in ("arm64-v8a", "armeabi-v7a"):
        raise ValueError(f"未知 ABI {abi}")
    # 安装器和用户都可切换管理器订阅，仅排除这一行。
    prop = re.sub(b"^updateJson=.*\n?", b"", read("module.prop"), flags=re.M)
    codes = re.findall(b"^versionCode=([0-9]+)$", prop, re.M)
    if len(codes) != 1 or not re.search(b"^id=hotspot_net_ctl$", prop, re.M):
        raise ValueError("模块版本或 ID 异常")
    rows = []
    for name in sorted(files):
        if not re.fullmatch(r"[a-zA-Z0-9_./@+-]+", name) or any(
                not part or part.startswith(".") for part in name.split("/")):
            raise ValueError(f"无效的受管文件路径 {name!r}")
        content = read(name)
        if not content:
            raise ValueError(f"运行组件为空 {name}")
        rows.append(f"{len(content)} {sha256(content).hexdigest()} {name}\n")
    body = "".join(rows).encode("ascii")
    header = f"hnc-runtime-v1 {abi} {codes[0].decode()} {sha256(prop).hexdigest()} {sha256(body).hexdigest()}\n"
    return header.encode("ascii") + body


def process(path, check=False):
    if path.is_dir():
        names = [p.relative_to(path).as_posix() for top in ("bin", "webroot", "daemon")
                 for p in (path / top).rglob("*") if p.is_file()]
        manifest = build_manifest(names, lambda name: (path / name).read_bytes())
        if not check:
            (path / MANIFEST).write_bytes(manifest)
        stored = (path / MANIFEST).read_bytes()
    else:
        if not path.is_file():
            raise FileNotFoundError(path)
        with ZipFile(path, "r" if check else "a") as archive:
            names = [info.filename for info in archive.infolist() if not info.is_dir()]
            if len(set(names)) != len(names):
                raise ValueError("ZIP 内存在重复路径")
            manifest = build_manifest(names, archive.read)
            if not check and MANIFEST not in names:
                info = ZipInfo(MANIFEST)
                info.external_attr = 0o100644 << 16
                archive.writestr(info, manifest, compress_type=ZIP_DEFLATED)
            stored = archive.read(MANIFEST)
    if stored != manifest:
        raise ValueError(f"{path} 清单与成品内容不符")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("packages", nargs="+", type=Path)
    args = parser.parse_args()
    for package in args.packages:
        process(package, args.check)
