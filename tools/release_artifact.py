#!/usr/bin/env python3
"""固定发行构建的工具选择，记录两个 ABI 各自的解压摘要，离线比较两次同 ABI 构建。"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
from zipfile import BadZipFile, ZipFile

from runtime_manifest import MANIFEST, HTTPD, process

ABIS = {"arm64-v8a": "arm64", "armeabi-v7a": "arm"}
BPF = "bin/hnc_clsact.o"
DEX = "bin/hnc_applabel.dex"
GO = (HTTPD, "bin/hnc_dpid", "bin/hnc_watchdog")
NDK = "30.0.16248370"
GOVERSION = "go1.27.5"
JAVAC_ARGS = ["-source", "8", "-target", "8", "-encoding", "UTF-8"]
D8_ARGS = ["--release", "--min-api", "21"]
BUILD_IDS = {".note.gnu.build-id": (b"GNU\0", 3), ".note.go.buildid": (b"Go\0\0", 4)}


def digest(raw):
    return sha256(raw).hexdigest()


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def sdk():
    home = Path(os.environ["ANDROID_HOME"])
    build = home / "build-tools/34.0.0"
    jar = home / "platforms/android-34/android.jar"
    # 同一 API 级别仍可能被 sdkmanager 更新。更换工具时须同时复核成品差异。
    for file, expected in (
        (build / "lib/d8.jar", "d43c8a94c9b1f1da1a7cc49c32b81e8cee1708b37ee8b530a81a0688222b42c0"),
        (jar, "6cea1df3efb77103ac3e2beb9bf4718964b0e0869ab16d39d29d5cbae1c147ad"),
    ):
        if digest(file.read_bytes()) != expected:
            raise ValueError(f"SDK 组件版本不匹配 {file}")
    return build / "d8", jar


def build_dex(dest):
    d8, jar = sdk()
    with tempfile.TemporaryDirectory() as tmp:
        classes = Path(tmp) / "classes"
        classes.mkdir()
        subprocess.run(["javac", *JAVAC_ARGS, "-bootclasspath", jar, "-d", classes,
                        *sorted(Path("tools/applabel").glob("*.java"))], check=True)
        subprocess.run([d8, *D8_ARGS, "--lib", jar, "--output", tmp,
                        *sorted(classes.rglob("*.class"))], check=True)
        dex = (Path(tmp) / "classes.dex").read_bytes()
        if b"io/hnc/applabel/AppLabel" not in dex:
            raise ValueError("DEX 缺少 AppLabel 类")
        dest.write_bytes(dex)
        dest.chmod(0o644)
        print(output(d8, "--version"), digest(dex))


def elf_details(raw):
    # 仅解析本项目生成的 ELF32/ELF64 小端普通节表。保留段间字节和文件头的比较。
    word = raw[4]
    if word not in (1, 2) or raw[5] != 1:
        raise ValueError("ELF 类或字节序异常")
    if word == 1:
        pos, = struct.unpack_from("<I", raw, 32)
        table, header = struct.Struct("<10I"), 46
    else:
        pos, = struct.unpack_from("<Q", raw, 40)
        table, header = struct.Struct("<IIQQQQIIQQ"), 58
    step, count, index = struct.unpack_from("<HHH", raw, header)
    if step != table.size or not 0 < index < count or pos + step * count > len(raw):
        raise ValueError("ELF 节表异常")
    rows = [table.unpack_from(raw, pos + i * step) for i in range(count)]
    start, length = rows[index][4:6]
    names = raw[start:start + length]
    sections = {}
    rest = bytearray(raw)
    for name_at, kind, flags, _, offset, size, *_ in rows[1:]:
        name = names[name_at:names.index(0, name_at)].decode("ascii")
        # SHT_NOBITS 的大小在节表中，不对应文件内的可读范围。
        body = b"" if kind == 8 else raw[offset:offset + size]
        if not name or name in sections or (kind != 8 and len(body) != size):
            raise ValueError(f"ELF 节异常 {name!r}")
        sections[name] = {"size": size, "sha256": digest(body), "exec": bool(flags & 4)}
        if name in BUILD_IDS and kind == 7 and not flags & 4:
            # 只豁免匹配的单条构建标识负载。名称、类型、长度、填充与其他节仍按字节比较。
            owner, tag = BUILD_IDS[name]
            owner_len, length, actual_tag = struct.unpack_from("<III", body)
            if (owner_len == 4 and body[12:16] == owner and actual_tag == tag and
                    (length + 3) // 4 * 4 + 16 == size):
                rest[offset + 16:offset + 16 + length] = bytes(length)
    return {"sections": sections, "without_build_ids_sha256": digest(rest)}


def inspect(path):
    files = {}
    with ZipFile(path) as archive:
        for item in archive.infolist():
            if item.is_dir():
                continue
            name = item.filename
            if name in files or any(p in ("", ".", "..") for p in name.split("/")):
                raise ValueError(f"重复或异常路径 {name}")
            raw = archive.read(item)
            files[name] = {"size": len(raw), "sha256": digest(raw)}
            if raw.startswith(b"\x7fELF"):
                files[name].update(elf_details(raw))
        abi = archive.read("bin/hnc_pkg_abi").decode().strip()
        if abi not in ABIS:
            raise ValueError(f"ABI 错误 {abi}")
    if MANIFEST in files:
        process(path, check=True)
    return abi, files


def compare(first, second, reason):
    abi, a = inspect(first)
    other, b = inspect(second)
    if abi != other:
        print("ABI 不一致", abi, other)
        return False
    print(abi, first, second, len(a), len(b))
    ok = True
    for name in sorted(a.keys() | b.keys()):
        left, right = a.get(name, {}), b.get(name, {})
        if left == right:
            continue
        print(name, left.get("sha256", "-"), right.get("sha256", "-"))
        # 两份均已逐字节验证过的清单只随包内数据变化。增删清单依旧算差异。
        if name == MANIFEST and left and right:
            continue
        x, y = left.get("sections", {}), right.get("sections", {})
        changed = {s for s in x.keys() | y.keys() if x.get(s) != y.get(s)}
        for sec in sorted(changed):
            u, v = x.get(sec, {}), y.get(sec, {})
            kind = "EXEC" if u.get("exec") or v.get("exec") else "DATA"
            print(" ", kind, sec, u.get("size", "-"), v.get("size", "-"),
                  u.get("sha256", "-"), v.get("sha256", "-"))
        if (changed and changed <= BUILD_IDS.keys() and
                left["without_build_ids_sha256"] == right["without_build_ids_sha256"]):
            print("  BUILD-ID", reason or "未解释")
            if reason:
                continue
        ok = False
    return ok


def build_tools():
    d8, jar = sdk()
    ndk = Path(os.environ["ANDROID_NDK"])
    llvm = ndk / "toolchains/llvm/prebuilt/linux-x86_64/bin"
    clang, strip = llvm / "clang", llvm / "llvm-strip"
    if not re.search(r"^Pkg\.Revision\s*=\s*" + re.escape(NDK) + r"$",
                     (ndk / "source.properties").read_text(), re.M):
        raise ValueError("NDK 版本不匹配")
    for name, file in (("BPFCC", clang), ("BPF_STRIP", strip)):
        if not Path(os.environ.get(name, file)).samefile(file):
            raise ValueError(f"{name} 未使用指定 NDK")
    if output("go", "env", "GOVERSION") != GOVERSION:
        raise ValueError("Go 版本不匹配")
    return {
        "ndk": NDK, "api": 28, "go": GOVERSION, "javac": output("javac", "-version"),
        "clang": output(clang, "--version").splitlines()[0], "strip": output(strip, "--version"),
        "d8": output(d8, "--version"), "d8_jar_sha256": digest((d8.parent / "lib/d8.jar").read_bytes()),
        "android_jar": "android-34", "android_jar_sha256": digest(jar.read_bytes()),
        "d8_flags": D8_ARGS, "javac_flags": JAVAC_ARGS,
        "bpf_flags": Path(os.environ["HNC_BPF_ARGS"]).read_text().splitlines(),
    }


def release_version(abi):
    prop = Path("module.prop").read_bytes()
    if abi == "armeabi-v7a":
        prop = re.sub(rb"^updateJson=.*\n?", b"", prop, flags=re.M)
    values = dict(line.split("=", 1) for line in prop.decode().splitlines() if "=" in line)
    version, code = values["version"], values["versionCode"]
    # 预发布期间稳定订阅继续留在正式版。只比较对应通道。
    channel = "update-dev.json" if re.search(r"-(alpha|beta|rc)", version) else "update.json"
    manifest = json.loads(Path(channel).read_bytes())
    if manifest["version"] != version or str(manifest["versionCode"]) != code:
        raise ValueError(f"{channel} 与 module.prop 版本不一致")
    return prop, version, code, channel


def record(path, target):
    abi, files = inspect(path)
    if target != abi or MANIFEST not in files:
        raise ValueError("目标 ABI 与包内不一致或缺少运行清单")
    prop, version, code, channel = release_version(abi)
    tools = build_tools()
    if channel not in files or not files[DEX]["size"]:
        raise ValueError(f"缺少 {channel} 或 DEX")
    for name, row in files.items():
        if name == MANIFEST:
            continue
        # 对照压缩、ABI 覆盖和 updateJson 改写之后的实际来源，防止记录了错误的工作树。
        source = Path(name)
        if abi == "armeabi-v7a" and name != BPF and "sections" in row:
            source = Path("bin/armeabi-v7a") / source.name
        if name == "module.prop":
            data = prop
        elif name == "bin/hnc_pkg_abi":
            data = (abi + "\n").encode()
        else:
            data = source.read_bytes()
        if digest(data) != row["sha256"]:
            raise ValueError(f"成品与构建目录不一致 {name}")
        sections = row.get("sections", {})
        if name == BPF:
            if not sections.get("tc", {}).get("exec") or ".BTF" not in sections:
                raise ValueError(f"BPF 缺少可执行 tc 或 BTF 节 {name}")
            row["strip"] = "llvm-strip -g"
        elif sections:
            if ".symtab" in sections:
                raise ValueError(f"残留符号表 {name}")
            row["strip"] = "llvm-strip"
        if any(s.startswith((".debug_", ".zdebug_")) for s in sections):
            raise ValueError(f"残留调试节 {name}")
        if name in GO:
            info = json.loads(output("go", "version", "-m", "-json", source))
            settings = {s["Key"]: s["Value"] for s in info["Settings"]}
            expected = {"GOOS": "android", "GOARCH": ABIS[abi], "-trimpath": "true"}
            if abi == "armeabi-v7a":
                expected.update(GOARM="7", CGO_ENABLED="1")
            if (info["GoVersion"] != GOVERSION or not expected.items() <= settings.items() or
                    not sections or code.encode() not in data or version.encode() not in data):
                raise ValueError(f"Go 目标、版本或参数不符 {name}")
            row["go_settings"] = settings
            version_field = "version" if name == HTTPD else "moduleVersion"
            flags = f"-s -w -X main.{version_field}={version} -X main.versionCode={code}"
            if settings["CGO_ENABLED"] == "1":
                flags += " -extldflags=-Wl,-z,max-page-size=16384"
            else:
                row["strip"] = "go linker -s -w"
            row["go_flags"] = ["-buildvcs=false", "-trimpath", "-ldflags=" + flags]
    recipes = (".github/workflows/build.yml", "tools/release_artifact.py", "daemon/clsact_ctl/build.sh",
               "daemon/hnc_httpd/build.sh", "daemon/hotspotd/build.sh", "daemon/hotspotd/tools/build.sh",
               "daemon/tc_netlink/build.sh", "src/launcher/build.sh", "third_party_build/build_libs.sh")
    result = {
        "commit": os.environ.get("GITHUB_SHA"), "abi": abi, "version": version, "versionCode": code,
        "zip_sha256": digest(path.read_bytes()), "tools": tools, "files": files,
        "recipe_sha256": {name: digest(Path(name).read_bytes()) for name in recipes},
    }
    dest = Path(str(path) + ".build.json")
    dest.write_text(json.dumps(result, sort_keys=True, ensure_ascii=False, indent=2) + "\n")
    print(abi, version, len(files), dest, json.dumps(tools, ensure_ascii=False))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    cmd = parser.add_subparsers(dest="cmd", required=True)
    cmd.add_parser("dex").add_argument("dest", type=Path)
    save = cmd.add_parser("record")
    save.add_argument("abi", choices=ABIS)
    save.add_argument("zip", type=Path)
    diff = cmd.add_parser("compare")
    diff.add_argument("original", type=Path)
    diff.add_argument("rebuilt", type=Path)
    diff.add_argument("--build-id-reason", default="")
    args = parser.parse_args()
    if args.cmd == "dex":
        build_dex(args.dest)
    elif args.cmd == "record":
        record(args.zip, args.abi)
    elif not compare(args.original, args.rebuilt, args.build_id_reason.strip()):
        raise SystemExit(1)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, IndexError, struct.error, BadZipFile, subprocess.CalledProcessError) as exc:
        raise SystemExit(f"成品核验失败 {exc}")
