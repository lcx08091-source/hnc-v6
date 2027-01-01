#!/usr/bin/env python3
"""从可信 git archive 验收 WebUI 和 Go 处理函数，保留独立进程、临时数据和每组日志。

./tools/netns/unit.sh python3 test/js/run_contracts.py --ref HEAD --strict --out /tmp/hnc-contracts
./tools/netns/unit.sh python3 test/js/run_contracts.py --archive src.tar.gz --pages --out /tmp/hnc-pages

需要含 tarfile.data_filter 的 Python 3.11+、Go（支持 -race）、Node、Playwright 和 Chromium。
用 NODE_PATH 指定已安装的 Playwright，用 CHROMIUM_PATH 指定浏览器。不会启动网络监听。
"""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import time


REPO = Path(__file__).resolve().parents[2]


# CI 按文件名、导出的 Go 声明、编译产物和实际结束的联动轮次逐项核对。
# 旧版归档和独立页面保留原入口，不套用当前版本的用例表。
CONTRACTS = {
    "access_contract.cjs": "TestWebUIAccessContract",
    "alert_contract.cjs": "TestWebUIAlertContract",
    "bandwidth_contract.cjs": "TestWebUIBandwidthContract",
    "billing_contract.cjs": "TestWebUIBillingContract",
    "device_rename650_contract.cjs": "TestWebUIDeviceRename650Contract",
    "device_verify650_contract.cjs": "TestWebUIDeviceVerify650Contract",
    "dpi_quic650_contract.cjs": "TestWebUIDPIQUIC650Contract",
    "filter_contract.cjs": "TestWebUIFilterContract",
    "host_firewall_contract.cjs": "TestWebUIHostFirewallContract",
    "host_identity_contract.cjs": "TestWebUIHostIdentityContract",
    "hotspot_contract.cjs": "TestWebUIHotspotContract",
    "hotspot_features_contract.cjs": "TestWebUIHotspotFeaturesContract",
    "merge_contract.cjs": "TestWebUIMergeContract",
    "netem_contract.cjs": "TestWebUINetemContract",
    "notifications_contract.cjs": "TestWebUINotificationsContract",
    "offline_cleanup_contract.cjs": "TestWebUIOfflineCleanupContract",
    "radio_contract.cjs": "TestWebUIRadioContract",
    "rmac_contract.cjs": "TestWebUIRmacContract",
    "settings_lazy_contract.cjs": "TestWebUISettingsLazyContract",
    "stats_contract.cjs": "TestWebUIStatsContract",
    "workbench_contract.cjs": "TestWebUIWorkbenchContract",
    "vector_contract.cjs": "TestWebUIVectorContract",
}


def check_contracts(cases):
    if set(cases) != CONTRACTS.keys() or len(set(CONTRACTS.values())) != len(cases):
        raise SystemExit(f"联动脚本清单不一致，缺少 {sorted(CONTRACTS.keys() - set(cases))}，"
                         f"未登记 {sorted(set(cases) - CONTRACTS.keys())}")


def check_results(case, path):
    # 无线页用同一个测试分别验收手动和引导流程，两个进程都要正常结束。
    expected = [CONTRACTS[case]] * (2 if case == "radio_contract.cjs" else 1)
    actual = path.read_text().splitlines() if path.is_file() else []
    if actual != expected:
        raise ValueError(f"{case} 实际完成 {actual}，预期 {expected}")


def run(args, work, out):
    arch = work / "source.tar"
    if args.ref is not None:
        rev = subprocess.check_output(
            ["git", "rev-parse", "--verify", "--end-of-options", args.ref + "^{commit}"],
            cwd=REPO, text=True).strip()
        subprocess.run(["git", "archive", "-o", arch, rev], cwd=REPO, check=True)
    else:
        # 绑定同一份输入的校验值和解压结果，避免外部文件在长测试期间被替换。
        shutil.copyfile(args.archive, arch)
    dest = work / "src"
    with tarfile.open(arch, "r:*") as tar:
        tar.extractall(dest, filter="data")
        revision = tar.pax_headers.get("comment", "归档未提供提交号")
    roots = [f.parents[2] for f in dest.rglob("test/js/ui_contract.cjs")]
    if len(roots) != 1:
        raise SystemExit("归档应包含唯一的 test/js/ui_contract.cjs")
    root, js = roots[0], roots[0] / "test/js"
    cases = sorted(f.name for f in js.glob("*_contract.cjs") if f.name != "ui_contract.cjs")
    if args.strict:
        check_contracts(cases)
    if args.pages:
        helpers = {"extract_fns.js", "reports_http.cjs", "preview_idle.cjs"}
        cases = sorted(f.name for f in js.iterdir() if f.suffix in (".cjs", ".js")
                       and f.name not in helpers and not f.name.endswith("_contract.cjs"))
    if not cases:
        raise SystemExit("归档中没有指定类型的用例")
    env = os.environ.copy()
    env["GOWORK"] = "off"
    env["NODE_PATH"] = os.pathsep.join(filter(None, [env.get("NODE_PATH"), str(REPO / "node_modules")]))
    env.setdefault("GOMAXPROCS", "1")

    def output(*cmd):
        return subprocess.check_output(cmd, cwd=root, env=env, text=True).strip()

    with arch.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    browser = env.get("CHROMIUM_PATH") or output("node", "-p", "require('playwright').chromium.executablePath()")
    playwright = output("node", "-p", "require('playwright/package.json').version")
    started = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    index = out / "index.md"
    index.write_text("\n".join([
        "# HNC 独立页面回归" if args.pages else "# HNC 移动页面与 Go 联动验收", "",
        ("运行归档自带的页面脚本、离线预览和浏览器断言。该组不验证实际网络或 Android 硬件。" if args.pages else
         "Chromium 拦截页面请求，经标准输入送入独立的 Go 测试进程。使用临时配置和脚本回执，未验证 Android、内核限速或防火墙效果。"), "",
        f"- 开始时间 {started}", f"- 源码提交 {revision}", f"- 归档 SHA-256 {digest}",
        f"- {platform.system()} {platform.machine()} · {output('go', 'version')} · GOMAXPROCS={env['GOMAXPROCS']}",
        f"- Node {output('node', '-v')} · Playwright {playwright} · {output(browser, '--version')}",
        "", "| 阶段 | 结果 | 用时 | 日志 |", "|---|---|---:|---|", ""]), encoding="utf-8")

    def step(name, cmd, cwd=root, case=None):
        start = time.monotonic()
        log = out / (name + ".log")
        with log.open("w", encoding="utf-8") as f:
            print("$", shlex.join(map(str, cmd)), file=f, flush=True)
            child_env = env.copy()
            if args.strict and case:
                receipt = out / (name + ".results")
                child_env["HNC_CONTRACT_RESULT"] = str(receipt)
            rc = subprocess.run(cmd, cwd=cwd, env=child_env, stdout=f, stderr=subprocess.STDOUT).returncode
            if args.strict and case and rc == 0:
                try:
                    check_results(case, receipt)
                except ValueError as err:
                    print(err, file=f)
                    rc = 1
        row = f"| {name} | {'通过' if rc == 0 else '失败'} | {time.monotonic()-start:.2f} s | [{log.name}]({log.name}) |"
        with index.open("a", encoding="utf-8") as report:
            print(row, file=report)
        print(row, flush=True)
        if rc:
            print("\n".join(log.read_text(errors="replace").splitlines()[-25:]), flush=True)
        return rc == 0

    # 不替换归档里的测试或网页。新版只编译一次，历史版本沿用各自的编译入口。
    extra = []
    if not args.pages and "--emit-contract-go" in (js / "ui_contract.cjs").read_text(encoding="utf-8"):
        go = root / "daemon/hnc_httpd"
        overlay, binary = work / "overlay.json", work / "httpd.test"
        files = {}
        for case in cases:
            name = "webui_" + Path(case).stem + "_test.go"
            fixture = work / name
            source = output("node", js / case, "--emit-contract-go")
            if args.strict:
                names = re.findall(r"^func\s+(Test\w+)\s*\(", source, re.MULTILINE)
                if names != [CONTRACTS[case]] or (go / name).exists():
                    raise SystemExit(f"{case} 联动声明错误或覆盖已有文件 {name}，实际声明 {names}")
            fixture.write_text(source + "\n", encoding="utf-8")
            files[str(go / name)] = str(fixture)
        overlay.write_text(json.dumps({"Replace": files}), encoding="utf-8")
        if not step("build", ["go", "test", "-c", "-race", "-overlay=" + str(overlay), "-o", binary, "."], go):
            with index.open("a", encoding="utf-8") as report:
                print("\n构建失败，未执行 " + "、".join(cases), file=report)
            return 1
        if args.strict:
            selected = output(binary, "-test.list=^TestWebUI.*Contract$").splitlines()
            if sorted(selected) != sorted(CONTRACTS.values()):
                raise SystemExit(f"编译产物联动测试清单不一致 {selected}")
        extra = ["--contract-bin", binary]
    elif args.strict:
        raise SystemExit("当前联动门禁需要归档支持 --emit-contract-go")
    results = []
    for case in cases:
        # 历史行为对照默认只记录观察结果。验收必须启用修复后的断言。
        args_for_case = [root, "fixed"] if case == "check-ui.cjs" else extra
        results.append(step(Path(case).stem, ["node", js / case, *args_for_case], case=case))
    with index.open("a", encoding="utf-8") as report:
        print(f"\n已执行归档内的 {len(results)} 组，{sum(results)} 组通过，{results.count(False)} 组失败。", file=report)
        print("\n结束时间 " + dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), file=report)
    return int(not all(results))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--ref", help="本地 git 提交或分支")
    source.add_argument("--archive", type=Path, help="可信 git archive 生成的 tar 或 tar.gz 文件")
    parser.add_argument("--out", type=Path, required=True, help="新的或空的日志目录")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--strict", action="store_true", help="按当前构建要求核对全部联动脚本和实际运行结果")
    mode.add_argument("--pages", action="store_true", help="运行独立页面回归，包含设备能力和回退提示")
    options = parser.parse_args()
    os.umask(0o077)
    logs = options.out.resolve()
    logs.mkdir(parents=True, exist_ok=True)
    if any(logs.iterdir()):
        parser.error("日志目录非空，请另选目录以保留前次证据")
    with tempfile.TemporaryDirectory(prefix="hnc-contracts-") as tmp:
        raise SystemExit(run(options, Path(tmp), logs))
