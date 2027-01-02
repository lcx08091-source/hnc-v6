#!/usr/bin/env python3
"""从仓库根运行 python3 -Bu ./test/fixtures/upgrade620.py /绝对路径/hnc_httpd。

可在 hnc_httpd 后追加 Linux BusyBox 可执行文件路径，以其 timeout 复测。
默认从 v6.1.1 升级。可加 --from-stable620、--from-alpha4 或 --from-rc1 至 --from-rc5 选择起点。
可组合 --via-rc1 至 --via-rc5、--via-stable620 和 --via-alpha4，各自跟对应 Linux 助手路径，
按版本顺序验证 v6.1.1 经指定版本连续升级，失败后退回最近已结束观察的正式版本。
宿主 Linux 和 Python 3.12，需可读的原版提交和当前源码构建的 Linux hnc_httpd。
在临时目录重放两版打包的相关文件、安装与引导脚本。老版及其他原生
组件是不可工作的占位文件。只运行指定的 Linux httpd 离线命令。服务脚本只取
安装恢复和 DPI 配置段。SIGKILL 仅用于临时测试子进程组，不操作网络、
真实服务或 Android 设置。
"""
import argparse
import ctypes
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile


REPO = Path(__file__).resolve().parents[2]
BASE = "ada83189ba92daf7b0e297136b14d531f15acb55"
OLD, OLD_TAG = "6010001", "v6.1.1"
RC1 = ("45e4613181c15aa838dc2e71ff3b1177098ac57d", "6019301", "v6.2.0-rc.1")
RC2 = ("4c64051f79d2c13220974aa1bd6b9b4624d61e0a", "6019302", "v6.2.0-rc.2")
RC3 = ("9be65cfa8f960f2f0e045e74831a4184dfffeb93", "6019303", "v6.2.0-rc.3")
RC4 = ("7c704a7d7fc4f39124396db951ca5be822986e0b", "6019304", "v6.2.0-rc.4")
# RC5 仅作过手动构建，按最后的双架构审查包固定源码。
RC5 = ("993a6aeb045cd1da916e338212d4c2e148bee802", "6019305", "v6.2.0-rc.5")
STABLE620 = ("48e59e381abac5f8234538349f3f20a93a3b2ced", "6020000", "v6.2.0")
ALPHA4 = ("d14bc02dc00d233c377016915ca67bb694526df1", "6029104", "v6.3.0-alpha.4")
HTTPD = Path("daemon/hnc_httpd/hnc_httpd")
DEV = "https://raw.githubusercontent.com/lcx08091-source/hnc-v6/dev/update-dev.json"
MAC = "02:00:00:00:00:11"
APP_MAC = "02:00:00:00:00:22"


def write(path, text, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)


def put(path, obj):
    write(path, json.dumps(obj, ensure_ascii=False) + "\n")


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def package(root, binary, history=None):
    # 两版只取安装和服务实际读取的路径。排除 CI 工具，与打包清单一致。
    paths = ["bin", "data", "webroot", "customize.sh", "module.prop", "post-fs-data.sh", "service.sh"]
    if binary and history is None:
        for name in paths:
            src = REPO / name
            if src.is_dir():
                shutil.copytree(src, root / name, symlinks=True)
            else:
                shutil.copy2(src, root / name)
    else:
        rev, code, tag = history or (BASE, OLD, OLD_TAG)
        raw = subprocess.check_output(["git", "archive", rev, *paths], cwd=REPO)
        with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
            archive.extractall(root, filter="data")
        meta = (root / "module.prop").read_text()
        assert f"version={tag}\n" in meta and f"versionCode={code}\n" in meta
    if any(item.is_symlink() for item in root.rglob("*")):
        raise RuntimeError("测试包不能包含符号链接")
    for path in (root / "bin").iterdir():
        if path.name in ("arm64-v8a", "armeabi-v7a"):
            shutil.rmtree(path)
        elif path.name.startswith(("ci_preflight", "artifact_", "pitfall_lint", "version_consistency_check",
                                   "inject_version_to_docs", "json_regression_test")):
            path.unlink()
    prop = root / "module.prop"
    if binary and history is None:
        # 必须由当前源码的真实版本触发升级，不在副本中改写版本号。
        target = read(REPO / "update-dev.json")
        assert f"version={target['version']}\n" in prop.read_text()
        assert f"versionCode={target['versionCode']}\n" in prop.read_text()
    if binary:
        (root / HTTPD).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(binary, root / HTTPD)
    else:
        write(root / HTTPD, "#!/bin/sh\nexit 2\n")
    version = re.search(r"^versionCode=(\d+)$", prop.read_text(), re.M)[1]
    write(root / "bin/hnc_pkg_abi", "arm64-v8a\n")
    for name in "hotspotd hnc_ipc hnc_tc_ingress mdns_resolve hnc_dpid hnc_watchdog hnc_launcher fork_probe hnc_clsact_ctl".split():
        write(root / "bin" / name, f"#!/bin/sh\n# {name} {version}\nexit 127\n")
    if binary and history is None:
        for name in ("hnc_applabel.dex", "hnc_clsact.o"):
            if not (root / "bin" / name).exists():
                write(root / "bin" / name, f"fixture {name} {version}\n")
        subprocess.run([sys.executable, REPO / "tools/runtime_manifest.py", root], check=True)
    return version


def snapshot(root):
    result = {}
    for sub in ["bin", "webroot", "daemon", "module.prop"]:
        path = root / sub
        for item in [path] if path.is_file() else path.rglob("*"):
            if item.is_symlink():
                result[str(item.relative_to(root))] = ("link", os.readlink(item))
            elif item.is_file():
                result[str(item.relative_to(root))] = hashlib.sha256(item.read_bytes()).hexdigest()
    return result


def verify_tree(root, expected):
    actual = snapshot(root)
    mismatch = sorted(path for path in expected.keys() | actual.keys() if expected.get(path) != actual.get(path))
    assert not mismatch, f"运行文件不一致 {mismatch}"


def scenario(tmp, binary, busybox, via=()):
    adb = tmp / "data/adb"
    live = adb / "modules/hotspot_net_ctl"
    stage = adb / "modules_update/hotspot_net_ctl"
    home = tmp / "data/local/hnc"
    data, run, etc, logs = [home / name for name in ("data", "run", "etc", "logs")]
    shims = tmp / "commands"
    proc = tmp / "proc"
    for folder in [data, run, etc, logs, shims, proc]:
        folder.mkdir(parents=True)
    for name in ("chcon", "getprop"):
        write(shims / name, "#!/bin/sh\nexit 0\n", 0o755)
    for name in "pidof pkill killall mount umount ip iptables ip6tables tc settings dumpsys am cmd nohup".split():
        write(shims / name, '#!/bin/sh\necho "$0" >> "$HNC_DIR/unexpected"\nexit 124\n', 0o755)
    write(shims / "fallback", '#!/bin/sh\ncase "$1" in --list) echo "awk head tail" ;; ash) exit 0 ;; *) exit 1 ;; esac\n', 0o755)
    # 锁应只属于父脚本。独立抢锁必须失败，超时器自身不应持有同一 inode。
    tool = Path("/usr/bin/timeout")
    if busybox:
        tool = tmp / "timeout"
        tool.symlink_to(busybox)
    write(shims / "timeout", """#!/bin/sh
if [ "$3" = -hnc-dir ] && [ "${5%=*}" = -rollback-config ]; then
    lock="$4/run/.rollback-guard.fd"
    if flock -n -x "$lock" /bin/true; then
        echo "parent lock lost $5" >> "$HNC_DIR/unexpected"
    elif [ "$?" != 1 ]; then
        echo "lock inspection failed" >> "$HNC_DIR/unexpected"
    fi
    if [ ! -L "/proc/$$/fd/1" ]; then echo "fd inspection unavailable" >> "$HNC_DIR/unexpected"; fi
    for fd in /proc/$$/fd/*; do
        if [ "$fd" -ef "$lock" ]; then echo "inherited lock $fd $5" >> "$HNC_DIR/unexpected"; fi
    done
    echo "$5" >> "$HNC_DIR/timeouts"
fi
exec "$HNC_HELPER_TIMEOUT" "$@"
""", 0o755)
    write(tmp / "down", "pidfile_pid_matches(){ return 1; }\nrb_port_listening(){ return 1; }\n")
    env = dict(PATH=f"{shims}:/usr/bin:/bin", HOME=str(tmp), HNC_TEST_MODE="1", HNC_PROC_ROOT=str(proc),
               HNC_HELPER_TIMEOUT=str(tool), HNC_FALLBACK_BB=str(shims / "fallback"), HNC_DIR=str(home), HNC=str(home),
               HNC_ABI_OVERRIDE="arm64-v8a", HNC_MODULES_DIR=str(live.parent), HNC_ADB_DIR=str(adb),
               HNC_MODULES_UPDATE_ROOT=str(stage.parent), HNC_RB_LOG=str(logs / "rollback.log"),
               HNC_RB_STUB=str(tmp / "down"), LOG=str(logs / "service.log"), MODDIR=str(live),
               DATA_DIR=str(data), RUN=str(run), RUN_DIR=str(run))

    def shell(*args, expect=0, **extra):
        res = subprocess.run(["sh", *args], env=dict(env, **extra), cwd=tmp, timeout=45,
                             capture_output=True, text=True)
        assert not (home / "unexpected").exists(), (home / "unexpected").read_text()
        if res.returncode != expect:
            details = [file.read_text()[-700:] for file in sorted(logs.glob("*.log"))]
            raise RuntimeError((str(args[-1]), expect, res.returncode, res.stdout, res.stderr, details))
        return res.stdout

    def install(path, **extra):
        return shell(path / "customize.sh", MODPATH=str(path), **extra)

    def channel(action):
        result = json.loads(shell(live / "bin/hnc_update_channel.sh", action))
        assert result["ok"] and result["available"] and result["channel"] == "dev", result

    def boot(expect=0, **extra):
        path = live / "post-fs-data.sh"
        body = path.read_text()
        assert body.count("HNC_DIR=/data/local/hnc\n") == 1
        body = body.replace("HNC_DIR=/data/local/hnc\n", 'HNC_DIR="$HNC"\n')
        body = body.replace("/data/adb/modules/hotspot_network_control", "$HNC_MODULES_DIR/hotspot_network_control")
        assert not list(run.glob("*.pid"))
        shell("-c", body, path, expect=expect, **extra)

    def service(expect=0):
        body = (live / "service.sh").read_text()
        recovery = body.index('if [ -e "$HNC_DIR/.hnc-sync-v1"')
        end = body.index("\nfi\n", body.index('snapshot "$MODDIR" "$HNC_DIR"', recovery)) + 4
        sync = body.index('hnc_runtime_sync.sh" sync', end)
        start = body.rindex('\nif [ "$_RB"', end, sync)
        after = body.index('\nprune_stale_service_sentinels\n', sync)
        migrate = body.index('migrate_remove_ndpi()')
        migrated = body.index('if [ -f "$HNC_DIR/bin/capability_probe.sh"', migrate)
        dpi = body.index('if [ ! -x "$DPID_BIN" ]; then', body.index("DPID_CONFIG="))
        dpi_end = body.index('    if [ "$DPID_LAUNCHER" != "$DPID_BIN" ]; then', dpi)
        assert not list(run.glob("*.pid"))
        shell("-c", 'log(){ echo "$*" >> "$LOG"; }\n'
              + body[body.index("check_pause()"):body.index("_he_loaded=0")]
              + body[recovery:end] + body[start:after] + "\n" + body[migrate:migrated]
              + '\nDPID_BIN="$HNC_DIR/bin/hnc_dpid"\nDPID_CONFIG="$HNC_DIR/etc/dpi_config.json"\n'
              + body[dpi:dpi_end] + "\nfi\n", expect=expect)

    def assert_user():
        assert read(data / "rules.json") == rules, "设备及热点设置变了"
        assert read(data / "app_limits.json") == apps, "应用限速变了"
        assert (data / "app_limits.flat").read_text() == app_flat, "应用限速与执行文件不符"
        assert read(etc / "dpi_config.json") == dpi, "DPI 采集开关或私有字段变了"
        assert read(etc / "dpi_rules.d/99-user-custom.json") == custom, "DPI 自定义条目变了"
        assert read(etc / "dpi_rules.d/_auto_expanded.json") == learned, "本机学习条目变了"
        assert read(data / "remote_tokens.json") == tokens, "本机令牌变了"
        if notifications is not None:
            assert read(data / "notifications.json") == notifications, "通知与免打扰配置丢失"
            assert (data / "usb_enabled").read_text().strip() == "1"
            assert (data / "perf_enabled").read_text().strip() == "0"
        assert (data / "rules.json").stat().st_mode & 0o777 == 0o600
        assert f"updateJson={DEV}\n" in (live / "module.prop").read_text(), "管理器订阅地址变了"

    def version(want):
        assert (data / "runtime_version").read_text().strip() == want
        assert f"versionCode={want}\n" in (home / "module.prop").read_text()
        for name in (".hnc-sync-v1", ".rollback-runtime", "data/.hnc-restore-v1"):
            assert not (home / name).exists(), f"遗留事务 {name}"

    assert package(live, None) == OLD
    install(live)
    channel("dev")
    boot()
    version(OLD)
    assert (home / "bin/awk").readlink() == Path(".hnc_mc")
    rules = read(data / "rules.json")
    rules.update({"hotspot_ssid": "fixture", "hotspot_pass": "private-test-only", "auth_required": True,
                  "remote_enabled": False, "devices": {
        MAC: {"limit_enabled": True, "mark_id": 3, "down_mbps": 11.25, "up_mbps": 1.5},
        APP_MAC: {"limit_enabled": False, "mark_id": 4}
    }})
    apps = {"version": 1, "items": [{"mac": APP_MAC, "app_id": "video", "down_mbps": 1.75}]}
    app_flat = f"{APP_MAC} video 1.75\n"
    dpi = {"disable_capture": True, "snaplen": 2048, "future": {"iface": "nested"}}
    custom = {"rules": [{"id": "custom", "category": "social", "suffixes": ["my.example"]}]}
    learned = {"rules": [{"id": "learned", "category": "video", "suffixes": ["learned.example"]}]}
    tokens = {"token": "fixture-only"}
    notifications = None
    if OLD_TAG == ALPHA4[2]:
        notifications = dict(enabled=True, mode="shell", unknown=True, anomaly=False, quota=True,
                             online=False, offline=True, network=False, security=True, quiet_start=21, quiet_end=8)
        put(data / "notifications.json", notifications)
        write(data / "usb_enabled", "1\n")
        write(data / "perf_enabled", "0\n")
    put(data / "rules.json", rules)
    put(data / "app_limits.json", apps)
    write(data / "app_limits.flat", app_flat)
    put(data / "remote_tokens.json", tokens)
    put(etc / "dpi_config.json", dpi)
    put(etc / "dpi_rules.d/99-user-custom.json", custom)
    put(etc / "dpi_rules.d/_auto_expanded.json", learned)
    shell(live / "bin/dpi_rules_sync.sh", live / "data/dpi_rules.d", etc / "dpi_rules.d", live / "module.prop")
    put(etc / "dpi_rules.d/97-online-update.json", custom)
    write(etc / "dpi_rules_online.version", f"rules-{OLD_TAG}\n")
    assert_user()
    baseline = snapshot(home)
    print(f"PASS {OLD_TAG} 老安装树 {len(baseline)} 项，官方 Dev、自定义设备、应用和 DPI 配置")

    def observe_failure(fallback=OLD):
        for attempt in range(1, 7):
            assert not list(run.glob("*.pid"))
            shell(live / "bin/hnc_rollback.sh", "observe", home, expect=9 if attempt == 6 else 0)
            if attempt < 6:
                version(new)
                assert (data / "rollback.failstreak").read_text().strip() == str(attempt)
        version(fallback)
        verify_tree(home, baseline)
        result = read(data / "rollback.json")
        assert result["from"] == new and result["to"] == fallback and result["action"] == "rolled_back", result
        assert (data / "rollback.pinned").read_text().strip() == new

    if via:
        def advance(helper, source, saved):
            target = package(stage, helper, source)
            install(stage)
            live.rename(tmp / saved)
            stage.rename(live)
            boot()
            service()
            version(target)
            channel("status")
            assert_user()
            return target

        first, source = via[0]
        assert advance(first, source, "stable") == source[1]
        path = [OLD, source[1]]
        prev = home / ".prev"
        verify_tree(prev, baseline)
        assert (prev / "version").read_text().strip() == OLD
        manifest = prev / "data_cfg/manifest.sha256"
        saved_manifest = manifest.read_bytes()
        # 已过观察期的状态。另有独立测试覆盖观察期内连续升级。
        (data / "rollback.observing").unlink()
        rules["devices"][MAC]["down_mbps"] = 4.75
        apps["items"][0]["down_mbps"] = 0.75
        app_flat = f"{APP_MAC} video 0.75\n"
        tokens = {"token": "intermediate-fixture-only"}
        put(data / "rules.json", rules)
        put(data / "app_limits.json", apps)
        write(data / "app_limits.flat", app_flat)
        put(data / "remote_tokens.json", tokens)
        fallback = OLD
        device_rate, app_rate = 11.25, 1.75
        for helper, source in [*via[1:], (binary, None)]:
            # 只经过候选版时保留 6.1.1 全套程序与配置。若中途 6.2.0 正式版
            # 已通过观察，则下次升级应保存这份运行树和当时用户的限速。
            leave_stable = path[-1] == STABLE620[1]
            if leave_stable:
                fallback = STABLE620[1]
                baseline = snapshot(home)
                device_rate, app_rate = 4.75, 0.75
            target = advance(helper, source, "save-" + path[-1])
            assert int(target) > int(path[-1]) > int(OLD)
            if source:
                assert target == source[1]
            verify_tree(prev, baseline)
            assert (prev / "version").read_text().strip() == fallback
            if leave_stable:
                assert manifest.read_bytes() != saved_manifest
                saved_manifest = manifest.read_bytes()
            else:
                assert manifest.read_bytes() == saved_manifest
            assert read(prev / "data_cfg/rules.json")["devices"][MAC]["down_mbps"] == device_rate
            assert read(prev / "data_cfg/app_limits.json")["items"][0]["down_mbps"] == app_rate
            assert not (prev / "data_cfg/remote_tokens.json").exists()
            if source:
                (data / "rollback.observing").unlink()
            path.append(target)
        new = path[-1]
        print(f"PASS {' → '.join(path)} 运行树保留 4.75/0.75，回退快照为 {fallback} 及 {device_rate}/{app_rate}")
        put(data / "rules.json", dict(rules, devices={}, hotspot_pass="changed-test-only"))
        tokens = {"token": "current-fixture-only"}
        put(data / "remote_tokens.json", tokens)
        observe_failure(fallback)
        rules["hotspot_pass"] = "changed-test-only"
        rules["devices"][MAC]["down_mbps"] = device_rate
        apps["items"][0]["down_mbps"] = app_rate
        app_flat = f"{APP_MAC} video {app_rate}\n"
        assert_user()
        boot()
        service()
        version(fallback)
        verify_tree(home, baseline)
        assert_user()
        print("PASS 连续升级失败退回最近已通过观察的正式版程序与配置，保留最新配对、密码和 Dev 选择")
        return

    new = package(stage, binary)
    assert int(new) > int(OLD)
    install(stage, expect=1, HNC_ABI_OVERRIDE="armeabi-v7a")
    verify_tree(home, baseline)
    assert_user()
    # 安装器先暂存，再在模拟重启时提升为当前模块。
    install(stage)
    assert f"updateJson={DEV}\n" in (stage / "module.prop").read_text()
    (live / "update").touch()
    shell(live / "bin/hnc_rollback.sh", "snapshot", live, home)
    version(OLD)
    assert not (data / "rollback.observing").exists()
    assert_user()
    (live / "update").unlink()
    live.rename(tmp / "old")
    stage.rename(live)
    channel("status")
    print(f"PASS ABI 错误中止，重新安装 {new} 沿用 Dev，重启前未发布")

    with (run / "httpd.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        boot(75)
        service(75)
        assert os.fstat(lock.fileno()).st_ino == (run / "httpd.lock").stat().st_ino
    version(OLD)
    verify_tree(home, baseline)
    assert_user()
    print("PASS 活动实例锁阻止两个启动入口过早切换")

    write(shims / "mv", """#!/bin/sh
if [ "$1" = "-f" ] && [ "$3" = "$HNC_DIR/module.prop" ] && [ ! -e "$HNC_DIR/injected" ]; then
    echo "$2" > "$HNC_DIR/injected"
    exit 1
fi
exec /bin/mv "$@"
""", 0o755)
    boot(74)
    assert ".hnc-sync-v1/n." in (home / "injected").read_text()
    (shims / "mv").unlink()
    version(OLD)
    verify_tree(home, baseline)
    assert_user()
    assert (etc / "dpi_rules.d/97-online-update.json").exists()
    # 发布撤回后，留在运行目录内的仍是旧版脚本。它也不能为未发布的新版累计失败。
    for _ in range(6):
        shell(home / "bin/hnc_rollback.sh", "observe", home)
        assert (data / "rollback.failstreak").read_text().strip() == "0"
    assert not (data / "rollback.pinned").exists() and not (data / "rollback.json").exists()
    print("PASS 发布 module.prop 故障时撤回替换，旧版哨兵不累计新版失败，设置完整")

    # 首次快照读不到单调时钟时，引导兜底应补齐它，并保留尚待发布的目标版本。
    boot(HNC_RB_UPTIME_FILE="/dev/null", HNC_RB_BOOT_ID_FILE="/dev/null")
    version(new)
    prev = home / ".prev"
    verify_tree(prev, baseline)
    assert (prev / "version").read_text().strip() == OLD
    assert (prev / "data_cfg/manifest.sha256").is_file()
    assert not (prev / "data_cfg/remote_tokens.json").exists()
    assert "private-test-only" not in (prev / "data_cfg/rules.json").read_text()
    if notifications is not None:
        assert read(prev / "data_cfg/notifications.json") == notifications
        for key in ("usb_enabled", "perf_enabled"):
            assert not (prev / "data_cfg" / key).exists(), "本机硬件授权不得进入配置备份"
    assert_user()
    observing = (data / "rollback.observing").read_text().split()
    assert len(observing) == 4 and observing[0] == f"target={new}", observing
    assert observing[1].isdigit() and observing[2].isdigit() and observing[3] != "-", observing
    print("PASS 重试升级，原生配置助手制作脱敏快照，实际目录和版本一致")

    write(data / "hnc.paused", "1\n")
    service()
    assert (etc / "dpi_rules.d/97-online-update.json").exists()
    (data / "hnc.paused").unlink()
    service()
    assert not (etc / "dpi_rules.d/97-online-update.json").exists()
    assert not (etc / "dpi_rules_online.version").exists()
    assert (etc / ".rules_sync_module_version").read_text().strip() == new
    installed = snapshot(home)
    assert installed != baseline
    inode = (home / HTTPD).stat().st_ino
    service()
    verify_tree(home, installed)
    assert inode == (home / HTTPD).stat().st_ino
    version(new)
    assert_user()
    print("PASS 暂停、恢复和服务重入不覆盖自定义文件，旧版在线规则按约定失效")

    # 候选版已保存不同规则。退回后应恢复原配置，保留凭据当下值。
    put(data / "rules.json", dict(rules, devices={}, hotspot_pass="changed-test-only"))
    put(data / "app_limits.json", {"version": 1, "items": []})
    write(data / "app_limits.flat", "")
    if notifications is not None:
        put(data / "notifications.json", dict(notifications, mode="auto", quiet_start=18))
    tokens = {"token": "updated-fixture-only"}
    put(data / "remote_tokens.json", tokens)

    observe_failure()
    rules["hotspot_pass"] = "changed-test-only"
    assert_user()
    print("PASS 模拟六轮启动失败，回滚运行树、设备与应用执行文件，保留当前密钥及令牌")

    boot()
    service()
    version(OLD)
    verify_tree(home, baseline)
    assert_user()
    channel("status")
    assert "skip etc/ DPI rules sync" in (logs / "service.log").read_text()
    print(f"PASS 钉住后再次引导与服务重入仍运行 {OLD_TAG}，保留 Dev 和 DPI 开关")

    # 两个启动入口均须在固定旧版期间检查必需文件。快照也缺件时不能
    # 先复制模块目录的失败版；补回旧快照后重试才允许修复。
    active, source, held = home / HTTPD, prev / HTTPD, tmp / "snapshot-httpd-held"
    for entry in (boot, service):
        inode = active.stat().st_ino
        active.chmod(0o644)
        entry()
        assert active.stat().st_ino == inode and active.stat().st_mode & 0o111
        active.unlink()
        source.rename(held)
        entry(74)
        assert not active.exists() and (data / "rollback.pinned").read_text().strip() == new
        assert_user()
        held.rename(source)
        entry()
        version(OLD)
        verify_tree(home, baseline)
        assert (data / "rollback.pinned").read_text().strip() == new
        assert_user()
    shutil.rmtree(home / "webroot/js")
    service()
    verify_tree(home, baseline)
    assert_user()
    print("PASS 双启动入口修复固定版执行位，缺件时拒绝损坏快照，重试只恢复同版本，补全网页并保留用户配置")

    # 钉住时继续使用旧版，用户在此期间收紧设备和应用限速。
    rules["devices"][MAC]["down_mbps"] = 4.75
    apps["items"][0]["down_mbps"] = 0.75
    app_flat = f"{APP_MAC} video 0.75\n"
    put(data / "rules.json", rules)
    put(data / "app_limits.json", apps)
    write(data / "app_limits.flat", app_flat)
    assert_user()
    service()
    assert_user()
    assert read(prev / "data_cfg/rules.json")["devices"][MAC]["down_mbps"] == 11.25
    print("PASS 用户在钉住的旧版修改限速后，服务重入保留且未修改旧快照")
    # 不改变本机真实版本，只在临时目录注入后续测试包。
    assert package(stage, binary) == new
    prop = stage / "module.prop"
    write(prop, prop.read_text().replace(f"versionCode={new}\n", f"versionCode={int(new)+1}\n"), 0o644)
    new = str(int(new) + 1)
    subprocess.run([sys.executable, REPO / "tools/runtime_manifest.py", stage], check=True)
    install(stage)
    live.rename(tmp / "bad")
    stage.rename(live)

    # 仅凭版号相同不能确认已退回稳定版。以下条件均不得用疑似新配置替换旧快照。
    rollback = live / "bin/hnc_rollback.sh"
    manifest = prev / "data_cfg/manifest.sha256"
    original = manifest.read_bytes()
    assert (data / "rollback.restored").samefile(prev / ".hnc-snapshot")
    for state in ("channel-only", "unknown-url", "duplicate-url", "changed-author"):
        clone = tmp / state / "hotspot_net_ctl"
        shutil.copytree(home, clone, symlinks=True)
        (clone / "data/rollback.pinned").unlink()
        (clone / "data/rollback.json").unlink()
        proof = clone / "data/rollback.restored"
        proof.unlink()
        proof.hardlink_to(clone / ".prev/.hnc-snapshot")
        result = shell(live / "bin/hnc_update_channel.sh", "stable", HNC_MODULES_DIR=str(clone.parent))
        assert json.loads(result)["channel"] == "stable"
        prop = clone / "module.prop"
        if state == "unknown-url":
            write(prop, prop.read_text().replace("https://raw.githubusercontent.com/", "https://invalid.example/"))
        elif state == "duplicate-url":
            write(prop, prop.read_text() + f"updateJson={DEV}\n")
        elif state == "changed-author":
            write(prop, prop.read_text().replace("author=", "author=other-"))
        shell(rollback, "snapshot", live, clone, HNC_RB_DEFER_VERSION="1")
        verify_tree(clone / ".prev", baseline)
        cfg = clone / ".prev/data_cfg"
        rates = (read(cfg / "rules.json")["devices"][MAC]["down_mbps"],
                 read(cfg / "app_limits.json")["items"][0]["down_mbps"])
        assert rates == ((4.75, 0.75) if state == "channel-only" else (11.25, 1.75)), (state, rates)
        shutil.rmtree(clone)
    print("PASS 同版重装只允许官方订阅变更刷新快照，拒绝未知地址、重复键和作者变更")
    for state in ("unpublished", "observing", "mismatched", "skipped", "absent", "mixed",
                  "copied", "symlink", "stale", "no-pin", "no-receipt", "no-format", "mixed-unpinned", "observing-unpinned"):
        clone = tmp / state
        shutil.copytree(home, clone, symlinks=True)
        receipt = clone / "data/rollback.json"
        pin = clone / "data/rollback.pinned"
        proof = clone / "data/rollback.restored"
        marker = clone / ".prev/.hnc-snapshot"
        if state != "copied":
            proof.unlink()
            if state == "symlink":
                proof.symlink_to(marker)
            elif state != "unpublished":
                proof.hardlink_to(marker)
        if state in ("unpublished", "copied", "symlink", "stale", "no-format", "mixed-unpinned", "observing-unpinned"):
            pin.unlink()
            receipt.unlink()
            if state == "stale":
                marker.unlink()
                write(marker, "hnc-snapshot-v1\n")
            elif state == "no-format":
                (clone / ".prev/config.version").unlink()
            elif state == "mixed-unpinned":
                write(clone / "bin/hnc_dpid", "unexpected")
            elif state == "observing-unpinned":
                write(clone / "data/rollback.observing", "100\n")
        elif state == "no-pin":
            pin.unlink()
        elif state == "no-receipt":
            receipt.unlink()
        elif state == "observing":
            write(clone / "data/rollback.observing", "100\n")
        elif state == "mismatched":
            write(receipt, receipt.read_text().replace(f'"to":"{OLD}"', '"to":"6010000"'))
        elif state in ("skipped", "absent"):
            assert 'config_restore=restored' in receipt.read_text()
            write(receipt, receipt.read_text().replace('config_restore=restored', 'config_restore=' + state))
        else:
            write(clone / "bin/hnc_watchdog", "unexpected")
        shell(rollback, "snapshot", live, clone, HNC_RB_DEFER_VERSION="1")
        verify_tree(clone / ".prev", baseline)
        assert (clone / ".prev/data_cfg/manifest.sha256").read_bytes() == original, state
        assert read(clone / ".prev/data_cfg/rules.json")["devices"][MAC]["down_mbps"] == 11.25, state
        assert read(clone / ".prev/data_cfg/app_limits.json")["items"][0]["down_mbps"] == 1.75, state
        shutil.rmtree(clone)
    print("PASS 未发布、观察期、回执不符、跳过恢复及混合运行树均不覆盖已有程序和配置")

    def prior_intact():
        version(OLD)
        verify_tree(prev, baseline)
        assert manifest.read_bytes() == original
        assert read(prev / "data_cfg/app_limits.json")["items"][0]["down_mbps"] == 1.75
        assert not (home / ".prev.tmp").exists()
        assert (data / "rollback.pinned").read_text().strip() == read(data / "rollback.json")["from"]
        assert not (data / "rollback.observing").exists()

    write(data / "app_limits.json", '{"items":[')
    boot(74)
    prior_intact()
    (data / "app_limits.json").unlink()
    # 旧版可能只留下可执行的 flat 清单。单独验证它能生成完整快照，且不重写原件。
    clone = tmp / "flat-only"
    shutil.copytree(home, clone, symlinks=True)
    shell(rollback, "snapshot", live, clone, HNC_RB_DEFER_VERSION="1")
    assert read(clone / ".prev/data_cfg/app_limits.json") == apps
    assert not (clone / "data/app_limits.json").exists()
    assert (clone / "data/app_limits.flat").read_text() == app_flat
    shutil.rmtree(clone)
    print("PASS 仅余有效的应用限速 flat 清单时，刷新保留 0.75 Mbps 且不改写原件")
    (data / "app_limits.flat").unlink()
    service(74)
    prior_intact()
    put(data / "app_limits.json", apps)
    write(data / "app_limits.flat", app_flat)
    write(shims / "mv", """#!/bin/sh
if [ "$2" = "$HNC_DIR/.prev.tmp" ] && [ "$3" = "$HNC_DIR/.prev" ]; then
    touch "$HNC_DIR/failed-refresh"
    exit 1
fi
exec /bin/mv "$@"
""", 0o755)
    boot(74)
    assert (home / "failed-refresh").exists()
    (shims / "mv").unlink()
    prior_intact()
    assert_user()
    print("PASS 当前配置损坏、两份应用限速文件都丢失或刷新换名失败均保留旧快照、配置及钉住回执")

    # 只中止隔离的换名子进程组，覆盖移走旧目录、恢复旧目录及发布新目录。
    sys.path.insert(0, str(REPO / "tools"))
    from test_rollback_config import interrupt_move
    older = home / ".prev.old"
    for destination, saved in ((older, older), (prev, prev), (prev, older)):
        interrupt_move(home, env, destination, "snapshot", live, home, script=rollback, after=True)
        assert (saved / "data_cfg/manifest.sha256").read_bytes() == original
        verify_tree(saved, baseline)
        version(OLD)
        assert_user()
    boot()
    version(new)
    service()
    verify_tree(prev, baseline)
    assert manifest.read_bytes() != original
    assert read(prev / "data_cfg/rules.json")["devices"][MAC]["down_mbps"] == 4.75
    assert read(prev / "data_cfg/app_limits.json") == apps
    assert "changed-test-only" not in (prev / "data_cfg/rules.json").read_text()
    assert not (home / ".prev.old").exists()
    assert not (home / ".prev.tmp").exists()
    assert_user()
    print("PASS 刷新时三次中断可重试，快照保留已确认的旧运行树并更新脱敏配置")

    # 令新版本写入不同的合法配置，防止未做实际恢复也被误认为保留了旧限速。
    put(data / "rules.json", dict(rules, devices={}))
    put(data / "app_limits.json", {"version": 1, "items": []})
    write(data / "app_limits.flat", "")
    observe_failure()
    assert_user()
    print("PASS 第二次回退保留上一轮用户修改，设备 4.75 Mbps，应用 0.75 Mbps")

    # 管理器再装运行中的原版时，原版引导会解除钉住并清掉公开回执。
    # 此后修改限速，再试同一候选且再次启动失败，不能退到第一次的旧值。
    old = tmp / "old"
    shell(old / "bin/hnc_rollback.sh", "snapshot", old, home, HNC_RB_DEFER_VERSION="1")
    assert not (data / "rollback.pinned").exists() and not (data / "rollback.json").exists()
    version(OLD)
    rules["devices"][MAC]["down_mbps"] = 3.25
    apps["items"][0]["down_mbps"] = 0.25
    app_flat = f"{APP_MAC} video 0.25\n"
    put(data / "rules.json", rules)
    put(data / "app_limits.json", apps)
    write(data / "app_limits.flat", app_flat)
    boot()
    version(new)
    verify_tree(prev, baseline)
    assert read(prev / "data_cfg/rules.json")["devices"][MAC]["down_mbps"] == 3.25
    assert read(prev / "data_cfg/app_limits.json") == apps
    assert not (data / "rollback.restored").exists()
    put(data / "rules.json", dict(rules, devices={}))
    put(data / "app_limits.json", {"version": 1, "items": []})
    write(data / "app_limits.flat", "")
    # 硬链接不可用仍须完成本次恢复，不能留下可用于下轮刷新的凭据。
    write(shims / "ln", "#!/bin/sh\nexit 1\n", 0o755)
    observe_failure()
    (shims / "ln").unlink()
    assert not (data / "rollback.restored").exists()
    assert "cannot bind restore proof" in (logs / "rollback.log").read_text()
    assert_user()
    print("PASS 原版解钉后重试同包，回退保留设备 3.25 Mbps、应用 0.25 Mbps 和当前凭据")
    calls = set((home / "timeouts").read_text().splitlines())
    assert {"-rollback-config=snapshot", "-rollback-config=restore"} <= calls, calls
    print("PASS 原生助手由父进程持锁保护，超时器未继承运行锁")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit(__doc__)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("httpd", type=Path)
    parser.add_argument("busybox", type=Path, nargs="?")
    history = parser.add_mutually_exclusive_group()
    candidates = {"rc1": RC1, "rc2": RC2, "rc3": RC3, "rc4": RC4, "rc5": RC5, "stable620": STABLE620, "alpha4": ALPHA4}
    for name, rev in candidates.items():
        history.add_argument(f"--from-{name}", dest="source", action="store_const", const=rev,
                             help=f"从 {rev[2]} 的发布提交升级")
        parser.add_argument(f"--via-{name}", type=Path, help=f"从正式版连续升级时使用的 {rev[2]} Linux 助手")
    args = parser.parse_args()
    stages = [(getattr(args, "via_" + name), rev) for name, rev in candidates.items()]
    if args.source:
        if any(p for p, _ in stages):
            parser.error("连续升级仅能从正式版开始")
        BASE, OLD, OLD_TAG = args.source
    via = [(p.resolve(strict=True), rev) for p, rev in stages if p]
    helper = args.httpd.resolve(strict=True)
    if not helper.is_file() or not os.access(helper, os.X_OK):
        raise SystemExit(__doc__)
    busybox = args.busybox.resolve(strict=True) if args.busybox else None
    # 收回 BusyBox timeout 结束后短暂存活的监控子进程，避免污染 CI。
    if busybox and ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        raise RuntimeError("不能接管测试子进程")
    try:
        with tempfile.TemporaryDirectory(prefix="hnc-upgrade620-") as scratch:
            scenario(Path(scratch), helper, busybox, via)
    finally:
        if busybox:
            while True:
                try:
                    os.waitpid(-1, 0)
                except ChildProcessError:
                    break
