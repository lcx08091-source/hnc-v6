"""python3 -Bu test/fixtures/downgrade620.py /path/current-httpd /path/v620-httpd

Linux 临时目录，两个参数均为对应 Go 源码构建的宿主助手。用未改动的
6.2.0 快照和同步脚本复现通知清单冲突，其余 Android 程序使用占位文件。
不启动服务、不执行网络操作。需要 Git 中可读取 6.2.0 和 alpha.3。
"""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import argparse
import fcntl
import json
import subprocess

from upgrade620 import APP_MAC, HTTPD, MAC, STABLE620, package, put, read, snapshot, write

ALPHA = ("889920e33fa477695872153947e89736c09d2d01", "6029103", "v6.3.0-alpha.3")


def digest(path):
    return {p.relative_to(path): sha256(p.read_bytes()).hexdigest() for p in path.rglob("*") if p.is_file()}


def scenario(tmp, current, stable, shell):
    home, new, old, shims = [tmp / name for name in ("home", "new", "stable", "shims")]
    data, run, proc, prev = [home / name for name in ("data", "run", "proc", ".prev")]
    for folder in (data, run, proc, new, old, shims):
        folder.mkdir(parents=True)
    for name in "ip iptables ip6tables tc nohup mount umount settings dumpsys cmd am pidof pkill killall".split():
        write(shims / name, '#!/bin/sh\necho "$0" >> "$HNC_DIR/unexpected"\nexit 124\n', 0o755)
    for name in "chcon getprop".split():
        write(shims / name, "#!/bin/sh\nexit 0\n", 0o755)
    env = dict(PATH=f"{shims}:/usr/bin:/bin", HOME=str(tmp), HNC_TEST_MODE="1", HNC_PROC_ROOT=str(proc),
               HNC_DIR=str(home), HNC_RB_LOG=str(tmp / "rb.log"), HNC_MODULES_UPDATE_ROOT=str(tmp / "modules_update"),
               HNC_RB_UPTIME_OVERRIDE="25", HNC_RB_BOOT_ID_OVERRIDE="lab", HNC_RB_DEFER_VERSION="1")

    def call(*args, expect=0):
        result = subprocess.run(args, env=env, cwd=tmp, timeout=35, text=True, capture_output=True)
        assert not (home / "unexpected").exists()
        assert result.returncode == expect, (args, result.returncode, result.stdout, result.stderr,
                                              (tmp / "rb.log").read_text()[-600:])
        return result.stdout

    def snap(mod, expect=0):
        call("sh", mod / "bin/hnc_rollback.sh", "snapshot", mod, home, expect=expect)

    def sync(mod):
        call("sh", mod / "bin/hnc_runtime_sync.sh", "sync", mod, home)

    def prepare(expect=0):
        result = json.loads(call(*shell, new / "bin/hnc_control.sh", "prepare-620", expect=expect))
        assert result["ok"] == (expect == 0), result
        if not expect:
            assert result["state"] == "prepared_620" and result["paused"], result

    assert package(home, None, ALPHA) == ALPHA[1]
    code = package(new, current)
    assert package(old, stable, STABLE620) == "6020000"
    write(data / "runtime_version", ALPHA[1] + "\n")
    rules = {"auth_required": True, "remote_enabled": False, "devices": {
        MAC: {"down_mbps": 11.25, "up_mbps": 1.5, "mark_id": 3, "limit_enabled": True},
        APP_MAC: {"limit_enabled": False, "mark_id": 4}}}
    put(data / "rules.json", rules)
    put(data / "app_limits.json", {"version": 1, "items": [{"mac": APP_MAC, "app_id": "video", "down_mbps": 1.75}]})
    put(data / "notifications.json", dict(enabled=True, mode="shell", unknown=True, anomaly=True, quota=True,
                                          online=False, offline=False, network=True, security=True, quiet_start=23, quiet_end=7))
    snap(new)
    sync(new)
    assert (data / "runtime_version").read_text().strip() == code
    cfg = prev / "data_cfg"
    assert read(cfg / "notifications.json")["enabled"]
    saved, ino = digest(prev), prev.stat().st_ino
    prepare(expect=1)
    write(data / "hnc.paused", "paused\n")
    prepare(expect=1)  # 模拟观察期已开始、尚未完成
    (data / "rollback.observing").unlink()
    snap(old, expect=74)
    print("旧版原始 snapshot 拒绝带 notifications.json 的快照，返回 74")
    for path in ("data/usb_enabled", "data/perf_enabled", "data/radio_trial.pending", "run/tc_restore_pending",
                 "data/rollback.pinned", ".prev/data_cfg/foreign.json"):
        write(home / path, "1\n")
        prepare(expect=1)
        (home / path).unlink()
    # 真实脚本在私有 sysfs 上回收消失实例。验证控制器不放过还活着的记录。
    env["HNC_TUNING_ROOT"] = str(home)
    iface = home / "sys/class/net/wlan1"
    write(proc / "sys/kernel/random/boot_id", "abc-123\n")
    write(iface / "ifindex", "10\n")
    write(iface / "queues/rx-0/rps_cpus", "03\n")
    retired = run / "tc_tuning/abc-123/if.wlan1.8/rx-0"
    write(retired, "000000ff\n")
    prepare(expect=1)
    call(*shell, new / "bin/hnc_tc_tuning.sh", "restore")
    assert not retired.exists() and (iface / "queues/rx-0/rps_cpus").read_text() == "03\n"
    print("旧队列快照阻止提前降级，恢复后旧记录消失，重建接口未改动")
    for name in ("httpd.lock", ".rollback-guard.fd", ".json_fd"):
        with (run / name).open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            prepare(expect=1)
    manifest = cfg / "manifest.sha256"
    expected = manifest.read_text()
    write(manifest, "0" * 64 + "\n")
    prepare(expect=1)
    write(manifest, expected)
    assert not list(home.glob(".hnc-preserved-620.*")) and saved == digest(prev)
    call(home / HTTPD, "-hnc-dir", home, "-rollback-config=prepare-620", expect=74)
    for extra in ["-rollback-config=restore", "-recover-backup", "-version"]:
        call(home / HTTPD, "-hnc-dir", home, "-rollback-config=prepare-620", extra, expect=65)
    assert saved == digest(prev)
    print("未暂停、观察期、待恢复、错清单、外来项、锁冲突和脱离控制器调用均被拒绝")

    rules["devices"][MAC]["down_mbps"] = 4.75
    put(data / "rules.json", rules)
    write(data / "remote_tokens.json", '{"fixture":true}\n')
    write(data / "history.jsonl", "local\n")
    before = digest(data)
    live = snapshot(home)
    # 假助手只在隔离的测试副本中替换。先伪报成功，再在第二次调用的
    # 交换之前中断本进程。两种情况都禁止报 prepared_620。
    real = tmp / "real"
    (home / HTTPD).rename(real)
    write(home / HTTPD, "#!/bin/sh\\nexit 0\\n", 0o700)
    prepare(expect=1)
    assert saved == digest(prev)
    write(home / HTTPD, """#!/bin/sh
stage="$HNC_DIR/.hnc-preserved-620.$PPID"
if [ -d "$stage" ]; then
    cat "$HNC_DIR/data/runtime_version" > "$stage/version"
    : > "$HOME/interrupted"
    kill -KILL "$$"
    exit 91
fi
exec "$HOME/real" "$@"
""", 0o700)
    prepare(expect=1)
    assert (tmp / "interrupted").exists()
    assert saved == digest(prev) and before == digest(data)
    assert not list(home.glob(".hnc-preserved-620.*"))
    real.replace(home / HTTPD)
    print("助手伪报成功或交换前中断，保留原件和用户数据，可直接重试")
    prepare()
    keep, = home.glob(".hnc-preserved-620.*")
    assert keep.stat().st_ino == ino and saved == digest(keep)
    assert before == digest(data) and snapshot(home) == live and snapshot(prev) == live
    assert not (cfg / "notifications.json").exists() and not (cfg / "remote_tokens.json").exists()
    assert read(cfg / "rules.json")["devices"][MAC]["down_mbps"] == 4.75
    assert read(cfg / "app_limits.json")["items"][0]["down_mbps"] == 1.75
    fresh = digest(prev)
    prepare()
    assert digest(prev) == fresh and list(home.glob(".hnc-preserved-620.*")) == [keep]
    print("兼容副本保留当前版本和限速，原快照同一 inode，通知和本机数据未改，重复准备无新增副本")

    # 旧包的助手不可执行时也应复用已核实的兼容快照。
    (old / HTTPD).chmod(0o600)
    snap(old)
    (old / HTTPD).chmod(0o700)
    snap(old)
    assert "preserve verified .prev" in (tmp / "rb.log").read_text()
    assert digest(prev) == fresh and digest(keep) == saved
    sync(old)
    assert (data / "runtime_version").read_text().strip() == "6020000"
    after = digest(data)
    assert all(after[k] == v for k, v in before.items() if k != Path("runtime_version"))
    assert digest(keep) == saved
    print("原版 6.2.0 两次 snapshot 和 sync 成功，版本 6020000，历史与通知保留")
    rules["devices"][MAC]["down_mbps"] = 6.25
    put(data / "rules.json", rules)
    call(home / HTTPD, "-hnc-dir", home, "-rollback-config=restore")
    assert read(data / "rules.json")["devices"][MAC]["down_mbps"] == 4.75
    assert read(data / "app_limits.json")["items"][0]["down_mbps"] == 1.75
    restored = digest(data)
    for key in ("notifications.json", "remote_tokens.json", "history.jsonl"):
        assert restored[Path(key)] == before[Path(key)]
    assert digest(keep) == saved
    print("原版 6.2.0 助手能恢复兼容配置并保留本机数据")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Cannot verify rollback with Python assertions disabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("current", type=Path)
    parser.add_argument("stable", type=Path)
    shells = parser.add_mutually_exclusive_group()
    shells.add_argument("--shell", type=Path, help="本机控制器使用的 Shell 路径，默认 /bin/sh")
    shells.add_argument("--busybox", type=Path, help="使用 Linux BusyBox ash 调用本机控制器")
    args = parser.parse_args()
    with TemporaryDirectory() as temp:
        shell = [args.busybox.resolve(strict=True), "ash"] if args.busybox else [args.shell or "/bin/sh"]
        scenario(Path(temp), args.current.resolve(strict=True), args.stable.resolve(strict=True), shell)
