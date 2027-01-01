"""Exercise upgrade and recovery with the Linux hnc_httpd binary in private directories.

Run from repository root:
  python3 tools/test_rollback_config.py /absolute/path/to/linux-hnc_httpd
No server is started. SIGKILL targets only the temporary shell child launched here.
The host network, real daemon PIDs and Android configuration are not touched.
"""

import ctypes
import fcntl
import hashlib
import json
import os
import select
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

if __package__:
    from .ci_runtime import LinuxHTTPD
else:
    from ci_runtime import LinuxHTTPD

MAC = "aa:bb:cc:dd:ee:01"
ROOT = Path.cwd()
SCRIPT = ROOT / "bin/hnc_rollback.sh"
SYNC = ROOT / "bin/hnc_runtime_sync.sh"


def put(path, obj):
    path.write_text(json.dumps(obj), encoding="utf-8")


def read(path):
    return json.loads(path.read_bytes())


def replace_fixture_program(path, content):
    # 即使刚才的子进程已被 wait 回收，原可执行文件仍可能短暂拒绝写入。
    # 与运行树同步一致，先写同分区的新文件，再原子替换，保留旧实例的 inode。
    with tempfile.TemporaryDirectory(dir=path.parent) as stage:
        new = Path(stage) / path.name
        if isinstance(content, Path):
            shutil.copy2(content, new)
        else:
            new.write_text(content, encoding="utf-8")
            new.chmod(0o755)
        new.replace(path)


def fixture_program_scenario():
    # 用仍在等待输入的本地进程固定旧程序未释放的窗口，不能靠延迟重试。
    with tempfile.TemporaryDirectory(prefix="hnc program ") as tmp:
        current = Path(tmp) / "cat"
        cat = Path(shutil.which("cat")).resolve(strict=True)
        shutil.copy2(cat, current)
        with subprocess.Popen([current], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
            try:
                # poll 只能判断是否退出。等 cat 完成启动时的路径检查并实际回显，再替换文件。
                child.stdin.write(b"\n")
                child.stdin.flush()
                ready = select.poll()
                ready.register(child.stdout, select.POLLIN)
                if not ready.poll(5000) or child.stdout.read(1) != b"\n":
                    raise AssertionError("old cat did not echo the startup byte")
                assert child.poll() is None
                previous_inode = current.stat().st_ino
                replace_fixture_program(current, "#!/bin/sh\nprintf 'new'\n")
                assert current.stat().st_ino != previous_inode
                assert subprocess.check_output([current], timeout=5) == b"new"
                previous, _ = child.communicate(b"old", timeout=5)
                assert child.returncode == 0 and previous == b"old"
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)
        replace_fixture_program(current, cat)
        assert subprocess.check_output([current], input=b"restored", timeout=5) == b"restored"
        assert list(Path(tmp).iterdir()) == [current]
        print("PASS fixture-program-live-replacement")


def interrupt_move(home, env, destination, *args, script=SCRIPT, after=False):
    """Stop this script's private session at a rename or a real helper invocation."""
    # 隔离容器的 PID 1 可能不主动回收孤儿。只回收本次测试新建进程组中的子孙。
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(36, 1, 0, 0, 0) != 0:  # Linux PR_SET_CHILD_SUBREAPER
        raise OSError(ctypes.get_errno(), "cannot adopt test children")
    shim = home / "shim"
    shim.mkdir(exist_ok=True)
    # 初次替换和恢复中的换名可能在不同的子 shell 中。新会话使每次中断只影响本次调用。
    for tool in ("mv", "timeout"):
        stub = shim / tool
        stub.write_text("""#!/bin/sh
for last in "$@"; do :; done
if [ "${0##*/}" = timeout ]; then
    if [ "$last" = -rollback-config=restore ] && [ "$PAUSE_AT" = after-restore ]; then
        "$REAL_TIMEOUT" "$@" || exit $?
        last=after-restore
    else
        exec "$REAL_TIMEOUT" "$@"
    fi
fi
if [ "$last" = "$PAUSE_AT" ]; then
    if [ "$PAUSE_AFTER" = yes ]; then "$REAL_MV" "$@" || exit $?; fi
    printf '%s' "$PPID" > "$STOP_FILE"
    while [ ! -f "$RELEASE_FILE" ]; do sleep 0.01; done
    exit 1
fi
exec "$REAL_MV" "$@"
""")
        stub.chmod(0o755)
    stop, release = shim / "stopped", shim / "released"
    for marker in (stop, release):
        marker.unlink(missing_ok=True)
    guarded = dict(env, REAL_MV=shutil.which("mv"), REAL_TIMEOUT=shutil.which("timeout"),
                   PATH=str(shim) + ":" + env["PATH"],
                   STOP_FILE=str(stop), RELEASE_FILE=str(release), PAUSE_AT=str(destination),
                   PAUSE_AFTER="yes" if after else "no")
    if not args:
        args = ("observe", home)
    with subprocess.Popen(["sh", script, *args], env=guarded, stdout=subprocess.PIPE,
                          start_new_session=True) as child:
        end = time.monotonic() + 8
        try:
            while time.monotonic() < end and child.poll() is None:
                if stop.is_file() and (pid := stop.read_text()).isdigit():
                    assert os.getsid(int(pid)) == child.pid == os.getpgid(int(pid))
                    os.killpg(child.pid, 9)
                    break
                time.sleep(0.01)
            assert child.wait(timeout=2) == -9, ("rollback did not reach", destination)
        finally:
            release.touch()
            if child.poll() is None:
                child.kill()
                child.wait(timeout=2)
            child.communicate(timeout=3)
            while True:
                try:
                    os.waitpid(-child.pid, 0)
                except ChildProcessError:
                    break


def scenario(binary, mode):
    with tempfile.TemporaryDirectory() as root:
        home, mod = Path(root) / "home", Path(root) / "mod"
        run, data = home / "run", home / "data"
        cfg = home / ".prev/data_cfg"
        httpd = Path("daemon/hnc_httpd/hnc_httpd")
        for path in (run, data, home / "logs", home / "bin", home / "webroot", (home / httpd).parent, (mod / httpd).parent):
            path.mkdir(mode=0o700, exist_ok=True, parents=True)
        shutil.copy2(binary, mod / httpd)
        (mod / "bin").mkdir()
        shutil.copy2(SCRIPT, mod / "bin/hnc_rollback.sh")
        (mod / "module.prop").write_text("versionCode=6019301\n")
        (data / "runtime_version").write_text("6010001\n")
        verify_next = mode in ("normal", "config-absent", "both-unavailable", "commit-cut")
        if verify_next:
            (home / "module.prop").write_text("versionCode=6010001\n")
        watchdog = home / "bin/hnc_watchdog"
        watchdog.write_text("old-watchdog\n")
        (home / "bin/.hnc_mc").write_text("fixture\n")
        (home / "bin/awk").symlink_to(".hnc_mc")
        (home / "webroot/index.html").write_text("old-web\n")
        if mode == "fallback-httpd":
            shutil.copy2(binary, home / httpd)
        else:
            (home / httpd).write_text("#!/bin/sh\nexit 2\n")
            (home / httpd).chmod(0o755)

        policy = data / "limit_policies.json"
        rules = data / "rules.json"
        state = data / "limit_ctl_state.json"
        put(policy, {"version": 1, "devices": {MAC: {"schedule": [
            {"start": "22:00", "end": "07:00", "down_mbps": 2, "up_mbps": 1}
        ]}}})
        device = {"limit_enabled": True, "down_mbps": 2, "up_mbps": 1}
        put(rules, {"devices": {MAC: device}, "blacklist": [], "hotspot_pass": "old-secret"})
        manual = {"down_kbit": 10000, "up_kbit": 5000}
        temporary = {"down_kbit": 2000, "up_kbit": 1000}
        account = {"day_key": "2026-12-01", "day_bytes": 12345, "month_bytes": 45678}
        put(state, {"version": 1, "devices": {MAC: {
            "adopted": True, "base": manual, "last_desired": temporary,
            "last_observed": temporary, "usage": account
        }}})
        put(data / "remote_tokens.json", {"token": "local-session"})
        stub = home / "stub.sh"
        stub.write_text("pidfile_pid_matches() { return 1; }\nrb_port_listening() { return 1; }\n")
        log = home / "rollback.log"
        env = dict(os.environ, HNC_TEST_MODE="1", HNC_RB_LOG=str(log), HNC_RB_STUB=str(stub), HNC_PROC_ROOT=str(home / "no-proc"))

        def command(*args):
            result = subprocess.run(["sh", SCRIPT, *args], env=env, timeout=30, capture_output=True)
            if result.returncode not in (0, 1, 3, 9, 74, 75):
                raise RuntimeError((result, log.read_text()))
            return result.returncode

        def boot_prefix(expected, include_sync=False):
            for name in ("post-fs-data.sh", "service.sh"):
                body = (ROOT / name).read_text()
                start = body.index('if [ -e "$HNC_DIR/.hnc-sync-v1"')
                check = body.index('snapshot "$MODDIR" "$HNC_DIR"', start)
                end = body.index("\nfi\n", check) + 4
                for later in ('clsact_bpf_enabled', 'self_firewall_sync.sh', 'hnc_runtime_sync.sh" sync'):
                    if later in body:
                        assert end < body.index(later), name
                # Run just the real recovery/upgrade prefix, never Android initialization.
                prefix = body[start:end]
                if include_sync:
                    sync = body.index('hnc_runtime_sync.sh" sync', end)
                    begin_sync = body.rindex('\nif [ "$', end, sync)
                    end_sync = body.index("\nfi\n", sync) + 4
                    prefix += '\nlog() { :; }\n' + body[begin_sync:end_sync]
                prefix += '\nexit 99\n'
                boot_env = dict(env, MODDIR=str(mod), HNC_DIR=str(home), LOG=str(log))
                result = subprocess.run(["sh", "-c", prefix], env=boot_env, timeout=5, capture_output=True)
                assert result.returncode == expected and not result.stderr, (name, result)

        def sentinel_prefix(expected):
            body = (ROOT / "service.sh").read_text()
            end = body.index('prune_duplicate_watchdogs "sentinel-loop"')
            start = body.index('if [ -e "$HNC_DIR/.rollback-runtime" ]', body.rindex('check_pause', 0, end))
            prefix = "log(){ :; }; sleep(){ exit 74; }; while :; do\n" + body[start:end] + "exit 99\ndone"
            boot_env = dict(env, MODDIR=str(mod), HNC_DIR=str(home), LOG=str(log))
            result = subprocess.run(["sh", "-c", prefix], env=boot_env, timeout=5, capture_output=True)
            assert result.returncode == expected and not result.stderr, result

        if mode == "foreign-dirs":
            for name in (".prev", ".prev.tmp", ".prev.old", ".rollback-runtime"):
                foreign = home / name
                foreign.mkdir()
                sentinel = foreign / ".preserve-me"
                sentinel.write_text("external")
                assert command("snapshot", mod, home) == 74, name
                boot_prefix(74)
                assert sentinel.read_text() == "external"
                assert (data / "runtime_version").read_text().strip() == "6010001"
                foreign.chmod(0)
                try:
                    assert command("snapshot", mod, home) == 74, name
                finally:
                    foreign.chmod(0o700)
                assert sentinel.read_text() == "external"
                sentinel.unlink()
                foreign.rmdir()
            print("PASS", mode)
            return
        if mode == "snapshot-publication":
            # 模拟启动前缀收到子进程意外中断的退出码，不实际启动任何系统服务。
            helper = mod / "bin/hnc_rollback.sh"
            helper.write_text("#!/bin/sh\nexit 137\n")
            boot_prefix(74)
            shutil.copy2(SCRIPT, helper)
            shutil.copy2(SYNC, mod / "bin/hnc_runtime_sync.sh")
            (mod / "bin/hnc_watchdog").write_text("new-watchdog")
            (mod / "webroot").mkdir()
            (mod / "webroot/index.html").write_text("new-web")
            shim = home / "fault"
            shim.mkdir()
            mv = shim / "mv"
            mv.write_text("""#!/bin/sh
for target in "$@"; do :; done
[ "$target" != "$FAULT_AT" ] || exit 1
exec "$REAL_MV" "$@"
""")
            mv.chmod(0o755)
            old_path = env["PATH"]
            env.update(REAL_MV=shutil.which("mv"), PATH=str(shim) + ":" + old_path)
            for name in ("rollback.observing", "runtime_version"):
                env["FAULT_AT"] = str(data / name)
                assert command("snapshot", mod, home) == 74
                boot_prefix(74, include_sync=True)
                assert (data / "runtime_version").read_text().strip() == "6010001"
                assert watchdog.read_text().strip() == "old-watchdog"
                assert (home / "webroot/index.html").read_text().strip() == "old-web"
                assert not (data / "rollback.pinned").exists()
            env["PATH"] = old_path

        if mode == "first-install":
            rules.unlink()
            state.unlink()
            (data / "runtime_version").unlink()
            assert command("snapshot", mod, home) == 0
            assert not (home / ".prev").exists() and not (data / "rollback.observing").exists()
            assert not rules.exists() and (data / "runtime_version").read_text().strip() == "6019301"
            print("PASS", mode)
            return
        if mode == "busy-json":
            with (run / ".json_fd").open("a") as fd:
                fcntl.flock(fd.fileno(), fcntl.LOCK_EX)
                assert command("snapshot", mod, home) == 75, log.read_text()
                assert not (home / ".prev").exists() and not (data / "rollback.pinned").exists()
                assert (data / "runtime_version").read_text().strip() == "6010001"
        if mode == "busy-snapshot":
            with (run / "httpd.lock").open("a") as fd:
                fcntl.flock(fd.fileno(), fcntl.LOCK_EX)
                assert command("snapshot", mod, home) == 75, log.read_text()
                boot_prefix(75)
                assert not (home / ".prev").exists() and not (data / "rollback.pinned").exists()
                assert (data / "runtime_version").read_text().strip() == "6010001"
        assert command("snapshot", mod, home) == 0
        assert (cfg / "manifest.sha256").stat().st_size == 65, log.read_text()
        assert not (cfg / state.name).exists() and not (cfg / "remote_tokens.json").exists()
        assert "old-secret" not in (cfg / "rules.json").read_text()
        assert read(cfg / "rules.json")["devices"][MAC]["down_mbps"] == 10
        assert read(rules)["devices"][MAC]["down_mbps"] == 2
        if mode == "legacy-unmarked":
            (home / ".prev/.hnc-snapshot").unlink()
            assert command("snapshot", mod, home) == 0
        if mode == "config-absent":
            (home / ".prev/config.version").unlink()
            shutil.rmtree(cfg)
        if mode == "legacy-cut":
            # 无摘要的历史快照只含两个可恢复文件，不包含规则、口令或计费信息。
            (home / ".prev/.hnc-snapshot").unlink()
            (home / ".prev/config.version").unlink()
            shutil.rmtree(cfg)
            cfg.mkdir(mode=0o700)
            for filename in ("self_policy.json", "templates.json"):
                put(cfg / filename, {"old": True})
                put(data / filename, {"old": False})

        watchdog.write_text("new-watchdog\n")
        if mode in ("fallback-httpd", "both-unavailable"):
            replace_fixture_program(home / httpd, "#!/bin/sh\nexit 127\n")
        else:
            replace_fixture_program(home / httpd, binary)
        put(rules, {"devices": {}, "blacklist": [], "hotspot_pass": "live-secret"})
        now = read(state)
        now["devices"][MAC]["usage"]["month_bytes"] = 99112233
        put(state, now)
        before = rules.read_bytes(), state.read_bytes()
        (data / "rollback.failstreak").write_text("5\n")
        finished = False
        stage = home / ".rollback-runtime"
        if mode in ("lost-pin", "lost-original"):
            faults = home / "rename"
            faults.mkdir()
            mv = faults / "mv"
            mv.write_text("""#!/bin/sh
for dest in "$@"; do :; done
[ "$dest" != "$LOST" ] || exit 0
exec "$REAL_MV" "$@"
""")
            mv.chmod(0o755)
            old_path = env["PATH"]
            target = data / "rollback.pinned" if mode == "lost-pin" else stage / "old/bin"
            env.update(REAL_MV=shutil.which("mv"), LOST=str(target), PATH=str(faults) + ":" + old_path)
            assert command("observe", home) == 1, log.read_text()
            assert not (data / "rollback.pinned").exists() and not (data / "rollback.json").exists()
            assert (data / "runtime_version").read_text().strip() == "6019301"
            env["PATH"] = old_path
            if mode == "lost-original":
                assert not (home / "bin/bin").exists() and watchdog.read_text().strip() == "new-watchdog"
                assert before == (rules.read_bytes(), state.read_bytes())
            else:
                assert (stage / "committed").exists()
                assert command("snapshot", mod, home) == 3, log.read_text()
                finished = True
        if mode in ("config-cut", "commit-cut", "resume-twice", "resume-guard"):
            at = stage / "committed" if mode == "commit-cut" else "after-restore"
            interrupt_move(home, env, at)
            assert read(rules)["devices"][MAC]["down_mbps"] == 10
            assert not (data / "rollback.pinned").exists() and not (stage / "committed").exists()
            if mode == "resume-twice":
                interrupt_move(home, env, "after-restore", "snapshot", mod, home)
                interrupt_move(home, env, stage / "committed", "snapshot", mod, home)
                interrupt_move(home, env, data / "rollback.pinned", "snapshot", mod, home)
            if mode == "resume-guard":
                helper = mod / "bin/hnc_rollback.sh"
                saved = helper.rename(helper.with_suffix(".saved"))
                boot_prefix(74)
                saved.rename(helper)
                with (run / "httpd.lock").open("a") as fd:
                    fcntl.flock(fd.fileno(), fcntl.LOCK_EX)
                    boot_prefix(75)
                    sentinel_prefix(74)
                for damaged in (stage / "owner", cfg / "rules.json"):
                    alive = damaged.read_bytes()
                    damaged.write_bytes(b"corrupt")
                    boot_prefix(74)
                    sentinel_prefix(74)
                    assert stage.is_dir() and not (data / "rollback.pinned").exists()
                    assert watchdog.read_text().strip() == "old-watchdog"
                    damaged.write_bytes(alive)
                sentinel_prefix(99)
            assert command("snapshot", mod, home) == 3, log.read_text()
            finished = True
        if mode == "legacy-cut":
            interrupt_move(home, env, data / "templates.json")
            assert read(data / "self_policy.json") == {"old": True}
            assert read(data / "templates.json") == {"old": False}
            pid = (stage / "legacy").read_text().split()[0]
            legacy_stage = data / (".rollback-" + pid)
            lock = run / "json.lock"
            # 路径和 PID 字符串相同的另一代目录，也不属于此前被中断的操作。
            for target, code in ((legacy_stage, 74), (lock, 75)):
                saved = target.rename(target.with_suffix(".save"))
                target.mkdir()
                if target == lock:
                    (lock / "pid").write_text(pid)
                assert command("snapshot", mod, home) == code
                assert target.is_dir()
                if target == lock:
                    assert (lock / "pid").read_text() == pid
                    (lock / "pid").unlink()
                target.rmdir()
                saved.rename(target)
            with (run / ".json_fd").open("a") as fd:
                fcntl.flock(fd.fileno(), fcntl.LOCK_EX)
                assert command("snapshot", mod, home) == 75
                assert (lock / "pid").read_text().strip() == pid and legacy_stage.is_dir()
            for marker, code in ((legacy_stage / "old/.foreign", 74), (lock / ".foreign", 75)):
                marker.write_text("private")
                assert command("snapshot", mod, home) == code
                assert marker.read_text() == "private" and (lock / "pid").read_text().strip() == pid
                marker.unlink()
            interrupt_move(home, env, data / "templates.json", "snapshot", mod, home)
            assert command("snapshot", mod, home) == 3, log.read_text()
            assert read(data / "templates.json") == {"old": True}
            assert not list(data.glob(".rollback-*"))
            finished = True
        if mode in ("interrupted-swap", "interrupted-missing-bin", "before-config"):
            if mode == "interrupted-missing-bin":
                shutil.rmtree(home / "bin")
            target = stage / "restoring" if mode == "before-config" else home / "daemon"
            interrupt_move(home, env, target)
            if mode != "before-config":
                assert not (home / "daemon").exists()
                interrupt_move(home, env, home / "daemon", "snapshot", mod, home)
            assert command("snapshot", mod, home) == 0, log.read_text()
            assert (home / httpd).read_bytes() == binary.read_bytes()
            if mode == "interrupted-missing-bin":
                assert not (home / "bin").exists()
            else:
                assert watchdog.read_text().strip() == "new-watchdog"
            assert before == (rules.read_bytes(), state.read_bytes())
            assert not (home / ".rollback-runtime").exists()
        if mode == "interrupted-publish":
            interrupt_move(home, env, data / "rollback.pinned")
            assert not (data / "rollback.pinned").exists()
            assert command("snapshot", mod, home) == 3, log.read_text()
            finished = True
        if mode == "busy":
            with (run / "httpd.lock").open("a") as fd:
                fcntl.flock(fd.fileno(), fcntl.LOCK_EX)
                assert command("observe", home) == 1, log.read_text()
        if mode == "tampered":
            snapshot = cfg / "rules.json"
            saved = snapshot.read_bytes()
            put(snapshot, {"devices": {}})
            assert command("observe", home) == 1, log.read_text()
            snapshot.write_bytes(saved)
        if mode in ("busy", "tampered"):
            assert before == (rules.read_bytes(), state.read_bytes())
            assert watchdog.read_text().strip() == "new-watchdog"
            assert not (data / "rollback.pinned").exists()
            assert (data / "runtime_version").read_text().strip() == "6019301"
        if not finished:
            assert command("observe", home) == 9, log.read_text()
        assert watchdog.read_text().strip() == "old-watchdog"
        assert (data / "rollback.pinned").read_text().strip() == "6019301"
        assert (data / "runtime_version").read_text().strip() == "6010001"
        assert command("snapshot", mod, home) == 3
        assert read(rules)["hotspot_pass"] == "live-secret"
        assert read(state)["devices"][MAC]["usage"]["month_bytes"] == 99112233
        assert read(data / "remote_tokens.json") == {"token": "local-session"}
        record = read(data / "rollback.json")
        expected = {"config-absent": "absent", "both-unavailable": "skipped"}.get(mode, "restored")
        assert record["reason"].split()[-1] == "config_restore=" + expected, record
        assert record.get("record_id"), record
        if mode in ("legacy-cut", "config-absent"):
            assert before == (rules.read_bytes(), state.read_bytes())
        elif mode == "both-unavailable":
            assert before == (rules.read_bytes(), state.read_bytes())
            assert "config_restore=skipped" in read(data / "rollback.json")["reason"]
        else:
            recovered = read(rules)["devices"][MAC]
            assert (recovered["down_mbps"], recovered["up_mbps"]) == (10, 5)
            assert not read(state)["devices"][MAC]["adopted"]
        for private in ("httpd.pid", "local_admin.secret", "app_limit.dirty", "json.lock"):
            assert not (run / private).exists(), private
        assert not (data / ".hnc-restore-v1").exists()
        assert not (home / ".rollback-runtime").exists()
        if verify_next:
            proof = data / "rollback.restored"
            if expected == "restored":
                # 正常路径和恢复中断重放都必须绑定同一代，跳过或没有配置则不能发布凭据。
                assert proof.samefile(home / ".prev/.hnc-snapshot")
            else:
                assert not proof.exists()
            # 换一版再升级。仅已恢复的配置可用当前用户值刷新，跳过或缺失时保留原快照。
            (mod / "module.prop").write_text("versionCode=6019302\n")
            put(rules, dict(read(rules), hotspot_auto=True))

            def next_upgrade(target, result):
                snapshot = target / ".prev/data_cfg/rules.json"
                before = snapshot.read_bytes() if snapshot.exists() else None
                assert command("snapshot", mod, target) == 0, log.read_text()
                assert not (target / "data/rollback.pinned").exists()
                if result == "restored":
                    assert read(snapshot).get("hotspot_auto") is True, log.read_text()
                elif result == "absent":
                    assert not snapshot.parent.exists(), log.read_text()
                else:
                    assert before and snapshot.read_bytes() == before, log.read_text()

            if mode == "normal":
                # 旧版普通回执无独立 ID，也不记录 restored / absent。
                legacy = dict(record)
                del legacy["record_id"]
                legacy["reason"] = legacy["reason"].split(" config_restore=")[0]
                for result in ("restored", "absent"):
                    target = Path(root) / ("legacy-" + result)
                    shutil.copytree(home, target, symlinks=True)
                    (target / "data/rollback.json").write_text(json.dumps(legacy, separators=(",", ":")) + "\n")
                    if result == "absent":
                        (target / ".prev/config.version").unlink()
                        shutil.rmtree(target / ".prev/data_cfg")
                    next_upgrade(target, result)
            next_upgrade(home, expected)
            print("PASS next-upgrade", mode, expected)
        print("PASS", mode)


SYNC_CASES = (
    "sync-busy", "sync-copy", "sync-truncate", "sync-rename", "sync-missing-rename",
    "sync-before-write", "sync-mid-write", "sync-before-commit", "sync-after-commit",
    "sync-foreign", "sync-links", "sync-live-update", "sync-no-flock",
    "sync-lost-commit", "sync-lost-undo", "sync-no-hardlinks",
)


def runtime_scenario(mode):
    """Use files containing generation names. No Android app or real daemon is run."""
    with tempfile.TemporaryDirectory() as root:
        home, mod, shim = (Path(root) / x for x in ("home", "mod", "commands"))
        shim.mkdir()
        files = ("bin/hnc_watchdog", "webroot/index.html", "daemon/hnc_httpd/hnc_httpd", "module.prop")
        for folder, generation in ((home, "6010001"), (mod, "6019301")):
            for name in files:
                target = folder / name
                target.parent.mkdir(exist_ok=True, parents=True)
                target.write_text(f"versionCode={generation}\n")
        stage = home / ".hnc-sync-v1"
        (home / "run").mkdir()
        (home / "data").mkdir()
        version = home / "data/runtime_version"
        version.write_text("6010001\n")
        rules = home / "data/rules.json"
        rules.write_text('{"manual":true}')
        (mod / "bin/sub").mkdir()
        (mod / "bin/sub/only-new.sh").write_text("new")
        guard, extra, applet = home / "bin/hnc_watchdog", home / "bin/keep.tmp.12", home / "bin/sh"
        extra.write_text("not-owned")
        (home / "bin/.hnc_mc").write_text("multicall")
        applet.symlink_to(".hnc_mc")
        env = dict(os.environ, HNC_TEST_MODE="1", HNC_PROC_ROOT=str(home / "no-proc"),
                   HNC_RB_DEFER_VERSION="1", HNC_MODULES_UPDATE_ROOT=str(Path(root) / "staged"))

        def invoke(expected, action="sync"):
            result = subprocess.run(["sh", SYNC, action, mod, home], env=env, timeout=15, capture_output=True)
            assert result.returncode == expected, (mode, result)

        def check(expected):
            assert version.read_text().strip() == expected
            for name in files:
                assert (home / name).read_text().strip() == f"versionCode={expected}", (mode, name)
            assert (home / "bin/sub/only-new.sh").exists() == (expected == "6019301")
            assert not stage.exists() and not (home / "run/.rollback-guard").exists()
            assert extra.read_text() == "not-owned" and os.readlink(applet) == ".hnc_mc"
            assert rules.read_text() == '{"manual":true}'

        if mode == "sync-busy":
            with (home / "run/.rollback-guard.fd").open("a") as fd:
                fcntl.flock(fd.fileno(), fcntl.LOCK_EX)
                invoke(75)
            (home / ".rollback-runtime").mkdir()
            invoke(74)
            (home / ".rollback-runtime").rmdir()
        if mode in ("sync-copy", "sync-truncate", "sync-rename", "sync-missing-rename",
                    "sync-lost-commit", "sync-lost-undo"):
            if mode == "sync-lost-undo":
                interrupt_move(home, env, home / "module.prop", "sync", mod, home, script=SYNC)
            tool = "cp" if mode in ("sync-copy", "sync-truncate") else "mv"
            cmd = shim / tool
            cmd.write_text("""#!/bin/sh
for last in "$@"; do :; done
case "$FAULT:$1:$last" in
    sync-copy:*daemon/hnc_httpd/hnc_httpd:*) exit 1 ;;
    sync-truncate:*daemon/hnc_httpd/hnc_httpd:*) echo bad > "$last"; exit 0 ;;
    sync-rename:*:*/module.prop) exit 1 ;;
    sync-missing-rename:*:*/module.prop) exit 0 ;;
    sync-lost-commit:*:*/committed|sync-lost-undo:*:*/hnc_watchdog) exit 0 ;;
esac
exec "$REAL_CMD" "$@"
""")
            cmd.chmod(0o755)
            old_path = env["PATH"]
            env.update(REAL_CMD=shutil.which(tool), FAULT=mode, PATH=str(shim) + ":" + old_path)
            invoke(74, "recover" if mode == "sync-lost-undo" else "sync")
            env["PATH"] = old_path
            if mode == "sync-lost-undo":
                assert stage.is_dir()
                invoke(0, "recover")
        if mode == "sync-no-hardlinks":
            (shim / "ln").write_text("#!/bin/sh\nexit 1\n")
            (shim / "ln").chmod(0o755)
            env["PATH"] = str(shim) + ":" + env["PATH"]
            interrupt_move(home, env, stage / "committed", "sync", mod, home, script=SYNC)
            invoke(0, "recover")
        if mode in ("sync-before-write", "sync-mid-write", "sync-before-commit", "sync-after-commit", "sync-no-flock"):
            if mode == "sync-no-flock":
                for command in ("sh", "mkdir", "stat", "ln", "mv", "cp", "cmp", "sed", "tr", "chmod", "cat", "rm",
                                "rmdir", "sleep", "date"):
                    (shim / command).symlink_to(shutil.which(command))
                env["PATH"] = str(shim)
            cut = {"sync-before-write": stage / "pending", "sync-mid-write": home / "module.prop",
                   "sync-no-flock": home / "module.prop"}.get(mode, stage / "committed")
            interrupt_move(home, env, cut, "sync", mod, home, script=SYNC, after=mode == "sync-after-commit")
            assert stage.is_dir()
            if mode == "sync-mid-write":
                assert guard.read_text().strip() == "versionCode=6019301"
                assert version.read_text().strip() == "6010001"
                installed = guard.rename(home / "saved")
                guard.write_text("external edit")
                invoke(74, "recover")
                assert guard.read_text() == "external edit" and stage.is_dir()
                installed.replace(guard)
                interrupt_move(home, env, home / "webroot/index.html", "recover", mod, home, script=SYNC)
            invoke(0, "recover")
        if mode == "sync-foreign":
            stage.mkdir()
            (stage / "keep").write_text("external")
            invoke(74, "recover")
            assert (stage / "keep").read_text() == "external"
            (stage / "keep").unlink()
            (stage / "owner").write_text("hnc-sync-v1")
            (stage / "n.private.1").write_text("external")
            invoke(74, "recover")
            assert (stage / "n.private.1").read_text() == "external"
            (stage / "n.private.1").unlink()
            (stage / "owner").unlink()
            stage.rmdir()
        if mode == "sync-links":
            for path in (home / "bin", home / "daemon/hnc_httpd", mod / "webroot", guard):
                saved = path.rename(path.with_suffix(".saved"))
                path.symlink_to(saved)
                invoke(74)
                if path == guard:
                    invoke(74, "perms")
                assert path.is_symlink() and saved.exists()
                path.unlink()
                saved.rename(path)
        if mode == "sync-live-update":
            (Path(env["HNC_MODULES_UPDATE_ROOT"]) / mod.name).mkdir(parents=True)
            (mod / "update").touch()
            invoke(0)
            (mod / "update").unlink()
        check("6019301" if mode == "sync-after-commit" else "6010001")
        invoke(0)
        check("6019301")
        identities = [(home / name).stat().st_ino for name in files]
        invoke(0)
        assert identities == [(home / name).stat().st_ino for name in files]
        check("6019301")
        print("PASS", mode)


def fallback_scenario():
    """A mock multicall binary checks the queried basename and exposes selected applets."""
    with tempfile.TemporaryDirectory() as root:
        root = Path(root)
        home, mod, outside = root / "home", root / "mod", root / "external"
        for path in (home / "bin", mod / "bin"):
            path.mkdir(parents=True)
        outside.write_text("external")
        outside.chmod(0o640)
        binary = root / "busybox"
        binary.write_text("""#!/bin/sh
[ "${0##*/}" = busybox ] || exit 2
case "$1" in
    --list) printf '%s\\n' awk sleep base64 paste ip tc iptables arbitrary ;;
    ash) exit 0 ;;
    cmp) shift; exec "$TRUE_CMP" "$@" ;;
    *) exit 2 ;;
esac
""")
        binary.chmod(0o755)
        env = dict(os.environ, HNC_TEST_MODE="1", HNC_DIR=str(home), MODDIR=str(mod),
                   HNC_FALLBACK_BB=str(binary), TRUE_CMP=shutil.which("cmp"))
        bindir = home / "bin"
        mc, awk, shell = bindir / ".hnc_mc", bindir / "awk", bindir / "sh"
        awk.write_text("custom")
        awk.chmod(0o640)

        def install(expected):
            command = '. ./bin/hnc_env.sh && hnc_provision_fallback_tools "$HNC_DIR" "$MODDIR"'
            result = subprocess.run(["sh", "-c", command], env=env, capture_output=True, timeout=5)
            assert result.returncode == expected, result
            assert outside.read_text() == "external" and outside.stat().st_mode & 0o777 == 0o640
            assert awk.read_text() == "custom" and awk.stat().st_mode & 0o777 == 0o640
            assert not list(bindir.glob(".hnc-provision-*"))

        mc.symlink_to(outside)
        install(1)
        assert mc.is_symlink()
        mc.unlink()
        (bindir / "ip").symlink_to(".hnc_mc")
        (bindir / "tc").symlink_to(outside)
        install(0)
        assert mc.read_bytes() == binary.read_bytes() and os.access(mc, os.X_OK)
        for name in ("sleep", "base64", "paste", "sh"):
            assert os.readlink(bindir / name) == ".hnc_mc"
        assert not (bindir / "ip").is_symlink() and not (bindir / "iptables").exists()
        assert not (bindir / "arbitrary").exists() and (bindir / "tc").resolve() == outside
        identity = mc.stat().st_ino
        install(0)
        assert mc.stat().st_ino == identity
        shell.unlink()
        shell.symlink_to(outside)
        before = mc.read_bytes()
        binary.write_bytes(before + b"\n")
        shim = root / "commands"
        shim.mkdir()
        (shim / "cp").write_text('#!/bin/sh\nfor f in "$@"; do :; done\necho corrupt > "$f"\n')
        (shim / "cp").chmod(0o755)
        env["PATH"] = str(shim) + ":" + env["PATH"]
        install(1)
        assert mc.read_bytes() == before and shell.resolve() == outside
        (shim / "cp").unlink()
        for name in ("sh", "cp", "mkdir", "rmdir", "mv", "readlink", "chmod", "tr", "rm", "ln"):
            (shim / name).symlink_to(shutil.which(name))
        env["PATH"] = str(shim)
        install(0)
        assert mc.read_bytes() == binary.read_bytes() and shell.resolve() == outside
        # 旧版 sh 链接换成独立 shell 时，不允许沿链接覆写 multicall。
        shell.unlink()
        shell.symlink_to(".hnc_mc")
        command = '. ./bin/hnc_env.sh && _hp_mc="$HNC_FALLBACK_BB" && _hp_bbdir="$HNC_DIR/bin" && _hnc_fallback_copy /bin/sh sh'
        result = subprocess.run(["sh", "-c", command], env=env, capture_output=True, timeout=5)
        assert result.returncode == 0 and not shell.is_symlink() and shell.read_bytes() == Path("/bin/sh").read_bytes()
        assert mc.read_bytes() == binary.read_bytes()
        print("PASS fallback-ownership")


def retire_scenario():
    """Exercise the actual retirement plan with fake /proc files and a logging signal stub."""
    with tempfile.TemporaryDirectory() as root:
        home, procs, stage = (Path(root) / x for x in ("home", "proc", "stage"))
        procs.mkdir()
        stage.mkdir()
        roles = ("bin/hnc_watchdog", "bin/hnc_launcher", "bin/hnc_dpid", "bin/hotspotd", "daemon/hnc_httpd/hnc_httpd")
        plan = []

        def identity(file):
            info = file.stat()
            return f"{info.st_dev}:{info.st_ino}"

        for i, rel in enumerate(roles):
            current = home / rel
            old = home / (rel + " (deleted)")
            current.parent.mkdir(exist_ok=True, parents=True)
            old.write_text("previous")
            current.write_text("current")
            plan.append(f"{i+1} {rel} {identity(old)} {identity(current)} {identity(old)}\n")
            # Fixtures use values above Linux pid_max. All signals go to the stub below.
            pid = 900000001 + i
            proc = procs / str(pid)
            proc.mkdir()
            (proc / "comm").write_text(current.name + "\n")
            (proc / "cmdline").write_bytes((str(current) if i != 4 else "unknown").encode() + b"\0")
            (proc / "exe").symlink_to(current if i == 3 else old)
            prefix = f"{pid} ({current.name}) S " + "0 " * 18
            (proc / "stat").write_text(prefix + "123 0\n")
            (proc / "reused").write_text(prefix + "999 0\n")
        (stage / "committed").write_text("".join(reversed(plan)))
        actions = Path(root) / "signals"
        stub = """
sleep() { :; }
kill() {
    printf '%s\\n' "$*" >> "$SIGNALS"
    case "$*" in
        900000001) : ;;
        900000002) cp "$FAKE/900000002/reused" "$FAKE/900000002/stat" ;;
        900000003) mv "$FAKE/900000003" "$FAKE/exited" ;;
        "-9 900000001") mv "$FAKE/900000001" "$FAKE/stopped" ;;
        *) return 1 ;;
    esac
}
"""
        body = SYNC.read_text()
        begin = body.index("_previous_matches() {")
        end = body.index("_retire_previous() {", begin)
        extracted = body[begin:end]
        assert "/proc/" not in extracted
        command = stub + extracted + '\n_retire_plan "$FAKE"\n'
        env = dict(os.environ, HNC_TEST_MODE="1", HNC_DIR=str(home), FAKE=str(procs),
                   STAGE=str(stage), SIGNALS=str(actions))
        result = subprocess.run(["sh", "-c", command], env=env, capture_output=True, timeout=5)
        assert result.returncode == 0, result
        assert actions.read_text().splitlines() == ["900000001", "-9 900000001", "900000002", "900000003"]
        assert b"identity changed" in result.stdout and b"no signal sent" in result.stdout
        assert (procs / "900000004").exists() and (procs / "900000005").exists()
        print("PASS retire-owned-generation")


def startup_source_scenario(binary):
    """Run isolated launcher fragments only. Never mount, signal services or change host settings."""
    with tempfile.TemporaryDirectory(prefix="hnc boot ") as tmp:
        base = Path(tmp)
        home, mod = base / "runtime", base / "module"
        data, run, logs = (home / x for x in ("data", "run", "logs"))
        native = Path("daemon/hnc_httpd/hnc_httpd")
        for folder in (data, run, logs, home / "etc", mod / "bin", (mod / native).parent):
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.copy2(binary, mod / native)
        for name in ("hnc_json", "hnc_runtime_sync.sh", "hnc_rollback.sh"):
            shutil.copy2(ROOT / "bin" / name, mod / "bin" / name)
        (mod / "module.prop").write_text("versionCode=6019301\n")
        (data / "runtime_version").write_text("6019301\n")
        pfd = (ROOT / "post-fs-data.sh").read_text()
        service = (ROOT / "service.sh").read_text()
        env = dict(os.environ, HNC_TEST_MODE="1", HNC_DIR=str(home), HNC=str(home), MODDIR=str(mod),
                   RUN=str(run), RUN_DIR=str(run), LOG=str(logs / "service.log"), HNC_RB_LOG=str(logs / "rollback.log"))

        def fragment(body, expected=0, **overrides):
            res = subprocess.run(["sh", "-c", body], env=dict(env, **overrides), timeout=8, capture_output=True)
            assert res.returncode == expected, (res.returncode, expected, res.stderr)

        for launcher in (pfd, service):
            assert launcher.index('" boot-check "') < launcher.index("\nmkdir -p")
        check = 'sh "$MODDIR/bin/hnc_runtime_sync.sh" boot-check "$MODDIR" "$HNC_DIR"'
        fragment(check)
        for rel in ("data/rules.json", "data/config.json", "data/hnc.boot_id", "run/local_admin.secret",
                    "run/httpd.pid", "run/.json_fd", "etc/dpi_config.json", "logs/boot.log"):
            path = home / rel
            path.symlink_to(base / "external")
            fragment(check, 74)
            assert not (base / "external").exists()
            path.unlink()
            os.mkfifo(path)
            fragment(check, 74)
            path.unlink()
        (data / "self_studio").symlink_to(base)
        fragment(check, 74)
        (data / "self_studio").unlink()
        print("PASS boot-special-files")

        init = pfd[pfd.index("# 初始化规则文件"):pfd.index("# v5.33: 旧开关键")]
        snapshot = 'sh "$MODDIR/bin/hnc_rollback.sh" snapshot "$MODDIR" "$HNC_DIR"'
        rules = data / "rules.json"
        fragment(snapshot)
        fragment(init)
        assert read(rules)["auth_required"] and not read(rules)["devices"]
        rules.unlink()
        backup = data / ".json_backups"
        backup.mkdir(exist_ok=True)
        entry = backup / "rules.json.1.bak"
        entry.write_text('{"devices":false}')
        fragment(init, 74)
        fragment(snapshot, 74)
        assert not rules.exists()
        put(entry, {"devices": {MAC: {"limit_enabled": True, "limit_pending_sync": True, "down_mbps": 2}},
                    "blacklist": [MAC], "auth_required": True})
        with (run / "httpd.lock").open("a") as fd:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fragment(snapshot, 75)
            assert not rules.exists()
        # 旧助手即使声称已完成恢复，也要核实规则实际落盘。
        replace_fixture_program(mod / native, "#!/bin/sh\nexit 0\n")
        fragment(snapshot, 74)
        assert not rules.exists()
        replace_fixture_program(mod / native, binary)
        fragment(snapshot)
        fragment(init)
        assert read(rules)["devices"] == read(entry)["devices"] and read(rules)["blacklist"] == [MAC]
        print("PASS boot-rules-missing")

        secret = service[service.index('LOCAL_ADMIN_SECRET="$RUN/local_admin.secret"'):service.index("# ─── 拉起 hotspotd")]
        secret = 'log() { echo "$*" >> "$LOG"; }\n' + secret
        key = run / "local_admin.secret"
        key.write_text("truncated")
        fragment(secret)
        previous = key.read_text()
        assert len(previous) == 64 and int(previous, 16) >= 0 and key.stat().st_mode & 0o777 == 0o600
        fragment(secret)
        assert key.read_text() == previous and previous not in (logs / "service.log").read_text()
        key.unlink()
        key.symlink_to(base / "external")
        fragment(secret, 74)
        assert not (base / "external").exists()
        key.unlink()
        os.mkfifo(key)
        fragment(secret, 74)
        key.unlink()
        print("PASS boot-local-secret")

        # 隔离执行挂载前的原生命令。mount 行不进入测试，回落标志固定指向临时目录。
        rescue = service[service.index("_hnc_rescue_run_tmpfs()"):service.index("# v6.0.0 Vector:")]
        assert "mount -t" not in rescue and "_hnc_can_mount" in service[service.index("# v6.0.0 Vector:"):service.index("# 紧跟 mount -t")]
        rescue = 'grep() { return 1; }\n' + rescue + '\n[ "$_hnc_can_mount" = 1 ]\n'
        source = run / "apk_domains.json"
        marker = run / "tmpfs_unavailable"
        put(source, {"app": "sample"})
        with (run / "httpd.lock").open("a") as fd:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fragment(rescue, 1)
            assert marker.exists() and source.exists()
        marker.unlink()
        # 缺少新命令、伪造已核实结果但残留源，均不得遮住源数据。
        for script in ("exit 2", "exit 0", "echo 'HNC_RESCUE=verified files=1'"):
            replace_fixture_program(mod / native, "#!/bin/sh\n" + script + "\n")
            fragment(rescue, 1)
            assert marker.exists() and source.exists()
            marker.unlink()
        replace_fixture_program(mod / native, binary)
        fragment(rescue)
        assert not source.exists() and read(data / source.name) == {"app": "sample"}
        put(source, {"app": "other"})
        fragment(rescue, 1)
        assert marker.exists() and read(source)["app"] == "other" and read(data / source.name)["app"] == "sample"
        source.unlink()
        marker.unlink()
        active = run / f"active.tmp.{os.getpid()}.10"
        active.write_text("active")
        os.utime(active, (1, 1))
        fragment(rescue, 1)
        assert marker.exists() and active.read_text() == "active"
        active.unlink()
        print("PASS boot-native-rescue")

        daily = pfd[pfd.index("_hnc_daily_backup()"):pfd.index('if [ ! -f "$HNC_DIR/bin/portal_manager.sh" ]')]
        boot = pfd[pfd.index("# rc3.1.30 Bug A"):pfd.index("# 运行目录里从没用过")]
        boot = 'kill() { exit 98; }\n' + boot.replace("/proc/sys/kernel/random/boot_id", '"$HNC_DIR/test_boot_id"')
        for same in (False, True):
            (home / "test_boot_id").write_text("2f94567d-329d-4293-ab5b-000000000002\n")
            (data / "hnc.boot_id").write_text("2f94567d-329d-4293-ab5b-000000000001\n")
            if same:
                shutil.copy2(home / "test_boot_id", data / "hnc.boot_id")
            for role in ("httpd", "watchdog", "sentinel", "unowned"):
                (run / (role + ".pid")).write_text("900000001")
            fragment(boot + daily, TODAY="")
            for role in ("httpd", "watchdog", "sentinel", "unowned"):
                assert (run / (role + ".pid")).exists() == (same or role == "unowned")
        print("PASS boot-pid-ownership")

        foreign = data / ".backup-20230101"
        foreign.mkdir()
        (foreign / "rules.json").write_text("unowned")
        spaced = data / ".backup-00000000 user directory"
        spaced.mkdir()
        link = data / ".backup-20230102"
        link.symlink_to(foreign)
        for day in range(1, 10):
            fragment(daily, TODAY=f"202612{day:02d}")
            current = data / f".backup-202612{day:02d}"
            assert read(current / "rules.json") == read(rules)
            if day == 1:
                (current / "user.json").write_text("user")
        assert not (data / ".backup-20261202").exists()
        assert (data / ".backup-20261201/user.json").read_text() == "user"
        assert len(list(data.glob(".backup-202612*"))) == 8
        assert spaced.exists() and link.is_symlink() and (foreign / "rules.json").read_text() == "unowned"
        fragment("cp() { return 1; }\n" + daily, TODAY="20261210")
        assert not (data / ".backup-20261210").exists() and (data / ".backup-20261203").exists()
        (data / "bad.json").symlink_to(foreign / "rules.json")
        fragment(daily, TODAY="20261210")
        assert not (data / ".backup-20261210").exists() and not list(data.glob(".hnc-backup.*"))
        print("PASS boot-daily-ownership")


ROLLBACK_CASES = (
    "first-install", "busy-snapshot", "busy-json", "normal", "busy", "tampered",
    "fallback-httpd", "both-unavailable", "config-absent", "interrupted-swap", "interrupted-publish",
    "config-cut", "commit-cut", "resume-twice", "resume-guard", "foreign-dirs",
    "legacy-unmarked", "before-config", "interrupted-missing-bin", "legacy-cut", "snapshot-publication",
    "lost-pin", "lost-original",
)


class TestRollback(LinuxHTTPD):
    def test_fixture_program(self):
        fixture_program_scenario()

    def test_fallback(self):
        fallback_scenario()

    def test_retire(self):
        retire_scenario()

    def test_startup_source(self):
        startup_source_scenario(self.httpd)


TestRollback.register(ROLLBACK_CASES, scenario)
TestRollback.register(SYNC_CASES, lambda binary, case: runtime_scenario(case))


def main():
    if not __debug__ or len(sys.argv) != 2 or not SCRIPT.is_file():
        raise SystemExit("Run from the repository root with a Linux hnc_httpd binary and assertions enabled")
    binary = Path(sys.argv[1]).resolve(strict=True)
    start = time.monotonic()
    print("linux binary SHA256", hashlib.sha256(binary.read_bytes()).hexdigest())
    fixture_program_scenario()
    for case in ROLLBACK_CASES:
        scenario(binary, case)
    for case in SYNC_CASES:
        runtime_scenario(case)
    fallback_scenario()
    retire_scenario()
    startup_source_scenario(binary)
    print(f"elapsed_s {time.monotonic()-start:.3f}")


if __name__ == "__main__":
    main()
