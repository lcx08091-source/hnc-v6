"""Exercise upgrade and recovery with the Linux hnc_httpd binary in private directories.

Run from repository root:
  python3 tools/test_rollback_config.py /absolute/path/to/linux-hnc_httpd
No server is started. SIGKILL targets only the temporary shell child launched here.
The host network, real daemon PIDs and Android configuration are not touched.
"""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

MAC = "aa:bb:cc:dd:ee:01"
ROOT = Path.cwd()
SCRIPT = ROOT / "bin/hnc_rollback.sh"


def put(path, obj):
    path.write_text(json.dumps(obj), encoding="utf-8")


def read(path):
    return json.loads(path.read_bytes())


def interrupt_move(home, env, destination, *args):
    """Stop this script's private session at a rename or a real helper invocation."""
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
                   STOP_FILE=str(stop), RELEASE_FILE=str(release), PAUSE_AT=str(destination))
    if not args:
        args = ("observe", home)
    with subprocess.Popen(["sh", SCRIPT, *args], env=guarded, stdout=subprocess.PIPE,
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

        def boot_prefix(expected):
            for name in ("post-fs-data.sh", "service.sh"):
                body = (ROOT / name).read_text()
                start = body.index('if [ -e "$HNC_DIR/data/.hnc-restore-v1"')
                check = body.index('snapshot "$MODDIR" "$HNC_DIR"', start)
                end = body.index("\nfi\n", check) + 4
                for later in ('clsact_bpf_enabled', 'self_firewall_sync.sh', 'hnc_runtime_sync.sh" sync'):
                    if later in body:
                        assert end < body.index(later), name
                # Run just the real recovery/upgrade prefix, never Android initialization.
                prefix = body[start:end] + '\nexit 99\n'
                boot_env = dict(env, MODDIR=str(mod), HNC_DIR=str(home), LOG=str(log))
                result = subprocess.run(["sh", "-c", prefix], env=boot_env, timeout=5, capture_output=True)
                assert result.returncode == expected and not result.stderr, (name, result)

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
                sentinel.unlink()
                foreign.rmdir()
            print("PASS", mode)
            return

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

        watchdog.write_text("new-watchdog\n")
        if mode in ("fallback-httpd", "both-unavailable"):
            (home / httpd).write_text("#!/bin/sh\nexit 127\n")
            (home / httpd).chmod(0o755)
        else:
            shutil.copy2(binary, home / httpd)
        put(rules, {"devices": {}, "blacklist": [], "hotspot_pass": "live-secret"})
        now = read(state)
        now["devices"][MAC]["usage"]["month_bytes"] = 99112233
        put(state, now)
        before = rules.read_bytes(), state.read_bytes()
        (data / "rollback.failstreak").write_text("5\n")
        finished = False
        stage = home / ".rollback-runtime"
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
                with (run / "httpd.lock").open("a") as fd:
                    fcntl.flock(fd.fileno(), fcntl.LOCK_EX)
                    boot_prefix(75)
                for damaged in (stage / "owner", cfg / "rules.json"):
                    alive = damaged.read_bytes()
                    damaged.write_bytes(b"corrupt")
                    boot_prefix(74)
                    assert stage.is_dir() and not (data / "rollback.pinned").exists()
                    assert watchdog.read_text().strip() == "old-watchdog"
                    damaged.write_bytes(alive)
            assert command("snapshot", mod, home) == 3, log.read_text()
            finished = True
        if mode == "interrupted-swap":
            interrupt_move(home, env, home / "daemon")
            assert not (home / "daemon").exists()
            assert command("snapshot", mod, home) == 0, log.read_text()
            assert (home / httpd).read_bytes() == binary.read_bytes() and watchdog.read_text().strip() == "new-watchdog"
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
        if mode == "both-unavailable":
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
        print("PASS", mode)


def main():
    if not __debug__ or len(sys.argv) != 2 or not SCRIPT.is_file():
        raise SystemExit("Run from the repository root with a Linux hnc_httpd binary and assertions enabled")
    binary = Path(sys.argv[1]).resolve(strict=True)
    start = time.monotonic()
    print("linux binary SHA256", hashlib.sha256(binary.read_bytes()).hexdigest())
    for case in (
        "first-install", "busy-snapshot", "busy-json", "normal", "busy", "tampered",
        "fallback-httpd", "both-unavailable", "interrupted-swap", "interrupted-publish",
        "config-cut", "commit-cut", "resume-twice", "resume-guard", "foreign-dirs",
    ):
        scenario(binary, case)
    print(f"elapsed_s {time.monotonic()-start:.3f}")


if __name__ == "__main__":
    main()
