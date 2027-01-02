"""从仓库根执行 python3 -Bu tools/test_uninstall.py /绝对路径/已编译Linux版hnc_httpd。

仅在私有目录运行卸载及三态恢复逻辑。清理、挂载表、umount、系统设置和
后台重试均为隔离替身。真实原生命令限临时目录中的 -rescue-run 与 -recover-backup。
"""
import ctypes
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

if __package__:
    from .ci_runtime import LinuxHTTPD
    from .runtime_manifest import HTTPD, REQUIRED, build_manifest
else:
    from ci_runtime import LinuxHTTPD
    from runtime_manifest import HTTPD, REQUIRED, build_manifest


class Sandbox:
    def __init__(self, root, binary):
        self.root = root
        self.mod, self.home, self.backup, self.shim = [root / x for x in ("module", "home with spaces", "backup", "shim")]
        self.data, self.run = self.home / "data", self.home / "run"
        self.trace = root / "trace"
        self.script = self.mod / "uninstall.sh"
        for path in (self.mod / "bin", self.home / "bin", self.home / "logs", self.data, self.run, self.shim, self.backup):
            path.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.native = self.home / "daemon/hnc_httpd/hnc_httpd"
        self.native.parent.mkdir(parents=True)
        shutil.copy2(binary, self.native)
        shutil.copy2("bin/hnc_rollback.sh", self.mod / "bin/hnc_rollback.sh")
        self.trace.write_text("")
        (root / "setting").write_text("1\n")
        (self.data / "rules.json").write_text('{"devices":{}}\n')
        (self.data / "remote_tokens.json").write_text('{"example":true}\n')
        (self.data / "limit_ctl_state.json").write_text('{"version":1,"devices":{}}\n')
        (self.data / "v6_extra.json").write_text('{}\n')
        for name in ("usb_enabled", "perf_enabled"):
            (self.data / name).write_text("1\n")
        (self.data / "hnc.paused").write_text("paused\n")
        (self.run / "local_admin.secret").write_text("temporary")
        (self.backup / "rules.json.last").write_text("prior")
        self.mount("plain")
        # 即使测试环境变量未生效，副本也不包含生产路径。PATH 中没有真实系统管理工具。
        src = Path("uninstall.sh").read_text()
        src = src.replace("/proc/self/mountinfo", '"$BASE/mountinfo"').replace("/proc/mounts", '"$BASE/mountinfo"')
        src = src.replace("/data/local/hnc", str(root / "forbidden"))
        assert "/sys/" not in src and "/proc/" not in src and "/data/local/" not in src and "umount -l" not in src
        self.script.write_text(src)
        guard = Path("bin/hnc_offload_guard.sh").read_text()
        for path in ("/sys/", "/proc/", "/data/local/", "/system/bin/", "/vendor/bin/"):
            guard = guard.replace(path, str(root / "forbidden") + path)
        self.guard = self.home / "bin/hnc_offload_guard.sh"
        self.guard.write_text(guard)
        for applet in ("sh", "awk", "cat", "chmod", "cmp", "date", "grep", "head", "mkdir", "mktemp",
                       "mv", "rm", "rmdir", "sed", "stat", "timeout", "tr", "true", "wc"):
            (self.shim / applet).symlink_to(shutil.which(applet))
        self.env = dict(PATH=str(self.shim), HNC_TEST_MODE="1", HNC_DIR=str(self.home), HNC_BACKUP_DIR=str(self.backup),
                        HNC_SETTINGS_BIN=str(self.shim / "settings"), HNC_UNINSTALL_POLL_SEC="0",
                        BASE=str(root), RUN=str(self.run), LOG_FILE=str(self.trace), BOOT="1")
        self.helper(self.home / "bin/cleanup.sh", """
[ "$HNC_UNINSTALL:$HNC_ALLOW_FULL_STOP:$1" = 1:1:all ] || exit 33
echo cleanup >> "$LOG_FILE"
if [ -n "$SWAP" ]; then cp "$BASE/swap" "$BASE/mountinfo" || exit 32; fi
exit "${CLEANUP_RC:-0}"
""")
        self.helper(self.shim / "cp", f"""
[ "$FAIL_COPY" = 1 ] && exit 1
exec {shutil.which("cp")} "$@"
""")
        self.helper(self.shim / "umount", """
[ "$#" = 1 ] && [ "$1" = "$RUN" ] || exit 33
echo umount >> "$LOG_FILE"
case "$DETACH" in fail) exit 1 ;; lie) exit 0 ;; esac
cp "$BASE/plain" "$BASE/mountinfo"
""")
        self.helper(self.shim / "getprop", 'echo "$BOOT"\n')
        self.helper(self.shim / "sleep", 'exit 0\n')
        self.helper(self.shim / "settings", """
[ "$2:$3" = global:tether_offload_disabled ] || exit 2
echo "$1" >> "$LOG_FILE"
case "$1" in
    get) case "$SETTING" in denied) exit 1 ;; empty) exit 0 ;; esac; cat "$BASE/setting" ;;
    put|delete)
        case "$SETTING" in rejected) exit 1 ;; ignored) exit 0 ;; esac
        if [ "$1" = delete ]; then echo null; else echo "$4"; fi > "$BASE/setting" ;;
    *) exit 2 ;;
esac
""")
        # 后台分支不直接运行，收集全部入参后由测试在同一沙箱内确定性地触发重试。
        self.helper(self.shim / "nohup", r"""printf '%s\0' "$@" > "$BASE/retry" """)

    def helper(self, dest, content):
        dest.write_text("#!/bin/sh\n" + content + "\n")
        dest.chmod(0o700)

    def mount(self, state):
        plain = "1 0 0:1 / / rw - ext4 /dev/fake rw\n"
        (self.root / "plain").write_text(plain)
        target = str(self.run).replace(" ", r"\040")
        regular = f"2 1 0:2 / {target} rw,nodev,nosuid - tmpfs tmpfs rw\n"
        text = {
            "plain": plain, "tmpfs": plain + regular, "unknown": plain + regular.replace("tmpfs", "vendor"),
            "child": plain + regular.replace(target, target + "/foreign"),
            "binding": plain + regular.replace("0:2 / ", "0:2 /elsewhere "),
            "ambiguous": plain + regular * 2, "bad": "unknown\n"
        }[state]
        (self.root / "mountinfo").write_text(text)
        (self.root / "swap").write_text(plain + regular if state == "plain" else plain)

    def call(self, expected, argv=None, **env):
        proc = subprocess.Popen(argv or ["sh", self.script], cwd=self.root, env=dict(self.env, **env),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        out, err = proc.communicate(timeout=8)
        # Linux 子回收仅覆盖本测试启动的私有进程组。
        while True:
            try:
                os.waitpid(-proc.pid, 0)
            except ChildProcessError:
                break
        assert proc.returncode == expected, (expected, proc.returncode, out, err)
        if argv is None:
            assert (b"HNC uninstalled." in out) == (expected == 0), out
        return out, err

    def replay(self, status):
        args = (self.root / "retry").read_bytes().rstrip(b"\0").split(b"\0")
        assert args[:2] == [b"sh", b"-c"]
        self.call(status, [os.fsdecode(x) for x in args])

    def preserved(self):
        assert (self.data / "hnc.paused").exists() and (self.run / "local_admin.secret").read_text() == "temporary"


def exercise(box, case):
    root, home, data, run, backup = box.root, box.home, box.data, box.run, box.backup
    orig = data / "orig_tether_offload_disabled"
    mirror = run / orig.name
    flag = data / "offload_suppressed_by_hnc"
    config = backup / "rules.json.last"
    log = box.trace
    if case in ("plain", "tmpfs", "module-fallback", "relative"):
        if case == "tmpfs":
            box.mount("tmpfs")
        elif case == "module-fallback":
            (home / "bin/cleanup.sh").rename(box.mod / "bin/cleanup.sh")
        (run / "foreign").write_text("keep")
        box.call(0, ["sh", box.script.relative_to(root)] if case == "relative" else None)
        assert (run / "foreign").read_text() == "keep" and not (run / "local_admin.secret").exists()
        assert not (data / "hnc.paused").exists()
        for name in ("usb_enabled", "perf_enabled"):
            assert not (data / name).exists() and not (backup / (name + ".last")).exists()
        assert ("umount" in log.read_text()) == (case == "tmpfs")
        assert backup.stat().st_mode & 0o777 == 0o700
        for name in ("rules.json", "remote_tokens.json", "limit_ctl_state.json", "v6_extra.json"):
            dest = backup / (name + ".last")
            assert dest.read_bytes() == (data / name).read_bytes() and dest.stat().st_mode & 0o777 == 0o600
    elif case in ("empty-sync", "owner-only-sync", "unknown-sync"):
        # 提交收尾的两处中断都不应永久拦截卸载。未知目录和未决记录保持原状。
        for applet in ("id", "flock"):
            (box.shim / applet).symlink_to(shutil.which(applet))
        shutil.copy2("bin/hnc_runtime_sync.sh", box.mod / "bin/hnc_runtime_sync.sh")
        stage = home / ".hnc-sync-v1"
        stage.mkdir(mode=0o700)
        if case != "empty-sync":
            (stage / "owner").write_text("hnc-sync-v1\n")
        if case == "unknown-sync":
            (stage / ".private").write_text("keep")
            box.call(75)
            assert (stage / ".private").read_text() == "keep" and not log.read_text()
            box.preserved()
        else:
            box.call(0)
            assert not stage.exists() and config.read_bytes() == (data / "rules.json").read_bytes()
    elif case in ("busy", "recovery", "missing-helper"):
        if case == "busy":
            (data / "hnc_control.lock").mkdir()
        elif case == "recovery":
            (data / ".hnc-restore-v1").mkdir()
        else:
            (home / "bin/cleanup.sh").unlink()
        box.call(74 if case == "missing-helper" else 75)
        assert not log.read_text()
        box.preserved()
    elif case in ("child", "binding", "unknown", "bad", "ambiguous"):
        box.mount(case)
        box.call(74)
        assert not log.read_text()
        box.preserved()
    elif case in ("umount-fail", "umount-lie", "mount-change", "mount-replaced"):
        box.mount("tmpfs")
        if case in ("mount-change", "mount-replaced"):
            if case == "mount-replaced":
                (root / "swap").write_text((root / "mountinfo").read_text().replace("2 1 0:2", "99 1 0:8"))
            box.call(74, SWAP="1")
            assert "umount" not in log.read_text()
        else:
            box.call(1, DETACH=case.split("-")[1])
            assert "umount" in log.read_text()
        box.preserved()
    elif case in ("cleanup-failed", "unresolved-tun", "unresolved-tc", "unresolved-hwnat"):
        box.mount("tmpfs")
        state = {"cleanup-failed": ["tun0_owned.json", "tun0_cleanup.pending", "tc_cleanup_pending", "offload_guard.ipc"],
                 "unresolved-tun": ["tun0_cleanup.pending"], "unresolved-tc": ["tc_cleanup_pending"],
                 "unresolved-hwnat": ["mtk_hwnat.state"]}[case]
        for name in state:
            (run / name).write_text("pending")
        if case == "cleanup-failed":
            orig.write_text("0")
            mirror.write_text("0")
            flag.write_text("1")
            box.call(12, CLEANUP_RC="12")
            assert orig.read_text() == mirror.read_text() == "0" and flag.exists()
        else:
            box.call(1)
        assert all((run / name).read_text() == "pending" for name in state)
        assert log.read_text().strip() == "cleanup"
        box.preserved()
    elif case in ("source-link", "target-link", "source-fifo", "directory-link", "copy-failed", "rename-failed", "rename-lie"):
        target = root / "unowned"
        target.write_text("foreign")
        target.chmod(0o640)
        if case == "target-link":
            dest = backup / "v6_extra.json.last"
            dest.symlink_to(target)
        if case == "source-link":
            (data / "self_policy.json").symlink_to(target)
        if case == "source-fifo":
            os.mkfifo(data / "templates.json")
        if case == "directory-link":
            backup.rename(root / "original")
            backup.symlink_to(root / "original")
        if case.startswith("rename-"):
            (box.shim / "mv").unlink()
            rc = 1 if case == "rename-failed" else 0
            box.helper(box.shim / "mv", f"""
[ "$3" = "$BASE/backup/rules.json.last" ] && exit {rc}
exec {shutil.which("mv")} "$@"
""")
            (backup / "remote_tokens.json.last").write_text("previous-remote")
        _, err = box.call(1, FAIL_COPY="1" if case == "copy-failed" else "0")
        if case == "copy-failed":
            assert b"rules.json" in err, err
        assert config.read_text() == "prior" and not list(backup.glob(".hnc-uninstall.*"))
        if case.startswith("rename-"):
            assert (backup / "remote_tokens.json.last").read_text() == "previous-remote"
        assert target.read_text() == "foreign" and target.stat().st_mode & 0o777 == 0o640
        box.preserved()
    elif case in RULES_CHECK_CASES:
        prior = b'{"devices":{},"blacklist":["aa:bb:cc:dd:ee:01"]}\n'
        config.write_bytes(prior)
        history = data / ".json_backups/rules.json.1.bak"
        history.parent.mkdir()
        history.write_bytes(prior)
        current = RULES_CHECK_CASES[case]
        (data / "rules.json").write_bytes(current)
        if case == "no-verifier":
            box.helper(box.native, "exit 0")
        out, err = box.call(1)
        assert b"rules.json" in err and b"Verified backups" not in out
        assert config.read_bytes() == history.read_bytes() == prior
        assert (data / "rules.json").read_bytes() == current
        assert not (backup / "remote_tokens.json.last").exists() and not list(backup.glob(".hnc-uninstall.*"))
        box.preserved()
    elif case in ("matched-verifier", "old-verifier", "old-history-verifier"):
        (box.shim / "sha256sum").symlink_to(shutil.which("sha256sum"))
        shutil.copy2("bin/hnc_manifest.sh", box.mod / "bin/hnc_manifest.sh")
        files = dict.fromkeys(REQUIRED, b"fixture")
        files.update({HTTPD: box.native.read_bytes(), "module.prop": Path("module.prop").read_bytes(),
                      "bin/hnc_pkg_abi": b"arm64-v8a\n"})
        (box.mod / "bin/hnc_runtime.manifest").write_bytes(build_manifest(files, files.__getitem__))
        if case == "matched-verifier":
            box.call(0)
            assert config.read_bytes() == (data / "rules.json").read_bytes()
            return
        prior = b'{"devices":{},"blacklist":["aa:bb:cc:dd:ee:01"]}\n'
        config.write_bytes(prior)
        current = data / "rules.json"
        history = data / ".json_backups/rules.json.1.bak"
        history.parent.mkdir()
        if case == "old-history-verifier":
            (box.mod / HTTPD).parent.mkdir(parents=True)
            shutil.copy2(box.native, box.mod / HTTPD)
            current.unlink()
            history.write_bytes(RULES_CHECK_CASES["duplicate-rules"])
        else:
            current.write_bytes(RULES_CHECK_CASES["duplicate-rules"])
            history.write_bytes(prior)
        before = history.read_bytes()
        # 旧解码器接受重复键，并把前一项的设备丢掉。
        box.helper(box.native, """echo '{"devices":{}}' > "$2/data/rules.json" """)
        out, _ = box.call(1)
        assert b"Verified backups" not in out and config.read_bytes() == prior
        assert history.read_bytes() == before and not (backup / "remote_tokens.json.last").exists()
        assert not list(backup.glob(".hnc-uninstall.*"))
        if case == "old-history-verifier":
            assert not current.exists()
        else:
            assert current.read_bytes() == RULES_CHECK_CASES["duplicate-rules"]
        box.preserved()
    elif case in ("recover-rules", "invalid-rules"):
        (data / "rules.json").unlink()
        (data / ".json_backups").mkdir()
        prior = data / ".json_backups/rules.json.1.bak"
        prior.write_text('{"devices":{},"blacklist":["aa:bb:cc:dd:ee:01"]}' if case == "recover-rules" else "null")
        if case == "recover-rules":
            box.call(0)
            assert b"aa:bb:cc:dd:ee:01" in config.read_bytes() == (data / "rules.json").read_bytes()
        else:
            box.call(1)
            assert not (data / "rules.json").exists() and config.read_text() == "prior"
            box.preserved()
    elif case in ("migrate", "conflict"):
        box.mount("tmpfs")
        src = run / "apk_domains.json"
        src.write_text('{"owner":"sample"}')
        dst = data / src.name
        if case == "migrate":
            box.call(0)
            assert not src.exists() and dst.read_text() == '{"owner":"sample"}' and "umount" in log.read_text()
        else:
            dst.write_text("{}")
            box.call(1)
            assert src.read_text() == '{"owner":"sample"}' and dst.read_text() == "{}" and "umount" not in log.read_text()
            box.preserved()
    else:
        value = {"null": "null", "one": "1", "external": "null", "invalid": "bad"}.get(case, "0")
        setting = root / "setting"
        if case == "external":
            setting.write_text("0")
        if case != "mirror-only":
            orig.write_text(value)
        mirror.write_text(value)
        flag.write_text("1")
        if case.startswith("retry-"):
            box.call(1, BOOT="0")
            assert orig.exists() and flag.exists()
            if case == "retry-replaced":
                orig.rename(data / "old")
                orig.write_text(value)
            if case == "retry-edited":
                before = orig.stat()
                orig.write_text("1")
                os.utime(orig, ns=(before.st_atime_ns, before.st_mtime_ns))
            if case == "retry-restarted":
                (run / "service.pid").write_text("900000001")
            if case == "retry-resumed":
                (data / "hnc.paused").unlink()
            box.replay(0 if case == "retry-ready" else 74)
            assert orig.exists() == (case != "retry-ready")
            assert setting.read_text().strip() == ("0" if case == "retry-ready" else "1")
        elif case in ("denied", "rejected", "empty", "ignored", "invalid"):
            box.call(1, SETTING=case)
            assert orig.read_text() == value and mirror.exists() and flag.exists()
            box.preserved()
        else:
            box.call(0)
            assert not any(x.exists() for x in (orig, mirror, flag))
            assert setting.read_text().strip() == ("0" if case == "external" else value)
            if case in ("one", "external"):
                assert "put" not in log.read_text() and "delete" not in log.read_text()


RULES_CHECK_CASES = {
    "empty-rules": b"",
    "truncated-rules": b'{"devices":',
    "wrong-rules-type": b'{"devices":{},"auth_required":"false"}',
    "duplicate-rules": b'{"devices":{"aa:bb:cc:dd:ee:01":{"down_mbps":1.5}},"devices":{}}',
    "no-verifier": b'{"devices":{}}',
}

UNINSTALL_CASES = (
    "plain", "tmpfs", "module-fallback", "relative", "busy", "recovery", "missing-helper",
    "empty-sync", "owner-only-sync", "unknown-sync",
    "child", "binding", "unknown", "bad", "ambiguous", "umount-fail", "umount-lie", "mount-change", "mount-replaced",
    "cleanup-failed", "unresolved-tun", "unresolved-tc", "unresolved-hwnat", "source-link", "target-link",
    "source-fifo", "directory-link", "copy-failed", "rename-failed", "rename-lie", "recover-rules", "invalid-rules",
    *RULES_CHECK_CASES, "matched-verifier", "old-verifier", "old-history-verifier",
    "migrate", "conflict", "zero", "one", "null",
    "external", "mirror-only", "invalid", "denied", "empty", "ignored", "rejected", "retry-ready",
    "retry-replaced", "retry-edited", "retry-restarted", "retry-resumed"
)


def enable_subreaper():
    if ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) != 0:
        raise RuntimeError("Linux child subreaper unavailable")


def uninstall_scenario(httpd, case_name):
    with tempfile.TemporaryDirectory(prefix="hnc-uninstall-") as tmp:
        exercise(Sandbox(Path(tmp), httpd), case_name)


class TestUninstall(LinuxHTTPD):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        enable_subreaper()


TestUninstall.register(UNINSTALL_CASES, uninstall_scenario)


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) != 2:
        raise SystemExit("python3 -Bu tools/test_uninstall.py /absolute/path/to/linux-hnc_httpd")
    httpd = Path(sys.argv[1]).resolve(strict=True)
    enable_subreaper()
    print("linux binary SHA256", hashlib.sha256(httpd.read_bytes()).hexdigest())
    start = time.monotonic()
    for case_name in UNINSTALL_CASES:
        uninstall_scenario(httpd, case_name)
        print("PASS", case_name)
    print("elapsed_s", round(time.monotonic() - start, 3))
