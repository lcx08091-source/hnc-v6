"""模块发布和中断恢复。只在临时目录操作，服务、探活与进程表均为替身。"""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1]
HTTPD = "daemon/hnc_httpd/hnc_httpd"
SYNC = "bin/hnc_runtime_sync.sh"
CONTROL = "bin/hnc_control.sh"


def put(path, content, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content if isinstance(content, bytes) else content.encode())
    path.chmod(mode)


class Deployment(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.mod, self.home, self.shims = (self.tmp / name for name in ("mod", "live", "shims"))
        for folder in ("data", "run", "proc", "etc"):
            (self.home / folder).mkdir(parents=True)
        self.env = dict(HNC_TEST_MODE="1", HOME=str(self.tmp), TMPDIR=str(self.tmp),
                        PATH=f"{self.shims}:/usr/bin:/bin", HNC_DIR=str(self.home),
                        HNC_PROC_ROOT=str(self.home / "proc"), MODDIR=str(self.mod),
                        MODPATH=str(self.mod), HNC_MODULES_DIR=str(self.tmp / "modules"),
                        HNC_MODULES_UPDATE_ROOT=str(self.tmp / "staged"), HNC_RB_DEFER_VERSION="1")
        for name in (SYNC, CONTROL, "bin/hnc_proc.sh", "bin/hnc_env.sh", "bin/hnc_rollback.sh",
                     "bin/hnc_lock.sh", "bin/hnc_json", "bin/json_guard.sh"):
            put(self.mod / name, (ROOT / name).read_bytes())
        for name in ("chcon", "sleep", "nc", "curl"):
            put(self.shims / name, "#!/bin/sh\nexit 1\n", 0o755)

    def call(self, *args, want=0, **variables):
        p = subprocess.run(["sh", *args], env={**self.env, **variables}, cwd=self.tmp,
                           timeout=15, text=True, capture_output=True)
        self.assertEqual(p.returncode, want, (args, p.stdout, p.stderr))
        return p.stdout

    def sync(self, action, want=0):
        return self.call(self.mod / SYNC, action, self.mod, self.home, want=want)

    def test_interrupted_resume(self):
        # 临时子脚本只向本次持锁父进程发信号，绝不使用外部 PID。
        put(self.mod / "bin/cleanup.sh", 'echo "$1" >> "$HNC_DIR/cleanup"\n')
        put(self.mod / "service.sh", """
[ "$HNC_RESUME" = 1 ] && [ ! -f "$HNC_DIR/data/hnc.paused" ] || exit 90
[ "$PPID" = "$(cat "$HNC_DIR/data/hnc_control.lock/pid")" ] || exit 91
echo launch > "$HNC_DIR/launch"
case "$TEST_SIGNAL" in
    TERM) kill -TERM "$PPID" ;;
    HUP) kill -HUP "$PPID" ;;
    INT) kill -INT "$PPID" ;;
esac
exit 22
""")
        pause = self.home / "data/hnc.paused"
        for was_paused in (True, False):
            for signal in ("none", "TERM", "HUP", "INT"):
                with self.subTest(paused=was_paused, signal=signal):
                    if was_paused:
                        put(pause, "paused\n")
                    else:
                        pause.unlink(missing_ok=True)
                    for name in ("cleanup", "launch"):
                        (self.home / name).unlink(missing_ok=True)
                    self.call(self.mod / CONTROL, "resume", TEST_SIGNAL=signal, want=1)
                    self.assertTrue((self.home / "launch").exists())
                    self.assertFalse((self.home / "data/hnc_control.lock").exists())
                    state = json.loads(self.call(self.mod / CONTROL, "status"))
                    self.assertEqual(state["paused"], was_paused)
                    self.assertEqual(state["state"], "paused" if was_paused else "stopped")
                    if was_paused:
                        self.assertEqual((self.home / "cleanup").read_text(), "all\n")
                    else:
                        self.assertFalse((self.home / "cleanup").exists())

    def test_empty_journal_recovery(self):
        stage = self.home / ".hnc-sync-v1"
        # 中断在删除 owner 前、后均可重复恢复，只允许移除私有空目录。
        for owner in (True, False):
            with self.subTest(owner=owner):
                stage.mkdir(mode=0o700)
                if owner:
                    put(stage / "owner", "hnc-sync-v1\n")
                self.sync("recover")
                self.sync("recover")
                self.assertFalse(stage.exists())

    def test_cut_before_journal_owner(self):
        self.package(self.mod)
        self.previous()
        before = self.managed()
        for name, owner in ((".hnc-sync-v1", "owner"), (".rollback-runtime", "owner"),
                            (".prev.tmp", ".hnc-snapshot")):
            for zero in (True, False):
                with self.subTest(stage=name, empty_owner=zero):
                    path = self.home / name
                    if path.exists():
                        shutil.rmtree(path)
                    path.mkdir(mode=0o700)
                    if zero:
                        put(path / owner, "")
                    def invoke(want):
                        if name == ".hnc-sync-v1":
                            self.sync("recover", want)
                        else:
                            self.call(self.mod / "bin/hnc_rollback.sh", "snapshot", self.mod, self.home, want=want)
                    put(path / ".unrelated", "keep")
                    invoke(74)
                    self.assertEqual((path / ".unrelated").read_text(), "keep")
                    self.assertEqual((path / owner).exists(), zero)
                    (path / ".unrelated").unlink()
                    invoke(0)
                    self.assertFalse(path.exists())
                    self.assertEqual((self.home / "data/runtime_version").read_text(), "6049301\n")
                    self.assertEqual((self.home / "data/rules.json").read_bytes(), before[Path("data/rules.json")])

    def test_keep_unknown_journal(self):
        stage = self.home / ".hnc-sync-v1"
        stage.mkdir(mode=0o700)
        put(stage / ".other", "external")
        self.sync("recover", 74)
        self.assertEqual((stage / ".other").read_text(), "external")
        (stage / ".other").unlink()
        stage.chmod(0o755)
        self.sync("recover", 74)
        self.assertTrue(stage.is_dir())
        stage.rmdir()
        stage.symlink_to(self.home / "etc")
        self.sync("recover", 74)
        self.assertTrue(stage.is_symlink())

    def test_entity_publish_and_retry(self):
        entity = "entity_db.json"
        target = self.home / "etc" / entity
        self.env.update(HNC=str(self.home))
        mod = self.mod / "data" / entity
        valid = (ROOT / "data" / entity).read_bytes()
        old = b'{"version":"old","entities":{"example.test":{"type":"cdn"}}}\n'
        partial = b"".join(valid.splitlines(keepends=True)[:4])
        self.assertIn(b'"version"', partial)
        put(mod, valid)
        script = (ROOT / "service.sh").read_text()
        start = script.index('        DPID_ENTITY=')
        end = script.index('        DPID_JA4=', start)
        fragment = 'log() { echo "$*"; }\n' + script[start:end]
        put(self.shims / "cp", """#!/bin/sh
if [ "$2" = "$MODDIR/data/entity_db.json" ]; then
    case "$FAULT" in
        copy) exit 1 ;;
        short) head -n 4 "$2" > "$3"; exit 0 ;;
    esac
fi
exec /bin/cp "$@"
""", 0o755)
        put(self.shims / "mv", """#!/bin/sh
case "$FAULT" in
    rename_error) exit 1 ;;
    rename_skipped) exit 0 ;;
esac
exec /bin/mv "$@"
""", 0o755)
        version_only = json.dumps({"version": json.loads(valid)["version"]}).encode()
        for original in (None, old, partial, version_only):
            for failure in ("copy", "short", "bad_source", "rename_error", "rename_skipped"):
                with self.subTest(had_old=original is not None, failure=failure):
                    target.unlink(missing_ok=True)
                    for backup in target.parent.glob("entity_db.json.bak-*"):
                        backup.unlink()
                    if original is not None:
                        put(target, original)
                    put(mod, valid if failure != "bad_source" else partial)
                    out = self.call("-c", fragment, FAULT=failure)
                    self.assertIn("WARN", out)
                    self.assertNotIn("installed default", out)
                    self.assertNotIn("upgraded entity_db", out)
                    self.assertEqual(target.read_bytes() if target.exists() else None, original)
                    self.assertFalse(list(target.parent.glob("entity_db.json.tmp.*")))
                    self.assertFalse(list(target.parent.glob("entity_db.json.bak-*")))
                    put(mod, valid)
                    out = self.call("-c", fragment)
                    self.assertNotIn("WARN", out)
                    self.assertEqual(target.read_bytes(), valid)
                    if original is not None:
                        self.assertIn(original, [p.read_bytes() for p in target.parent.glob("entity_db.json.bak-*")])
                    identity = target.stat().st_ino
                    self.call("-c", fragment)
                    self.assertEqual(identity, target.stat().st_ino)
        target.unlink()
        for wrong in ('{"version":null,"entities":{}}', '{"version":"","entities":{}}',
                      '{"version":"1","entities":[]}', '{"version":"1"}'):
            put(mod, wrong)
            self.assertIn("WARN", self.call("-c", fragment))
            self.assertFalse(target.exists())
        put(mod, valid)
        custom = dict(json.loads(valid), extra="user")
        put(target, json.dumps(custom))
        self.call("-c", fragment)
        self.assertEqual(json.loads(target.read_bytes()), custom)

    def package(self, root, abi="arm64-v8a", vc="6049302", manifest=True):
        for name in (SYNC, CONTROL, "bin/hnc_arch.sh", "bin/hnc_manifest.sh", "bin/hnc_rollback.sh",
                     "customize.sh"):
            put(root / name, (ROOT / name).read_bytes())
        put(root / "module.prop", f"id=hotspot_net_ctl\nversionCode={vc}\n")
        put(root / "bin/hnc_pkg_abi", abi + "\n")
        for name in ("hnc_watchdog", "hnc_dpid", "hnc_launcher", "fork_probe", "hotspotd", "hnc_ipc",
                     "mdns_resolve", "hnc_tc_ingress", "hnc_clsact_ctl", "hnc_applabel.dex", "hnc_clsact.o"):
            put(root / "bin" / name, f"{abi} {name} {vc}\n")
        put(root / HTTPD, f"#!/bin/sh\n# {vc}\nexit 127\n", 0o755)
        put(root / "webroot/index.html",
            f'<html><body>page {vc}\n<script src="js/core.js"></script>\n'
            '<script src="js/main.js"></script>\n</body>\n</html>\n')
        put(root / "webroot/js/core.js", f"script {vc}")
        put(root / "webroot/js/main.js", f"main {vc}")
        put(root / "webroot/css/page.css", f"page {vc}")
        if not manifest:
            # 模拟早于清单协议的脚本，不能让新版脚本和缺失的清单冒充旧包。
            put(root / SYNC, "#!/bin/sh\nexit 127\n")
            (root / "bin/hnc_runtime.manifest").unlink(missing_ok=True)
            (root / "bin/hnc_manifest.sh").unlink(missing_ok=True)
        if manifest:
            subprocess.run(["python3", ROOT / "tools/runtime_manifest.py", root], check=True, env=self.env, timeout=10)
        self.env["HNC_ABI_OVERRIDE"] = abi

    def previous(self, abi="arm64-v8a", manifest=False):
        self.package(self.home, abi, "6049301", manifest=manifest)
        put(self.home / "data/runtime_version", "6049301\n")
        put(self.home / "data/rules.json", '{"devices":{},"version":1}\n')

    def managed(self):
        return {path.relative_to(self.home): path.read_bytes() for part in ("bin", "webroot", "data", "daemon")
                for path in (self.home / part).rglob("*") if path.is_file()} | {
                    Path("module.prop"): (self.home / "module.prop").read_bytes()}

    def test_manifest_zip_round_trip(self):
        tool = ROOT / "tools/runtime_manifest.py"
        manifest = "bin/hnc_runtime.manifest"
        archive = self.tmp / "package.zip"
        for abi in ("arm64-v8a", "armeabi-v7a"):
            self.package(self.mod, abi)
            for fault in ("missing", "stale", "complete"):
                with self.subTest(abi=abi, fault=fault):
                    with ZipFile(archive, "w") as z:
                        for path in self.mod.rglob("*"):
                            name = path.relative_to(self.mod).as_posix()
                            if not path.is_file() or (name == manifest and fault != "stale"):
                                continue
                            if name == "bin/hnc_dpid" and fault == "missing":
                                continue
                            if name == "bin/hnc_dpid" and fault == "stale":
                                z.writestr(name, b"short")
                            else:
                                z.write(path, name)
                    check = ["--check"] if fault == "stale" else []
                    result = subprocess.run(["python3", tool, *check, archive], env=self.env,
                                            capture_output=True, timeout=10)
                    if fault != "complete":
                        self.assertNotEqual(result.returncode, 0)
                        continue
                    result.check_returncode()
                    subprocess.run(["python3", tool, "--check", archive], check=True, env=self.env, timeout=10)
                    with ZipFile(archive) as z:
                        self.assertEqual(z.read(manifest), (self.mod / manifest).read_bytes())

    def test_manifest_blocks_partial_install_and_retry(self):
        for abi in ("arm64-v8a", "armeabi-v7a"):
            self.package(self.mod, abi)
            self.previous(abi)
            before = self.managed()
            for name, kind in (("bin/hnc_dpid", "missing"), ("bin/hnc_dpid", "empty"),
                               ("bin/hnc_dpid", "short"), ("bin/hnc_dpid", "same_size"),
                               ("webroot/js/core.js", "missing"), ("webroot/js/core.js", "short"),
                               ("bin/hnc_pkg_abi", "missing"), ("bin/hnc_pkg_abi", "same_size"),
                               ("bin/hnc_manifest.sh", "missing"), ("bin/hnc_runtime.manifest", "short"),
                               ("bin/hnc_runtime.manifest", "missing"), ("bin/hnc_watchdog", "empty"),
                               ("module.prop", "missing"), ("module.prop", "same_size")):
                with self.subTest(abi=abi, name=name, kind=kind):
                    path = self.mod / name
                    raw = path.read_bytes()
                    if kind == "missing":
                        path.unlink()
                    else:
                        put(path, {"empty": b"", "short": raw[:1], "same_size": b"X" * len(raw)}[kind])
                    try:
                        self.call(self.mod / "customize.sh", want=1)
                        self.call(self.mod / "bin/hnc_rollback.sh", "snapshot", self.mod, self.home, want=74)
                        self.sync("sync", 74)
                        self.assertEqual(before, self.managed())
                        self.assertFalse((self.home / ".hnc-sync-v1").exists())
                    finally:
                        put(path, raw)
            self.call(self.mod / "customize.sh")
            self.sync("sync")
            for path in ("bin/hnc_watchdog", "bin/hnc_dpid", "webroot/js/core.js", HTTPD, "module.prop"):
                self.assertEqual((self.home / path).read_bytes(), (self.mod / path).read_bytes())
            self.assertEqual((self.home / "data/runtime_version").read_text(), "6049302\n")
            self.assertEqual(before[Path("data/rules.json")], (self.home / "data/rules.json").read_bytes())

    def test_commit_rechecks_published_digest(self):
        self.package(self.mod)
        self.previous()
        before = self.managed()
        # 在替换文件后同时改变来源和目标。单纯 cmp 两者会漏报。
        put(self.shims / "mv", """#!/bin/sh
/bin/mv "$@" || exit 1
if [ "$3" = "$HNC_DIR/webroot/js/core.js" ] && [ ! -f "$HOME/damaged" ]; then
    echo corrupt > "$3"
    echo corrupt > "$MODDIR/webroot/js/core.js"
    touch "$HOME/damaged"
fi
""", 0o755)
        self.sync("sync", 74)
        self.assertTrue((self.tmp / "damaged").exists())
        self.assertEqual(before, self.managed())
        self.assertFalse((self.home / ".hnc-sync-v1").exists())

    def test_clean_commit_after_interrupted_rmdir(self):
        self.package(self.mod)
        self.previous()
        put(self.shims / "rmdir", """#!/bin/sh
[ "$1" != "$HNC_DIR/.hnc-sync-v1" ] || exit 1
exec /bin/rmdir "$@"
""", 0o755)
        self.sync("sync", 74)
        stage = self.home / ".hnc-sync-v1"
        self.assertEqual(list(stage.iterdir()), [])
        self.assertEqual((self.home / "data/runtime_version").read_text(), "6049302\n")
        after = self.managed()
        (self.shims / "rmdir").unlink()
        self.sync("recover")
        self.sync("recover")
        self.sync("sync")
        self.assertEqual(after, self.managed())

    def rollback_snapshot(self, abi="arm64-v8a", manifest=True, vc="6049301"):
        prev = self.home / ".prev"
        if prev.exists():
            shutil.rmtree(prev)
        self.package(prev, abi, vc, manifest=manifest)
        (prev / "customize.sh").unlink()
        put(prev / ".hnc-snapshot", "hnc-snapshot-v1\n")
        put(prev / "version", vc + "\n")
        return prev

    def test_rollback_checks_staged_release_before_switch(self):
        data = self.home / "data"
        put(data / "rules.json", '{"devices":{}}\n')
        stub = self.tmp / "offline"
        put(stub, "pidfile_pid_matches() { return 1; }\nrb_port_listening() { return 1; }\n")
        # 复制命令报成功仍可能只留下文件头，最终以实际进入回退的目录为准。
        put(self.shims / "cp", """#!/bin/sh
/bin/cp "$@" || exit 1
if [ "$FAULT" = copy ] && [ "$3" = "$HNC_DIR/.rollback-runtime/new/bin" ]; then
    echo partial > "$3/hnc_dpid"
fi
""", 0o755)
        for fault in ("damaged", "copy", "missing_manifest", "missing_both", "missing_all", "wrong_code",
                      "wrong_abi", "legacy_abi", "legacy_missing", "legacy_no_prop", "legacy_no_abi",
                      "legacy_early_ok", "legacy_ok", "ok"):
            with self.subTest(fault=fault):
                self.package(self.home)
                for name in ("rollback.pinned", "rollback.json"):
                    (data / name).unlink(missing_ok=True)
                put(data / "runtime_version", "6049302\n")
                vc = "5320001" if fault == "legacy_early_ok" else "6049301"
                prev = self.rollback_snapshot("armeabi-v7a" if fault.endswith("_abi") else "arm64-v8a",
                                              manifest=not fault.startswith("legacy_"), vc=vc)
                if fault == "damaged":
                    put(prev / "bin/hnc_dpid", "x")
                elif fault in ("missing_manifest", "missing_both", "missing_all"):
                    (prev / "bin/hnc_runtime.manifest").unlink()
                    if fault != "missing_manifest":
                        (prev / "bin/hnc_manifest.sh").unlink()
                    if fault == "missing_all":
                        (prev / SYNC).unlink()
                elif fault == "legacy_early_ok":
                    (prev / SYNC).unlink()
                elif fault == "legacy_missing":
                    (prev / "bin/hnc_dpid").unlink()
                elif fault == "legacy_no_prop":
                    (prev / "module.prop").unlink()
                elif fault == "legacy_no_abi":
                    (prev / "bin/hnc_pkg_abi").unlink()
                elif fault == "wrong_code":
                    put(prev / "version", "6049201\n")
                put(data / "rollback.observing", "1\n")
                put(data / "rollback.failstreak", "5\n")
                before = self.managed()
                self.call(self.home / "bin/hnc_rollback.sh", "observe", self.home,
                          HNC_RB_NOW_OVERRIDE="20", HNC_RB_STUB=str(stub), FAULT=fault,
                          HNC_ABI_OVERRIDE="arm64-v8a", want=9 if fault.endswith("ok") else 1)
                self.assertFalse((self.home / ".rollback-runtime").exists())
                if fault.endswith("ok"):
                    self.assertEqual((data / "rollback.pinned").read_text(), "6049302\n")
                    self.assertEqual((data / "runtime_version").read_text(), vc + "\n")
                    self.assertEqual(json.loads((data / "rollback.json").read_bytes())["action"], "rolled_back")
                    self.assertEqual((self.home / "bin/hnc_dpid").read_bytes(), (prev / "bin/hnc_dpid").read_bytes())
                else:
                    for path, content in before.items():
                        if not path.name.startswith("rollback."):
                            self.assertEqual((self.home / path).read_bytes(), content, path)
                    self.assertFalse((data / "rollback.pinned").exists())
                    self.assertFalse((data / "rollback.json").exists())

    def prepare_deferred_upgrade(self):
        self.package(self.mod)
        self.previous(manifest=True)
        data = self.home / "data"
        rollback = self.mod / "bin/hnc_rollback.sh"
        stub = self.tmp / "offline"
        put(stub, "pidfile_pid_matches() { return 1; }\nrb_port_listening() { return 1; }\n")
        self.env.update(HNC_RB_STUB=str(stub), HNC_RB_NOW_OVERRIDE="20")
        self.call(rollback, "snapshot", self.mod, self.home)
        return data, rollback

    def test_interrupted_release_rechecks_manifest(self):
        data, rollback = self.prepare_deferred_upgrade()
        self.sync("sync")
        # 配置已经提交，版本和钉住标记尚未发布。重启前运行文件又发生损坏。
        put(self.shims / "mv", """#!/bin/sh
[ "$3" != "$HNC_DIR/data/rollback.pinned" ] || exit 1
exec /bin/mv "$@"
""", 0o755)
        put(data / "rollback.failstreak", "5\n")
        self.call(rollback, "observe", self.home, want=1)
        (self.shims / "mv").unlink()
        program = self.home / "bin/hnc_dpid"
        original = program.read_bytes()
        put(program, "partial")
        self.call(rollback, "snapshot", self.mod, self.home, want=74)
        self.assertTrue((self.home / ".rollback-runtime/committed").is_file())
        self.assertFalse((data / "rollback.json").exists())
        self.assertFalse((data / "rollback.pinned").exists())
        put(program, original, 0o755)
        self.call(rollback, "snapshot", self.mod, self.home, want=3)
        self.assertFalse((self.home / ".rollback-runtime").exists())
        self.assertEqual((data / "runtime_version").read_text(), "6049301\n")
        self.assertEqual((data / "rollback.pinned").read_text(), "6049302\n")
        self.assertEqual(json.loads((data / "rollback.json").read_bytes())["action"], "rolled_back")

    def test_failure_window_waits_for_publication(self):
        data, rollback = self.prepare_deferred_upgrade()
        # 模拟制作快照后、提交运行版本前进程退出。此时不能把旧版判成升级失败。
        for _ in range(6):
            self.call(rollback, "observe", self.home)
        self.assertFalse((data / "rollback.pinned").exists())
        self.assertFalse((data / "rollback.json").exists())
        self.assertEqual((data / "rollback.failstreak").read_text(), "0\n")
        self.assertEqual((data / "runtime_version").read_text(), "6049301\n")
        self.sync("sync")
        self.call(rollback, "observe", self.home)
        self.assertEqual((data / "rollback.failstreak").read_text(), "1\n")
        put(data / "rollback.failstreak", "5\n")
        self.call(rollback, "observe", self.home, want=9)
        self.assertEqual((data / "rollback.pinned").read_text(), "6049302\n")
        self.assertEqual((data / "runtime_version").read_text(), "6049301\n")

    def test_damaged_runtime_does_not_replace_previous_snapshot(self):
        self.package(self.mod)
        self.package(self.home, vc="6040001")
        put(self.home / "data/runtime_version", "6040001\n")
        put(self.home / "data/rules.json", '{"devices":{}}\n')
        prev = self.rollback_snapshot(vc="6030001")
        inode = prev.stat().st_ino
        put(self.home / "bin/hnc_dpid", "short")
        self.call(self.mod / "bin/hnc_rollback.sh", "snapshot", self.mod, self.home)
        self.assertEqual(prev.stat().st_ino, inode)
        self.assertFalse((self.home / ".prev.tmp").exists())
        self.assertFalse((self.home / "data/rollback.observing").exists())

    def test_pinned_repair_checks_abi(self):
        self.package(self.mod, "armeabi-v7a")
        for manifest in (False, True):
            with self.subTest(manifest=manifest):
                self.previous("armeabi-v7a", manifest)
                put(self.home / "data/rollback.pinned", "6049302\n")
                before = self.managed()
                self.rollback_snapshot("arm64-v8a", manifest)
                self.env["HNC_ABI_OVERRIDE"] = "armeabi-v7a"
                (self.home / HTTPD).unlink()
                self.sync("perms", 74)
                self.assertFalse((self.home / HTTPD).exists())
                self.assertEqual((self.home / "bin/hnc_pkg_abi").read_text(), "armeabi-v7a\n")
                self.rollback_snapshot("armeabi-v7a", manifest)
                self.sync("perms")
                self.assertEqual(self.managed(), before)

    def test_pinned_repair_recreates_parent(self):
        self.package(self.mod, "armeabi-v7a")
        for manifest in (False, True):
            with self.subTest(manifest=manifest):
                self.previous("armeabi-v7a", manifest)
                put(self.home / "data/rollback.pinned", "6049302\n")
                before = self.managed()
                prev = self.rollback_snapshot("armeabi-v7a", manifest)
                # 快照还可能含引导期间临时生成的工具和相对链接，不能作为安装包文件补回。
                put(prev / "bin/.hnc_mc", "applet")
                (prev / "bin/awk").symlink_to(".hnc_mc")
                for name in ("daemon/hnc_httpd", "webroot/js", "webroot", "bin", SYNC):
                    with self.subTest(missing=name):
                        self.previous("armeabi-v7a", manifest)
                        path = self.home / name
                        if path.is_dir():
                            shutil.rmtree(path)
                        else:
                            path.unlink()
                        self.sync("perms")
                        self.sync("perms")
                        self.assertEqual(self.managed(), before)

    def test_legacy_pin_rejects_truncated_index(self):
        self.package(self.mod)
        self.previous()
        prev = self.rollback_snapshot(manifest=False)
        put(self.home / "data/rollback.pinned", "6049302\n")
        active, saved = (root / "webroot/index.html" for root in (self.home, prev))
        original = active.read_text()
        short = original.split("<script")[0]
        put(saved, short)
        self.sync("perms")
        self.assertEqual(active.read_text(), original)
        put(active, short)
        self.sync("perms", 74)
        put(saved, original)
        self.sync("perms")
        self.assertEqual(active.read_text(), original)
        self.assertEqual((self.home / "data/rollback.pinned").read_text(), "6049302\n")
        self.assertEqual((self.home / "data/runtime_version").read_text(), "6049301\n")

    def test_legacy_pin_checks_each_page_dependency(self):
        self.package(self.mod)
        self.previous()
        prev = self.rollback_snapshot(manifest=False)
        put(self.home / "data/rollback.pinned", "6049302\n")
        webroot = ROOT / "webroot"
        index = (webroot / "index.html").read_text()
        assets = sorted(path.relative_to(ROOT) for path in webroot.rglob("*")
                        if path.suffix in (".js", ".css") and f'"{path.relative_to(webroot)}"' in index)
        device = Path("webroot/js/devices.js")
        self.assertIn(device, assets)
        for root in (self.home, prev):
            put(root / "webroot/index.html", index)
            for asset in assets:
                put(root / asset, f"old {asset}")
        for asset in assets:
            with self.subTest(asset=asset):
                active = self.home / asset
                active.unlink()
                self.sync("perms")
                self.assertTrue(active.is_file())
                self.assertEqual(active.read_bytes(), (prev / asset).read_bytes())
        put(self.home / device, "new script")
        self.sync("perms")
        self.assertEqual((self.home / device).read_bytes(), (prev / device).read_bytes())
        (self.home / device).unlink()
        (prev / device).unlink()
        self.sync("perms", 74)
        self.assertFalse((self.home / device).exists())
        self.assertEqual((self.home / "data/rollback.pinned").read_text(), "6049302\n")
        self.assertEqual((self.home / "data/runtime_version").read_text(), "6049301\n")

    def test_pinned_repairs_only_from_matching_snapshot(self):
        self.package(self.mod)
        for has_manifest in (False, True):
            with self.subTest(has_manifest=has_manifest):
                self.previous(manifest=has_manifest)
                prev = self.home / ".prev"
                if prev.is_dir():
                    shutil.rmtree(prev)
                for name in ("bin", "daemon", "webroot"):
                    shutil.copytree(self.home / name, prev / name)
                shutil.copy2(self.home / "module.prop", prev / "module.prop")
                put(prev / ".hnc-snapshot", "hnc-snapshot-v1\n")
                put(prev / "version", "6049301\n")
                put(self.home / "data/rollback.pinned", "6049302\n")
                wanted = self.managed()
                original = self.home / HTTPD
                ino = original.stat().st_ino
                original.chmod(0o644)
                self.sync("perms")
                self.assertEqual(ino, original.stat().st_ino)
                self.assertTrue(original.stat().st_mode & 0o111)
                for name in (HTTPD, "bin/hnc_watchdog", "webroot/js/core.js", "module.prop"):
                    (self.home / name).unlink()
                    for _ in range(2):
                        self.call(self.mod / "bin/hnc_rollback.sh", "snapshot", self.mod, self.home, want=3)
                        self.sync("perms")
                        self.assertEqual(self.managed(), wanted)
                original.unlink()
                put(prev / "version", "6049300\n")
                self.sync("perms", 74)
                self.assertFalse(original.exists())
                put(prev / "version", "6049301\n")
                held = (prev / HTTPD).read_bytes()
                if has_manifest:
                    # 新版快照丢失清单时不能按旧版裸目录重试。
                    manifest = "bin/hnc_runtime.manifest"
                    saved = (prev / manifest).read_bytes()
                    (prev / manifest).unlink()
                    (self.home / manifest).unlink()
                    self.sync("perms", 74)
                    self.assertFalse(original.exists())
                    for folder in (prev, self.home):
                        put(folder / manifest, (self.mod / manifest).read_bytes())
                    self.sync("perms", 74)
                    self.assertFalse(original.exists())
                    put(prev / manifest, saved)
                    put(self.home / manifest, saved)
                    put(prev / HTTPD, b"X" * len(held))
                    self.sync("perms", 74)
                    self.assertFalse(original.exists())
                (prev / HTTPD).unlink()
                self.sync("perms", 74)
                self.assertFalse(original.exists())
                put(prev / HTTPD, held)
                self.sync("perms")
                self.assertEqual(self.managed(), wanted)


if __name__ == "__main__":
    unittest.main()
