"""在临时目录运行实际的测试入口，检查漏跑和失败能否阻断构建。"""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class TestShellRunner(unittest.TestCase):
    def test_file_counts_and_status(self):
        good = "test_start first\ntest_pass"
        failed = "test_start failed\ntest_fail expected"
        one = "FAIL: 1 failed, 0 passed, 1 total"
        mixed = "FAIL: 1 failed, 1 passed, 2 total"
        for scripts, code, summary in [
            ([], 2, "matches no test scripts"),
            (["true"], 0, "ALL PASS: 1/1"),
            (["false"], 1, one),
            (["exit 4"], 1, one),
            (["test_start aborted\nexit 9"], 1, one),
            (["test_start unfinished\ntrue"], 1, one),
            (["test_start unfinished\n" + good], 1, mixed),
            (["set -e\nfalse\ntrue"], 1, one),
            (["test_start skip\ntest_skip"], 0, "ALL PASS: 0/1 (1 skipped)"),
            ([failed + "\nreturn 8"], 1, one),
            ([failed + "\nexit 0"], 1, one),
            (['. "$HNC_REPO_ROOT/test/lib.sh"\n' + failed + "\nexit 0"], 1, one),
            (["trap : EXIT\n" + failed + "\nexit 0"], 1, one),
            (["trap : EXIT\n" + failed + "\ntest_start next\ntest_fail second\nexit 0", failed], 1,
             "Failed tests:\n  - failed: expected\n  - next: second\n  - failed: expected"),
            (["trap : EXIT\ntest_start unfinished\nexit 0"], 1, one),
            (["trap : EXIT\n" + good + "\nexit 0"], 0, "ALL PASS: 1/1"),
            (["trap : EXIT\ntest_start skip\ntest_skip\nexit 0"], 0, "ALL PASS: 0/1 (1 skipped)"),
            (["trap : EXIT\n" + good + "\nexit 7"], 1, mixed),
            (["trap : EXIT\nexit 0"], 0, "ALL PASS: 1/1"),
            ([good + "\nexit 7"], 1, mixed),
            (["(\n" + failed + "\n)\n" + good], 1, mixed),
            ([failed + '\n. "$HNC_REPO_ROOT/test/lib.sh"\n' + good], 1, mixed),
            (["(test_start unfinished)\n" + good], 1, mixed),
            (["test_start parent\n(test_pass)"], 0, "ALL PASS: 1/1"),
            (["test_start parent\n(test_skip)"], 0, "ALL PASS: 0/1 (1 skipped)"),
            (["(test_start unfinished)\n" + good + "\ntest_pass"], 1, mixed),
            (["test_start unfinished\ntest_start next\n(test_pass)\ntest_skip"], 1, mixed),
            (['test_start outer\necho parent > "$HNC_TEST_DIR/fixture"\n'
              '(test_start inner; test_pass)\n'
              'assert_eq parent "$(cat "$HNC_TEST_DIR/fixture")" && test_pass'], 0, "ALL PASS: 2/2"),
            (["(test_start sample; test_skip)\n" + good], 0, "ALL PASS: 1/2 (1 skipped)"),
            ([good + "\nreturn 7"], 1, mixed),
            ([good, "return 9"], 1, mixed),
        ]:
            with self.subTest(scripts=scripts), tempfile.TemporaryDirectory() as tmp:
                dest = Path(tmp)
                unit = dest / "test/unit"
                unit.mkdir(parents=True)
                (dest / "bin").mkdir()
                for rel in ("test/run_all.sh", "test/lib.sh", "module.prop"):
                    shutil.copyfile(ROOT / rel, dest / rel)
                for index, script in enumerate(scripts):
                    (unit / f"test_{index}.sh").write_text(script + "\n")
                result = subprocess.run(["sh", "./test/run_all.sh"], cwd=dest, timeout=10,
                                        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                self.assertEqual(result.returncode, code, result.stdout)
                self.assertIn(summary, result.stdout)

    def test_results_survive_cd_and_tmpdir_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            unit = dest / "test/unit"
            unit.mkdir(parents=True)
            (dest / "bin").mkdir()
            (dest / "scratch").mkdir()
            for rel in ("test/run_all.sh", "test/lib.sh", "module.prop"):
                shutil.copyfile(ROOT / rel, dest / rel)
            for failed in ('(cd test && test_start lost; test_fail expected)',
                           'test_start lost; test_fail expected; rm -f "${TMPDIR:?}"/*'):
                with self.subTest(failed=failed):
                    (unit / "test_one.sh").write_text(failed + "\ntest_start next; test_pass\n")
                    result = subprocess.run(["sh", "./test/run_all.sh"], cwd=dest, timeout=10,
                                            env=dict(os.environ, TMPDIR="scratch"),
                                            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertIn("FAIL: 1 failed, 1 passed, 2 total", result.stdout)
                    self.assertIn("Failed tests:\n  - lost: expected", result.stdout)

    def test_repository_with_spaces_and_glob_chars(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "HNC dev [1]"
            unit = dest / "test/unit"
            unit.mkdir(parents=True)
            (dest / "bin").mkdir()
            for rel in ("test/run_all.sh", "test/lib.sh", "module.prop"):
                shutil.copyfile(ROOT / rel, dest / rel)
            (unit / "test_one space.sh").write_text("echo first-fixture\n")
            (unit / "test_two.sh").write_text("echo second-fixture\n")
            for args, count in [([], 2), (["unit/test_one space"], 1)]:
                result = subprocess.run(["sh", "./test/run_all.sh", *args], cwd=dest, timeout=10,
                                        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertEqual(result.stdout.count("first-fixture"), 1)
                self.assertEqual(result.stdout.count("second-fixture"), count - 1)
                self.assertIn(f"ALL PASS: {count}/{count}", result.stdout)

            # 部分目录无法读取时 find 会同时提供路径和非零退出码。
            partial = 'find() { echo "$1/test_two.sh"; return 1; }; . "$0"'
            result = subprocess.run(["sh", "-c", partial, "./test/run_all.sh"], cwd=dest, timeout=10,
                                    text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertNotIn("ALL PASS", result.stdout)


class TestRuntimeCoverage(unittest.TestCase):
    def test_transaction_cases(self):
        if __package__:
            from . import test_rollback_config as rollback, test_uninstall as uninstall
        else:
            import test_rollback_config as rollback
            import test_uninstall as uninstall
        for module, groups, extras in [
            (rollback, [(rollback.ROLLBACK_CASES, 23), (rollback.SYNC_CASES, 16)],
             {"fixture_program", "fallback", "retire", "startup_source"}),
            (uninstall, [(uninstall.UNINSTALL_CASES, 49)], set()),
        ]:
            expected = set(extras)
            for names, minimum in groups:
                self.assertGreaterEqual(len(set(names)), minimum)
                expected.update(names)
            suite = unittest.TestLoader().loadTestsFromModule(module)
            found = [test.id().split(".")[-1] for group in suite for test in group]
            self.assertCountEqual(found, ["test_" + name.replace("-", "_") for name in expected])


class TestARMv7Gate(unittest.TestCase):
    def test_enumeration_and_products(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for sub in ("daemon/hnc_httpd", "src/dpid", "tools"):
                (root / sub).mkdir(parents=True)
            script = root / "tools/check_armv7_tests.sh"
            shutil.copyfile(ROOT / "tools" / script.name, script)
            cc = root / "toolchains/llvm/prebuilt/linux-x86_64/bin/armv7a-linux-androideabi28-clang"
            cc.parent.mkdir(parents=True)
            cc.symlink_to("/bin/true")
            # 枚举、编译和 ELF 检查分别模拟退出状态。只允许向临时目录输出。
            (root / "go").write_text("""#!/bin/bash
set -eu
case "$1" in
    vet) [[ $MODE != fail-vet ]] || exit 8 ;;
    list)
        [[ $GOOS/$GOARCH/$GOARM/$CGO_ENABLED == android/arm/7/1 && -x $CC && ${!#} == ./... ]]
        [[ $MODE != fail-list ]] || exit 9
        [[ $MODE != empty && $MODE/${PWD##*/} != empty-second/dpid ]] || exit 0
        echo "${PWD##*/}/one"
        [[ $MODE != partial && $MODE/${PWD##*/} != partial-second/dpid ]] || exit 9
        echo "${PWD##*/}/two" ;;
    test)
        [[ $GOOS/$GOARCH/$GOARM/$CGO_ENABLED == android/arm/7/1 && -x $CC ]]
        [[ $2 == -c && $3 == -o && $4 == "$TMPDIR"/* ]]
        echo "$5" >> "$TRACE"
        [[ $MODE != fail-test ]] || exit 10
        [[ $MODE == missing ]] || echo data > "$4"
        if [[ $MODE == extra ]]; then echo more > "$4.extra.test"; fi ;;
    *) exit 77 ;;
esac
""")
            (root / "file").write_text("""#!/bin/sh
if [ "$MODE" = wrong-arch ]; then echo 'ELF 64-bit LSB pie executable, ARM aarch64'
else echo 'ELF 32-bit LSB pie executable, ARM, EABI5'
fi
""")
            for name in ("go", "file"):
                (root / name).chmod(0o700)
            trace = root / "trace"
            for mode in ("ok", "fail-vet", "fail-list", "partial", "empty", "fail-test",
                         "missing", "extra", "wrong-arch", "partial-second", "empty-second"):
                with self.subTest(mode=mode):
                    trace.write_text("")
                    env = dict(os.environ, PATH=f"{root}:{os.environ['PATH']}", ANDROID_NDK=tmp,
                               TMPDIR=tmp, MODE=mode, TRACE=str(trace))
                    result = subprocess.run(["bash", script], cwd=root, env=env, timeout=10,
                                            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                    self.assertEqual(result.returncode == 0, mode == "ok", result.stdout)
                    if mode == "ok":
                        self.assertCountEqual(trace.read_text().splitlines(),
                                              ["hnc_httpd/one", "hnc_httpd/two", "dpid/one", "dpid/two"])
                    elif mode in ("partial-second", "empty-second"):
                        self.assertEqual(trace.read_text().splitlines(), ["hnc_httpd/one", "hnc_httpd/two"])
                    elif mode in ("fail-vet", "fail-list", "partial", "empty"):
                        self.assertEqual(trace.read_text(), "")


class TestContractCoverage(unittest.TestCase):
    def test_scripts_and_completed_rounds(self):
        from importlib.util import module_from_spec, spec_from_file_location
        spec = spec_from_file_location("run_contracts", ROOT / "test/js/run_contracts.py")
        runner = module_from_spec(spec)
        spec.loader.exec_module(runner)
        names = {f.name for f in (ROOT / "test/js").glob("*_contract.cjs") if f.name != "ui_contract.cjs"}
        self.assertGreaterEqual(len(names), 20)
        runner.check_contracts(names)
        with self.assertRaises(SystemExit):
            runner.check_contracts(names - {"alert_contract.cjs"})
        with tempfile.TemporaryDirectory() as tmp:
            receipt = Path(tmp) / "rounds"
            for value in ("", "TestWebUIStatsContract\n", "TestWebUIRadioContract\n"):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    receipt.write_text(value)
                    runner.check_results("radio_contract.cjs", receipt)
            receipt.write_text("TestWebUIRadioContract\n" * 2)
            runner.check_results("radio_contract.cjs", receipt)
