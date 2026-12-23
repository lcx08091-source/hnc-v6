# SPDX-License-Identifier: GPL-3.0-only
"""Linux host only. Real processes, pipes, journal and lifecycle, synthetic radio.
Requires Python 3.9+ and Linux pidfds. Never build or execute the Android bundle.
"""
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import subprocess as sp
import sys
import tempfile
import time

MODULE = Path(__file__).resolve().parents[2] / "daemon/hnc_httpd"
TOKEN = "deadc0de" * 8
ORIGINAL = (528385, 528386)  # LTE, NR and a distinct additional bit on each card

# The fixture does not use controller.temporary() or the controller's mapping
# logic to decide what changed. Publish a barrier AFTER applying the change and
# BEFORE acknowledging it. Both kill cases therefore exercise a lost ACK.
PHONE = r"""
func fixture() pair {
    b, err := os.ReadFile("cards")
    p, ok := parsePair(string(b))
    if err != nil || !ok { panic("invalid synthetic cards") }
    return p
}

func phoneCall(ctx context.Context, dex, op, input string) string {
    if b, err := os.ReadFile(dex); err != nil || fmt.Sprintf("%x", sha256.Sum256(b)) != trustedDEX {
        return "REFUSED"
    }
    p := fixture()
    if op == "read" { return p.line() }
    log, err := os.OpenFile("events", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
    if err != nil { panic("fixture trace failed") }
    fmt.Fprintln(log, op, os.Getpid())
    log.Close()
    if op == "verify" { return p.line() }
    if ctx.Err() != nil || absent(rootDir+"/pending") { return "REFUSED" }
    original, ok := parsePair(strings.TrimSuffix(input, "\n"))
    if !ok || !original.ready() { return "REFUSED" }
    target := original
    target.mask[original.active-1] &^= 524288
    switch {
    case op == "drop" && p == original:
        p = target
    case op == "back" && p == target:
        p = original
    default:
        return "REFUSED"
    }
    if os.WriteFile("cards", []byte(p.line()), 0600) != nil { panic("fixture write failed") }
    if op == "drop" {
        if os.WriteFile("dropped", nil, 0600) != nil { panic("barrier failed") }
        for absent("ack") {
            if ctx.Err() != nil { return "UNCERTAIN" }
            time.Sleep(time.Millisecond*10)
        }
    }
    return "ACCEPTED"
}

func technologies(context.Context) [2]string {
    v := [2]string{"nr", "nr"}
    for i, mask := range fixture().mask {
        if mask & 524288 == 0 { v[i] = "lte" }
    }
    return v
}

func measure(context.Context) (qmibands.MappingSample, bool) {
    return qmibands.SyntheticMapping(fixture().mask), true
}
"""

# Only the fake source produces observations. SamePolicy and InferPrimarySlot
# remain production functions. Client order is deliberately reversed.
SAMPLE = r"""
func SyntheticMapping(m [2]int) MappingSample {
    s := MappingSample{lte: []int{1}, nr: []int{1}}
    for i, mask := range m {
        c := 1-i
        s.policy[c].LTE[0], s.policy[c].SA[0], s.policy[c].NSA[0] = 1, 1, 1
        s.Clients[c] = MappingRAT{Mode: "lte_nr", Service: "nr"}
        s.policy[c].Mode[0] = 0x50
        if mask & 524288 == 0 {
            s.Clients[c] = MappingRAT{Mode: "lte", Service: "lte"}
            s.policy[c].Mode[0] = 0x10
        }
    }
    return s
}
"""


def replace_one(src, old, new):
    if src.count(old) != 1:
        raise RuntimeError("update the host overlay for the current Android source")
    return src.replace(old, new)


def build(box):
    cmd = MODULE / "cmd/radiotrial"
    replacements = {}

    def overlay(path, data):
        out = box / path.name
        out.write_text(data)
        replacements[str(path)] = str(out)

    main = cmd / "main.go"
    body = replace_one(main.read_text(), "/data/local/hnc/data/radio_trial.pending", "module.pending")
    overlay(main, replace_one(body, 'runtime.GOOS != "android" || runtime.GOARCH != "arm64" || os.Geteuid() != 0',
                             'runtime.GOOS != "linux"'))
    journal = cmd / "journal.go"
    overlay(journal, replace_one(journal.read_text(), "/data/adb/hnc-gt7-v51", "store"))
    android = cmd / "android.go"
    prefix, sep, _ = android.read_text().partition("func phoneCall(")
    if not sep:
        raise RuntimeError("missing phone adapter")
    overlay(android, replace_one(prefix, '"os/exec"', "") + PHONE)
    mapping = MODULE / "internal/qmibands/mapping_sample.go"
    overlay(mapping, mapping.read_text() + SAMPLE)
    manifest = box / "overlay.json"
    manifest.write_text(json.dumps({"Replace": replacements}))
    dex = b"inert process-test sentinel"
    (box / "lab.dex").write_bytes(dex)
    exe = box / "reader"
    env = dict(os.environ, CGO_ENABLED="0", GOOS="linux", GOPROXY="off")
    env.pop("GOARCH", None)
    sp.run(["go", "build", "-mod=readonly", "-buildvcs=false", "-overlay", manifest,
            "-tags", "hnc_trial_lab", "-ldflags", "-X main.trustedDEX=" + sha256(dex).hexdigest(),
            "-o", exe, "./cmd/radiotrial"], cwd=MODULE, env=env, check=True, timeout=120)
    return exe


def wait_for(predicate, seconds=15):
    until = time.monotonic() + seconds
    while not predicate():
        if time.monotonic() > until:
            raise TimeoutError("process did not reach expected lifecycle state")
        time.sleep(0.02)


def check_private(data, box):
    for value in (TOKEN, "R65 ", "528385", "528386", "4097", "4098", "inert process-test", str(box)):
        assert value.encode() not in data, "fixture data exposed"


def run_case(exe, mode, slot):
    directory = exe.parent / mode
    directory.mkdir()
    cards, store = directory / "cards", directory / "store"
    pending = store / "pending"
    trace = directory / "events"

    def frame(masks):
        return f"R65 {TOKEN} {masks[0]} {masks[1]} {slot} {slot} UP"

    original = frame(ORIGINAL)
    changed = list(ORIGINAL)
    changed[slot - 1] -= 524288
    cards.write_text(original)
    started = time.monotonic()
    proc = sp.Popen([exe, "trial"], cwd=directory, env={}, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE)
    child_fd = None
    try:
        proc.stdin.write(f"4{slot}\n".encode())
        proc.stdin.flush()
        wait_for(lambda: (directory / "dropped").exists() or proc.poll() is not None)
        assert proc.poll() is None, "trial stopped before drop"
        assert cards.read_text() == frame(changed), "wrong card or mask"
        assert pending.stat().st_mode & 0o7777 == 0o600
        assert (store / "trial65.dex").read_bytes() == (exe.parent / "lab.dex").read_bytes()
        op, worker = trace.read_text().split()
        worker = int(worker)
        assert op == "drop" and worker != proc.pid
        child_fd = os.pidfd_open(worker)
        assert os.getsid(worker) == worker and os.readlink(f"/proc/{worker}/exe") == str(exe)
        for pid in (proc.pid, worker):
            for field in ("cmdline", "environ"):
                data = Path(f"/proc/{pid}/{field}").read_bytes()
                if field == "cmdline":
                    argv0, _, data = data.partition(b"\0")
                    assert argv0 == bytes(exe)
                check_private(data, exe.parent)
        if mode == "kill-front":
            proc.kill()
        elif mode == "kill-worker":
            signal.pidfd_send_signal(child_fd, signal.SIGKILL)
        else:
            (directory / "ack").touch()
        out, err = proc.communicate(timeout=25)
        check_private(out + err, exe.parent)
        assert not err
        if mode == "kill-front":
            assert proc.returncode == -signal.SIGKILL
            # The worker is now our child. It must restore in its own session,
            # despite losing both its stdin controller and its output reader.
            def exited():
                pid, status = os.waitpid(worker, os.WNOHANG)
                if pid:
                    assert os.waitstatus_to_exitcode(status) == 3  # cancelled, cleanup complete
                return pid
            wait_for(exited)
        elif mode == "kill-worker":
            assert proc.returncode == 2 and "独立进程异常退出" in out.decode()
            assert "恢复记录已清除" in out.decode() and "本轮推测" not in out.decode()
        else:
            assert proc.returncode == 0 and "卡 2 对应高通主订阅，卡 1 对应副订阅" in out.decode()
            assert "恢复记录已清除" in out.decode()
        events = [line.split() for line in trace.read_text().splitlines()]
        assert [op for op, _ in events if op != "verify"] == ["drop", "back"]
        assert [op for op, _ in events][-2:] == ["verify", "verify"]
        assert events[1][0] == "verify"
        recovery = int(events[1][1])
        assert all(int(pid) == recovery for _, pid in events[1:])
        assert (recovery != worker) == (mode == "kill-worker")
        assert cards.read_text() == original and not list(store.iterdir())
        print(f"{mode}: slot {slot}, restored both masks, one rollback, clean journal ({time.monotonic()-started:.2f}s)")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if child_fd is not None:
            try:
                signal.pidfd_send_signal(child_fd, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.close(child_fd)
        # Reap any worker adopted during fixture failures, including failed
        # assertions before the normal killed-foreground wait.
        def all_reaped():
            try:
                os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return True
            return False
        wait_for(all_reaped, 40)


if __name__ == "__main__":
    if not __debug__ or sys.platform != "linux" or not hasattr(signal, "pidfd_send_signal"):
        raise SystemExit("use Linux with pidfds and non-optimized Python 3.9+")
    # Adopt and reap the detached worker in the killed-foreground test.
    if ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        raise RuntimeError("child subreaper unavailable")
    with tempfile.TemporaryDirectory(prefix="hnc-process-") as work:
        binary = build(Path(work).resolve())
        run_case(binary, "normal", 2)
        run_case(binary, "kill-front", 1)
        run_case(binary, "kill-worker", 2)
