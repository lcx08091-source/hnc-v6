# SPDX-License-Identifier: GPL-3.0-only
"""Host-only PTY + inert helpers. Optional argv[1] checks a built script without running it."""
import base64
import errno
import gzip
from hashlib import sha256
import os
from pathlib import Path
import pty
import subprocess as sp
import sys
import tempfile
import tty

HERE = Path(__file__).resolve().parent
SHELL = "/bin/sh"
PACK = [sys.executable, "-B", str(HERE / "pack.py")]
# All environment overrides live in fixtures. Never execute the ARM64 bundle.
FIXTURES = {
    "id": 'echo "${AS_UID:-0}"',
    "uname": 'echo "${CPU:-aarch64}"',
    "stat": 'echo "${OWNER:-0}:$(/usr/bin/stat -c %a "$3")"',
    "timeout": '[ "$1 $2 $3 $4" = "-k 1 3 getprop" ] || exit 70; shift 3; exec "$@"',
    "app_process": "exit 93",
    "getprop": '''
case "$1" in
    ro.product.model) echo "${MODEL-RMX5010}" ;;
    ro.build.version.sdk) echo "${API-36}" ;;
    ro.hardware) echo "${HW-qcom}" ;;
    ro.soc.manufacturer) echo "${MAKER-QTI}" ;;
    *) exit 92 ;;
esac
[ "$1" != "$FAIL_PROP" ]
''',
}
READER = b'''#!/bin/sh
set -e
echo "$@" >"$BOX/ran"
[ "$#" = 1 ] && [ -t 0 ] && [ -t 1 ] || exit 80
dir=${0%/*}
[ "$(/usr/bin/stat -c %a "$dir" "$0" "$dir/lab.dex" | tr '\\n' ' ')" = "700 500 400 " ]
read -r word
[ "$word" = "input-for-helper" ]
echo "stderr-sentinel" >&2
echo 'helper-ok'
if [ -n "$KILL_PARENT" ]; then kill -TERM "$PPID"; fi
exit "${FAKE_RC:-0}"
# '''

def run_pty(args, env):
    master, slave = pty.openpty()
    try:
        tty.setraw(slave)
        with sp.Popen(args, stdin=slave, stdout=slave, stderr=sp.PIPE, env=env) as proc:
            os.close(slave)
            slave = None
            try:
                os.write(master, b"input-for-helper\n")
                _, error = proc.communicate(timeout=10)
            except sp.TimeoutExpired:
                proc.kill()
                raise
            output = bytearray(error)
            while True:
                try:
                    data = os.read(master, 8192)
                except OSError as exc:
                    if exc.errno == errno.EIO:
                        break
                    raise
                if not data:
                    break
                output.extend(data)
            return proc.returncode, output.decode()
    finally:
        if slave is not None:
            os.close(slave)
        os.close(master)

def verify_bundle(file, work):
    data = file.read_bytes()
    def extract(tag):
        chunks = [line[4:] for line in data.splitlines() if line.startswith(b"#@" + tag + b" ")]
        return base64.b64decode(b"".join(chunks), validate=True)
    dex = extract(b"L")
    elf = gzip.decompress(extract(b"R"))
    assert dex.startswith(b"dex\n") and elf.startswith(b"\x7fELF\x02\x01") and elf[18:20] == b"\xb7\x00"
    assert sha256(dex).hexdigest().encode() in elf
    for name, payload in [("reader", elf), ("classes.dex", dex)]:
        (work / name).write_bytes(payload)
    sp.run([*PACK, work, work / "rebuilt"], check=True)
    assert (work / "rebuilt").read_bytes() == data
    assert Path(str(file)+".sha256").read_text().split() == [sha256(data).hexdigest(), file.name]
    print("V6.5 bundle, checksums and helper binding OK (static)")

def check_shell(box):
    private = box / "private"
    private.mkdir(mode=0o700)
    (private / "prior").write_text("untouched")
    bin_dir = box / "bin"
    bin_dir.mkdir()
    for name, body in FIXTURES.items():
        cmd = bin_dir / name
        cmd.write_text("#!/bin/sh\n" + body + "\n")
        cmd.chmod(0o700)
    dex = b"inert fixture"
    script = box / "fixture.sh"
    (box / "classes.dex").write_bytes(dex)
    (box / "reader").write_bytes(READER)
    assert sp.run([*PACK, box, script], capture_output=True).returncode != 0 and not script.exists()
    (box / "reader").write_bytes(READER + sha256(dex).hexdigest().encode() + b"\n")
    sp.run([*PACK, box, script], check=True)
    body = script.read_bytes()
    for before, after in [(b"/system/bin ", bytes(bin_dir)+b":/usr/bin:/bin "), (b"/data/adb", bytes(private))]:
        assert body.count(before) == 1
        body = body.replace(before, after)
    ran = box / "ran"

    def check(*args, expected=2, mode=None, term=True, text="", content=body, **kwargs):
        script.write_bytes(content)
        command = [SHELL, script, *args]
        env = dict(BOX=str(box), **kwargs)
        if term:
            rc, output = run_pty(command, env)
        else:
            result = sp.run(command, input="", capture_output=True, text=True, timeout=10, env=env)
            rc, output = result.returncode, result.stdout + result.stderr
        assert rc == expected and text in output, (args, kwargs, rc, output)
        assert not any(word in output for word in ["input-for-helper", "stderr-sentinel", str(box), "other-model"])
        if mode:
            assert ran.read_text().strip() == mode and "helper-ok" in output
            ran.unlink()
        else:
            assert not ran.exists()
        assert (private / "prior").read_text() == "untouched"
        scratch = list(private.glob("hnc-gt7-v65.*"))
        if expected >= 128:
            assert len(scratch) == 1
            assert sorted(p.name for p in scratch[0].iterdir()) == ["lab.dex", "labreader"]
            for f in scratch[0].iterdir():
                f.unlink()
            scratch[0].rmdir()
        else:
            assert not scratch

    check("--help", expected=0, term=False, AS_UID="2000", text="--restore")
    check("--unknown")
    check("--restore", "trial")
    check(term=False, text="终端")
    for key, value in [("AS_UID", "2000"), ("MODEL", "other-model"), ("API", "35"), ("HW", "mtk"),
                       ("MAKER", ""), ("CPU", "x86_64"), ("FAIL_PROP", "ro.hardware"), ("OWNER", "2000")]:
        check(**{key: value})
    private.chmod(0o770)
    check(text="权限不符")
    private.chmod(0o700)
    backup = private.rename(box / "elsewhere")
    private.symlink_to(backup)
    check(text="权限不符")
    private.unlink()
    backup.rename(private)
    for tag in [b"L", b"R"]:
        prefix = b"#@" + tag + b" "
        pos = body.index(prefix) + len(prefix)
        check(content=body[:pos]+b"A"+body[pos+1:], text="未启动")
    check(expected=0, mode="trial", text="短暂断网")
    check("--restore", expected=0, mode="restore", MAKER="Qualcomm Technologies, Inc.", text="仅核对和恢复")
    check(expected=7, mode="trial", FAKE_RC="7")
    check(expected=137, mode="trial", FAKE_RC="137", text="--restore")
    check(expected=130, mode="trial", KILL_PARENT="1", text="--restore")
    print("V6.5 host-only PTY, permissions, extraction, routing and cleanup OK")

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        check_shell(Path(tmp))
        if len(sys.argv) > 1:
            verify_bundle(Path(sys.argv[1]), Path(tmp))
