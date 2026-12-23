# SPDX-License-Identifier: GPL-3.0-only
"""Run python3 -B tools/radio-trial/test_java.py. JVM only, no Android device."""

import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "test/fixtures"))
from radio_policy630 import STUBS, TYPED, HELPER


def compile_trial(root):
    classes = {"android." + key: body for key, body in STUBS.items()}
    classes.update({"com.android.internal.telephony." + key: body
                    for key, body in TYPED.items()})
    classes["android.os.Process"] = """public class Process {
        public static int myUid() { return Integer.getInteger("uid", 0); }
    }"""
    classes["android.os.Build"] = classes["android.os.Build"].replace(
        "public class Build {", """public class Build {
            public static final String MODEL = System.getProperty("model", "RMX5010");""")
    tm = "android.telephony.TelephonyManager"
    classes[tm] = classes[tm].replace("public class TelephonyManager {", """public class TelephonyManager {
        public static final int DATA_CONNECTED = 2, DATA_DISCONNECTED = 0;""")
    phone = "com.android.internal.telephony.ITelephony"
    classes[phone] = classes[phone].rstrip()[:-1] + """
        public boolean setAllowedNetworkTypesForReason(int id, int reason, long mask) {
            System.err.print("W" + id + "/" + reason + "/" + mask);
            if (Boolean.getBoolean("throwSet")) throw new SecurityException("private");
            return !Boolean.getBoolean("refuse");
        }
        public int getDataStateForSubId(int id) throws Exception {
            if (id != Integer.getInteger("active", 14921)) throw new AssertionError();
            if (Boolean.getBoolean("failLink")) throw new SecurityException("private");
            if (Boolean.getBoolean("slowLink")) Thread.sleep(20000);
            return Integer.getInteger("link", 2);
        }
    }"""
    sources = [HELPER, HERE / "Trial.java"]
    for name, body in classes.items():
        package, _, cls = name.rpartition(".")
        path = root / (cls + ".java")
        path.write_text(f"package {package};\n{body}\n", encoding="utf-8")
        sources.append(path)
    subprocess.run(["javac", "-encoding", "UTF-8", "-d", root, *sources],
                   timeout=45, check=True)


def run(root):
    token = hashlib.sha256(b"14921/53428").hexdigest()
    saved = f"R65 {token} 528391 4103 1 1 UP"
    dropped = f"R65 {token} 4103 4103 1 1 UP"
    other = f"R65 {token} 4103 528391 2 2 UP"
    cases = 0

    def check(op, want, *properties, original=None, trace=""):
        nonlocal cases
        cases += 1
        args = ["java", "-cp", root, "-Dtyped=true", "-Dboth=true", "-DpublicPair=true",
                "-Dsub=-1", *("-D" + prop for prop in properties),
                "io.hnc.applabel.Trial", op]
        if original is None:
            original = saved + "\n" if op in ("drop", "back") else ""
        result = subprocess.run(args, input=original, capture_output=True, timeout=7,
                                encoding="utf-8")
        actual = result.returncode, result.stdout, result.stderr
        expected = (0 if want.startswith("R65 ") or want == "ACCEPTED" else 1,
                    want + "\n", trace)
        if actual != expected:
            raise AssertionError((op, properties, actual, expected))

    check("read", saved, "cold=true", trace="baba")
    check("read", dropped, "first=4103", trace="baba")
    check("read", saved.replace("UP", "DOWN"), "link=0", trace="baba")
    check("read", saved.replace("UP", "NA"), "link=4", trace="baba")
    check("verify", saved.replace("UP", "NA"), "failLink=true", trace="baba")
    check("verify", saved.replace("UP", "NA"), "slowLink=true", trace="baba")
    check("verify", saved.replace("1 1 UP", "0 0 NA"), "active=-1", trace="abab")
    check("verify", saved.replace("1 1 UP", "1 2 UP"), "fault=disagree", trace="baba")
    check("verify", saved.replace("1 1 UP", "0 0 NA"), "fault=newActive", "after=2", trace="baba")
    check("read", other, "active=53428", "first=4103", "peer=528391", trace="abab")
    check("read", saved, "publicPair=false", trace="baba")
    check("drop", "ACCEPTED", trace="babaW14921/0/4103")
    check("drop", "ACCEPTED", "active=53428", "first=4103", "peer=528391",
          original=other + "\n", trace="ababW53428/0/4103")
    check("back", "ACCEPTED", "active=53428", "first=4103", trace="babaW14921/0/528391")
    check("back", "ACCEPTED", "first=4103", original=other + "\n", trace="ababW53428/0/528391")
    check("back", "ACCEPTED", "first=4103", "peer=4102", "active=-1", "failLink=true",
          trace="babaW14921/0/528391")
    check("drop", "REFUSED", "refuse=true", trace="babaW14921/0/4103")
    check("back", "UNCERTAIN", "first=4103", "throwSet=true", trace="babaW14921/0/528391")
    for prop in ("link=0", "link=3", "failLink=true"):
        check("drop", "CHANGED", prop, trace="ba")
    for prop in ("fault=locked", "fault=keyguard", "fault=permission", "fault=locationOff"):
        check("back", "ACCEPTED", "first=4103", prop, trace="babaW14921/0/528391")
        check("drop", "LOCATION" if prop in ("fault=permission", "fault=locationOff")
              else "LOCKED", prop, "after=4", trace="baba")
    for op in ("drop", "back"):
        for bad in (saved, saved + "\n\n", saved + "\n0", "", saved.replace("1 1 UP", "1 2 UP") + "\n",
                    saved.replace("528391", "790535") + "\n", dropped + "\n",
                    saved.replace("UP", "NA") + "\n", saved.replace(token, "0" * 64) + "\n",
                    saved.replace("4103", "0") + "\n", saved.replace("4103", "7") + "\n",
                    "9" * 500 + "\n"):
            check(op, "CHANGED", original=bad)
        check(op, "MODEL", "model=OTHER")
        check(op, "MODEL", "sdk=35")
        check(op, "DENIED", "uid=2000")
        check(op, "DENIED", "fault=policyDenied", trace="b")
        check(op, "UNAVAILABLE", "fault=missing-phone")
        check(op, "CHANGED", "fault=peerChanged", "after=2", trace="ba")
        check(op, "CHANGED", "fault=firstEdit", "after=3", trace="baba")
        check(op, "CHANGED", "fault=wrongPhone")
        check(op, "CHANGED", "fault=duplicate")
        check(op, "CALL", "fault=call", "after=4", trace="baba")
        check(op, "LOCKED", "fault=booting")
        check(op, "LOCKED", "fault=background")
    check("drop", "CHANGED", "fault=disagree")
    check("drop", "CHANGED", "fault=newActive", "after=2", trace="ba")
    check("drop", "CHANGED", "peer=4102", trace="baba")
    check("drop", "CHANGED", "fault=peerEdit", "after=3", trace="bab")
    check("back", "CHANGED", trace="baba")
    check("back", "CHANGED", "first=4102", trace="baba")
    check("enable", "UNAVAILABLE")
    print(f"Trial JVM mock passed {cases} cases")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="hnc-trial-") as temp:
        compile_trial(Path(temp))
        run(Path(temp))
