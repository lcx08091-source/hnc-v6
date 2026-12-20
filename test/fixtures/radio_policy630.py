"""Offline JVM contract for the API 33+ RadioPolicy helper.

Run with python3 -B test/fixtures/radio_policy630.py and a JDK. The doubles
expose no location, cellular identity, scan, network or settings write APIs.
"""
from pathlib import Path
import subprocess
import tempfile

from usb_helper630 import STUBS as BASE

HELPER = Path(__file__).resolve().parents[2] / "tools/applabel/RadioPolicy.java"
STUBS = {name: BASE[name] for name in ("os.Build", "os.Looper", "app.ActivityThread")}
STUBS.update({
    "content.Context": """public class Context {
        public <T> T getSystemService(Class<T> c) {
            if (c.getSimpleName().equals(System.getProperty("missing"))) return null;
            try { return c.getConstructor().newInstance(); }
            catch (Exception e) { throw new AssertionError(e); }
        }
        public static boolean fault(String name) {
            return name.equals(System.getProperty("fault"))
                && android.telephony.TelephonyManager.reads >= Integer.getInteger("after", 0);
        }
    }""",
    "os.UserManager": """import static android.content.Context.fault;
    public class UserManager {
        public boolean isSystemUser() { return !fault("profile"); }
        public boolean isUserForeground() { return !fault("background"); }
        public boolean isUserUnlocked() { return !fault("booting"); }
    }""",
    "app.KeyguardManager": """import static android.content.Context.fault;
    public class KeyguardManager {
        public boolean isDeviceLocked() { return fault("locked"); }
        public boolean isKeyguardLocked() { return fault("keyguard"); }
    }""",
    "telecom.TelecomManager": """import static android.content.Context.fault;
    public class TelecomManager {
        public boolean isInCall() {
            if (fault("security")) throw new SecurityException("private-call-state");
            if (fault("unavailable")) throw new IllegalStateException("private-call-state");
            return fault("call");
        }
    }""",
    "telephony.SubscriptionManager": """import static android.content.Context.fault;
    public class SubscriptionManager {
        static final int SUB = Integer.getInteger("sub", 14921);
        static final int SLOT = Integer.getInteger("slot", 1);
        public static int getActiveDataSubscriptionId() {
            if (TelephonyManager.boundOnce && fault("bindingSwitch")) return 17392;
            return fault("switch") ? 17392 : SUB;
        }
        public static int getSlotIndex(int sub) {
            if (sub != SUB) throw new AssertionError();
            return fault("remap") ? 1 - SLOT : SLOT;
        }
        public static int getSubscriptionId(int slot) {
            if (android.os.Build.VERSION.SDK_INT < 34 || slot != SLOT) throw new AssertionError();
            return fault("reverse") ? 17392 : SUB;
        }
        public int[] getSubscriptionIds(int slot) {
            if (android.os.Build.VERSION.SDK_INT != 33 || slot != SLOT) throw new AssertionError();
            if (fault("none")) return null;
            if (fault("empty")) return new int[0];
            if (fault("multiple")) return new int[] { SUB, 17392 };
            return new int[] { fault("reverse") ? 17392 : SUB };
        }
    }""",
    "telephony.TelephonyManager": """import static android.content.Context.fault;
    public class TelephonyManager {
        public static final int ALLOWED_NETWORK_TYPES_REASON_USER = 0;
        public static final int ALLOWED_NETWORK_TYPES_REASON_CARRIER = 2;
        public static final long NETWORK_TYPE_BITMASK_LTE = 4096L;
        public static final long NETWORK_TYPE_BITMASK_LTE_CA = 262144L;
        public static final long NETWORK_TYPE_BITMASK_NR = 524288L;
        public static int reads;
        static boolean boundOnce;
        private int bound;
        public TelephonyManager createForSubscriptionId(int id) {
            if (id != SubscriptionManager.SUB || id <= 0 || id == Integer.MAX_VALUE)
                throw new AssertionError();
            if (fault("nophone")) return null;
            TelephonyManager phone = new TelephonyManager();
            phone.bound = id;
            boundOnce = true;
            return phone;
        }
        public int getSubscriptionId() { return fault("wrong") ? 17392 : bound; }
        public long getSupportedRadioAccessFamily() { return read('R', "528384"); }
        public long getAllowedNetworkTypesForReason(int reason) {
            if (reason == 0) return read('U', "4096");
            if (reason == 2) return read('C', "524288");
            throw new AssertionError();
        }
        private long read(char column, String fallback) {
            if (bound != SubscriptionManager.SUB) throw new AssertionError();
            // Out-of-band trace from doubles only. Assert order and that
            // no further getters run once a guard has failed.
            System.err.write(column);
            System.err.flush();
            reads++;
            String value = System.getProperty(String.valueOf(column), fallback);
            switch (value) {
                case "denied": throw new SecurityException("private-sub-" + bound);
                case "unsupported": throw new UnsupportedOperationException("private-modem");
                case "missing": throw new NoSuchMethodError("private-service");
                case "failed": throw new IllegalStateException("private-sim");
                default: return Long.parseLong(value);
            }
        }
    }""",
})


def main():
    with tempfile.TemporaryDirectory(prefix="hnc-policy-jvm-") as out:
        root = Path(out)
        sources = [HELPER]
        for name, body in STUBS.items():
            package, _, cls = name.rpartition(".")
            path = root / (cls + ".java")
            path.write_text(f"package android.{package};\n{body}\n", encoding="utf-8")
            sources.append(path)
        subprocess.run(["javac", "-encoding", "UTF-8", "-d", root, *sources],
                       timeout=45, check=True)

        failures = []
        checks = 0

        def check(output, *properties, args=(), reads=""):
            nonlocal checks
            checks += 1
            command = ["java", "-cp", root, *("-D" + p for p in properties),
                       "io.hnc.applabel.RadioPolicy", *args]
            result = subprocess.run(command, capture_output=True, timeout=10)
            actual = result.returncode, result.stdout, result.stderr
            expected = (0 if output.startswith("HNC-POLICY-1 ") else 1,
                        (output + "\n").encode("utf-8"), reads.encode("ascii"))
            if actual != expected:
                failures.append((properties, args, expected, actual))

        def report(values, *properties, slot=1):
            check(f"HNC-POLICY-1 {slot + 1} {values}", f"slot={slot}", *properties, reads="RUC")

        for sdk in (33, 34, 36):
            for slot in (0, 1):
                report("LTE_NR LTE NR", f"sdk={sdk}", slot=slot)
        for sdk in (29, 30, 32):
            check("UNSUPPORTED", f"sdk={sdk}")
        check("UNSUPPORTED", args=("1",))
        check("UNSUPPORTED", args=("scan", "2"))
        for service in ("UserManager", "KeyguardManager", "TelecomManager", "TelephonyManager"):
            check("UNSUPPORTED", "missing=" + service)
        # Slot -> sub is static from API 34. Only the API 33 path needs a manager.
        check("UNSUPPORTED", "sdk=33", "missing=SubscriptionManager")
        report("LTE_NR LTE NR", "sdk=34", "missing=SubscriptionManager")
        check("CHANGED", "fault=bindingSwitch")
        for invalid in ("slot=-1", "slot=2", "sub=-1", "sub=0", "sub=2147483647", "fault=nophone"):
            check("CHANGED", invalid)

        for fault, status in (
            ("profile", "LOCKED"), ("background", "LOCKED"), ("booting", "LOCKED"),
            ("locked", "LOCKED"), ("keyguard", "LOCKED"), ("call", "CALL"),
            ("security", "DENIED"), ("unavailable", "UNCONFIRMED"),
            ("wrong", "CHANGED"), ("reverse", "CHANGED"),
        ):
            for after in (0, 3):
                check(status, "fault=" + fault, f"after={after}", reads="RUC"[:after])
        for fault in ("switch", "remap"):
            for after in (1, 2, 3):
                check("CHANGED", "fault=" + fault, f"after={after}", reads="RUC"[:after])
        for fault in ("none", "empty", "multiple", "reverse"):
            for after in (0, 3):
                check("CHANGED", "sdk=33", "fault=" + fault, f"after={after}", reads="RUC"[:after])
        check("CALL", "fault=call", "after=1", "R=denied", reads="R")
        check("LOCKED", "fault=background", "after=2", "U=failed", reads="RU")

        report("UNKNOWN UNKNOWN UNKNOWN", "R=0", "U=-1", "C=-2")
        report("UNKNOWN UNKNOWN UNKNOWN", "R=2147483647", "U=9223372036854775807",
               "C=-9223372036854775808")
        report("UNKNOWN UNKNOWN UNKNOWN", "R=1048576", f"U={(1 << 44) | 4096}",
               f"C={(1 << 36) | 524288}")
        # Some frameworks append NB_IOT_NTN to the USER/CARRIER mask.
        # It alone must not establish support or obscure an unknown bit.
        ntn, lte, nr = 1 << 20, 1 << 12, 1 << 19
        report("LTE_NR LTE NR", f"R={ntn | lte | nr}", f"U={ntn | lte}", f"C={ntn | nr}")
        report("LTE LTE_NR LTE_NR", "R=4096", f"U={ntn | lte | nr}", f"C={ntn | nr | (1 << 18)}")
        report("UNKNOWN UNKNOWN UNKNOWN", f"R={ntn | nr | (1 << 21)}", f"U={ntn}", f"C={lte | (1 << 21)}")
        report("LTE LTE_NR LTE", "R=262144", "U=786432", "C=266240")
        report("NR OTHER OTHER", "R=524289", "U=5", "C=65536")
        report("OTHER OTHER OTHER", "R=1", "U=1024", "C=32768")
        report("LTE_NR LTE NR", "file.encoding=UTF-16")
        report("DENIED DENIED DENIED", "R=denied", "U=denied", "C=denied")
        report("DENIED UNSUPPORTED UNKNOWN", "R=denied", "U=unsupported", "C=failed")
        report("UNSUPPORTED UNKNOWN DENIED", "R=missing", "U=failed", "C=denied")
        report("UNKNOWN DENIED UNSUPPORTED", "R=failed", "U=denied", "C=missing")
        report("LTE_NR DENIED NR", "U=denied")
        report("DENIED LTE NR", "R=denied")

        print(f"RadioPolicy JVM doubles, {checks} cases, {len(failures)} failures")
        for failure in failures:
            print(*failure)
        if failures:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
