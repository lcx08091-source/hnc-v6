"""Offline JVM contract for the API 29+ RadioPolicy helper.

Run with python3 -B test/fixtures/radio_policy630.py and a JDK. The doubles
expose a location permission gate but no coordinates, cellular identity, scan,
network or settings write APIs.
"""
from pathlib import Path
import subprocess
import tempfile

from usb_helper630 import STUBS as BASE

HELPER = Path(__file__).resolve().parents[2] / "tools/applabel/RadioPolicy.java"
STUBS = {name: BASE[name] for name in ("os.Build", "os.Looper", "app.ActivityThread", "app.ActivityManager")}
STUBS.update({
    "Manifest": """public class Manifest {
        public static class permission { public static final String ACCESS_FINE_LOCATION = "fine"; }
    }""",
    "content.pm.PackageManager": """public class PackageManager {
        public static final int PERMISSION_GRANTED = 0;
    }""",
    "location.LocationManager": """public class LocationManager {
        public boolean isLocationEnabled() { return !android.content.Context.fault("locationOff"); }
    }""",
    "os.TelephonyServiceManager": """public class TelephonyServiceManager {}""",
    "telephony.TelephonyFrameworkInitializer": """import android.os.TelephonyServiceManager;
    public class TelephonyFrameworkInitializer {
        static TelephonyServiceManager current =
            Boolean.getBoolean("cold") ? null : new TelephonyServiceManager();
        public static TelephonyServiceManager getTelephonyServiceManager() { return current; }
        public static void setTelephonyServiceManager(TelephonyServiceManager service) {
            if (current != null) throw new IllegalStateException("duplicate initialization");
            if (Boolean.getBoolean("initDenied")) throw new SecurityException("private");
            current = service;
        }
    }""",
    "view.WindowManagerGlobal": """public class WindowManagerGlobal {
        static boolean cached;
        public static void getWindowManagerService() {
            if (Boolean.getBoolean("wmClosed")) throw new IllegalStateException("Instance is closed");
            if (Boolean.getBoolean("wmMissing") && (!cached || Boolean.getBoolean("wmRepeated"))) {
                cached = true;
                throw new IllegalStateException("ApplicationSharedMemory not initialized");
            }
        }
    }""",
    "os.IBinder": """public interface IBinder {}""",
    "os.ServiceManager": """public class ServiceManager {
        public static IBinder getService(String name) {
            if (!Boolean.getBoolean("typed")) return null;
            if (!name.equals("isub") && !name.equals("phone")) throw new AssertionError();
            if (android.content.Context.fault("binderDenied"))
                throw new SecurityException("private-binder");
            if (android.content.Context.fault("missing-" + name)) return null;
            return new IBinder() {};
        }
    }""",
    "content.Context": """public class Context {
        public int checkSelfPermission(String name) {
            if (!name.equals("fine")) throw new AssertionError();
            return fault("permission") ? -1 : 0;
        }
        public <T> T getSystemService(Class<T> c) {
            if (c.getSimpleName().equals(System.getProperty("missing"))) return null;
            if (c == android.app.KeyguardManager.class) {
                if (Boolean.getBoolean("unrelated"))
                    throw new IllegalStateException("ApplicationSharedMemory not initialized");
                android.view.WindowManagerGlobal.getWindowManagerService();
            }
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
            if (TelephonyFrameworkInitializer.getTelephonyServiceManager() == null) return -1;
            if (fault("publicDenied")) throw new SecurityException("private-active");
            if (TelephonyManager.boundOnce && fault("bindingSwitch")) return 17392;
            return fault("switch") ? 17392 : SUB;
        }
        public static int getDefaultDataSubscriptionId() {
            if (fault("publicDefault")) return 17392;
            return android.os.Build.VERSION.SDK_INT <= 30 ? SUB : -1;
        }
        public static int getSlotIndex(int sub) {
            if (Boolean.getBoolean("publicPair")) return sub == Integer.getInteger("idA",14921) ? 0 : 1;
            if (Boolean.getBoolean("typed") && SUB <= 0) return fault("remap") ? 0 : -1;
            if (sub != SUB) throw new AssertionError();
            return fault("remap") ? 1 - SLOT : SLOT;
        }
        public static int getSubscriptionId(int slot) {
            if (Boolean.getBoolean("publicPair")) return slot == 0 ? Integer.getInteger("idA",14921) : 53428;
            if (Boolean.getBoolean("typed") && SUB <= 0) return fault("reverse") ? 17392 : -1;
            if (android.os.Build.VERSION.SDK_INT < 34 || slot != SLOT) throw new AssertionError();
            return fault("reverse") ? 17392 : SUB;
        }
        public int[] getSubscriptionIds(int slot) {
            if (android.os.Build.VERSION.SDK_INT > 33 || slot != SLOT) throw new AssertionError();
            if (fault("none")) return null;
            if (fault("empty")) return new int[0];
            if (fault("multiple")) return new int[] { SUB, 17392 };
            return new int[] { fault("reverse") ? 17392 : SUB };
        }
    }""",
    "telephony.TelephonyManager": """import static android.content.Context.fault;
    public class TelephonyManager {
            public static final int SIM_STATE_ABSENT = 1, SIM_STATE_READY = 5;
            public int getActiveModemCount() { return Integer.getInteger("modems", 2); }
            public int getSupportedModemCount() { return Integer.getInteger("supported", 2); }
            public int getSimState(int slot) {
                if (slot == 0 && Boolean.getBoolean("simBooting")) return 0;
                if (slot == 1 && getActiveModemCount() == 1) return 0;
                return slot == 1 && Boolean.getBoolean("single") ? SIM_STATE_ABSENT : 5;
            }
        public static final int ALLOWED_NETWORK_TYPES_REASON_USER = 0;
        public static final int ALLOWED_NETWORK_TYPES_REASON_CARRIER = 2;
        public static final long NETWORK_TYPE_BITMASK_LTE = 4096L;
        public static final long NETWORK_TYPE_BITMASK_LTE_CA = 262144L;
        public static final long NETWORK_TYPE_BITMASK_NR = 524288L;
        public static int reads;
        static boolean boundOnce;
        private int bound;
        public TelephonyManager createForSubscriptionId(int id) {
            int target = SubscriptionManager.SUB < 0 && Boolean.getBoolean("typed")
                    ? Integer.getInteger("active", 14921) : SubscriptionManager.SUB;
            if (id != target || id < 0 || id == Integer.MAX_VALUE ||
                    (id == 0 && !Boolean.getBoolean("typed")))
                throw new AssertionError();
            if (fault("nophone")) return null;
            TelephonyManager phone = new TelephonyManager();
            phone.bound = id;
            boundOnce = true;
            return phone;
        }
        public int getSubscriptionId() { return fault("wrong") ? 17392 : bound; }
        public long getPreferredNetworkTypeBitmask() {
            if (android.os.Build.VERSION.SDK_INT > 30) throw new AssertionError();
            return read('P', fault("preferredEdit") ? "4097" : "4096");
        }
        public long getSupportedRadioAccessFamily() { return read('R', "528384"); }
        public long getAllowedNetworkTypesForReason(int reason) {
            if (SubscriptionManager.SUB <= 0) throw new AssertionError("unexpected public read");
            if (reason == 0) return read('U', "4096");
            if (reason == 2) return read('C', "524288");
            throw new AssertionError();
        }
        private long read(char column, String fallback) {
            if (SubscriptionManager.SUB > 0 && bound != SubscriptionManager.SUB)
                throw new AssertionError();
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

# Public API and service doubles deliberately disagree on handle availability.
# Typed getters leave a lowercase trace so a fallback read is distinguishable.
TYPED = {
    "ISub": """import static android.content.Context.fault;
    public class ISub {
        public static class Stub {
            public static ISub asInterface(android.os.IBinder b) { return new ISub(); }
        }
        public int getSubId(int slot) {
            if (fault("subDenied")) throw new SecurityException("private-mapping");
            if (slot == 0) return Integer.getInteger("idA", 14921);
            if (slot != 1) throw new AssertionError();
            if (fault("duplicate")) return Integer.getInteger("idA", 14921);
            if (fault("noPeer") || Boolean.getBoolean("missingPeer")) return -1;
            return fault("peerChanged") ? 62721 : 53428;
        }
        public int getSlotIndex(int id) {
            if (fault("wrongSlot")) return 1;
            return id == Integer.getInteger("idA", 14921) ? 0 : 1;
        }
        public int getPhoneId(int id) { return fault("wrongPhone") ? -1 : getSlotIndex(id); }
        public int getActiveDataSubscriptionId() {
            return fault("newActive") ? 53428 : Integer.getInteger("active", 14921);
        }
        public int getDefaultDataSubId() {
            return fault("disagree") ? 53428 : Integer.getInteger("active", 14921);
        }
    }""",
    "ITelephony": """import static android.content.Context.fault;
    public class ITelephony {
        public static class Stub {
            public static ITelephony asInterface(android.os.IBinder b) { return new ITelephony(); }
        }
        public long getAllowedNetworkTypesForReason(int id, int reason) {
            int first = Integer.getInteger("idA", 14921);
            if (Boolean.getBoolean("both")) {
                if (reason != 0 || (id != first && id != 53428)) throw new AssertionError();
                System.err.write(id == first ? 'a' : 'b');
                System.err.flush();
                android.telephony.TelephonyManager.reads++;
                if (fault("policyDenied")) throw new SecurityException("private-sub-" + id);
                if (fault("firstEdit") && id == first) return 528390;
                if (fault("peerEdit") && id == 53428) return 4102;
                return id == first ? Long.getLong("first", 528391) : Long.getLong("peer", 4103);
            }
            if (id != Integer.getInteger("active", 14921) || (reason != 0 && reason != 2))
                throw new AssertionError();
            System.err.write(reason == 0 ? 'u' : 'c');
            System.err.flush();
            android.telephony.TelephonyManager.reads++;
            if (fault("policyDenied")) throw new SecurityException("private-sub-" + id);
            if (reason == 2 && fault("carrierMissing")) throw new UnsupportedOperationException();
            return reason == 0 ? (id == first ? 528391 : 4103) : 4096;
        }
    }""",
}


def main():
    with tempfile.TemporaryDirectory(prefix="hnc-policy-jvm-") as out:
        root = Path(out)
        sources = [HELPER]
        classes = {"android." + name: body for name, body in STUBS.items()}
        classes.update({"com.android.internal.telephony." + name: body
                        for name, body in TYPED.items()})
        for name, body in classes.items():
            package, _, cls = name.rpartition(".")
            path = root / (cls + ".java")
            path.write_text(f"package {package};\n{body}\n", encoding="utf-8")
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
            expected = (0 if output.startswith(("HNC-POLICY-1 ", "HNC-SLOTS-1 ", "HNC-PREFERRED-1 ")) else 1,
                        (output + "\n").encode("utf-8"), reads.encode("ascii"))
            if actual != expected:
                failures.append((properties, args, expected, actual))

        def report(values, *properties, slot=1):
            check(f"HNC-POLICY-1 {slot + 1} {values}", f"slot={slot}", *properties, reads="RUC")

        for sdk in range(31, 38):
            for slot in (0, 1):
                report("LTE_NR LTE NR", f"sdk={sdk}", slot=slot)
        # Standalone app_process skips the regular ActivityThread.main bootstrap.
        for sdk in (36, 37):
            report("LTE_NR LTE NR", f"sdk={sdk}", "cold=true", "modems=1", "supported=1", slot=0)
            check("DENIED", f"sdk={sdk}", "cold=true", "initDenied=true")
        # Recovering the public handle on a dual-modem device must not
        # silently skip the original API 36 cross-checks.
        cold_pair = ("sdk=36", "cold=true", "typed=true", "publicPair=true", "slot=0")
        for args in ((), ("cells",)):
            check("HNC-POLICY-1 1 LTE_NR LTE_NR LTE", *cold_pair, args=args, reads="Ruc")
            check("CHANGED", *cold_pair, "fault=disagree", args=args)
            check("CHANGED", *cold_pair, "fault=wrongPhone", args=args)
            check("CHANGED", *cold_pair, "fault=peerChanged", "after=1", args=args, reads="R")
        wm = ("sdk=37", "wmMissing=true", "cold=true")
        report("LTE_NR LTE NR", *wm, slot=0)
        for fault, status in (("locked", "LOCKED"), ("keyguard", "LOCKED"), ("call", "CALL"),
                              ("publicDenied", "DENIED"), ("bindingSwitch", "CHANGED")):
            check(status, *wm, "fault=" + fault)
        check("UNCONFIRMED", *wm, "wmRepeated=true")
        check("UNCONFIRMED", *wm, "unrelated=true")
        check("UNCONFIRMED", *wm, "wmClosed=true")
        check("UNCONFIRMED", "sdk=36", "wmMissing=true")
        for sdk in (28, 29, 30):
            check("UNSUPPORTED", f"sdk={sdk}")
            check("UNSUPPORTED", f"sdk={sdk}", args=("cells",))
        check("UNSUPPORTED", "sdk=28", args=("slots",))
        for sdk in (29, 30):
            def legacy(expected, *flags, trace=""):
                check(expected, f"sdk={sdk}", *flags, args=("slots",), reads=trace)
            legacy("HNC-PREFERRED-1 1 LTE_NR", "slot=0", "P=528384", trace="PP")
            legacy("HNC-PREFERRED-1 2 LTE", trace="PP")
            legacy("HNC-PREFERRED-1 2 OTHER", "P=1", trace="PP")
            legacy("UNCONFIRMED", "P=0", trace="P")
            legacy("UNCONFIRMED", "P=1052672", trace="P")
            legacy("DENIED", "P=denied", trace="P")
            legacy("CHANGED", "fault=preferredEdit", "after=1", trace="PP")
            legacy("LOCKED", "user=10")
            for fault, status in (("locked", "LOCKED"), ("call", "CALL"), ("security", "DENIED"),
                                  ("multiple", "CHANGED"), ("publicDefault", "CHANGED"),
                                  ("reverse", "CHANGED"), ("remap", "CHANGED")):
                legacy(status, "fault="+fault, "after=1", trace="P")
            if sdk == 30:
                legacy("CHANGED", "fault=bindingSwitch")
        check("UNSUPPORTED", args=("1",))
        check("UNSUPPORTED", args=("scan", "2"))
        for service in ("UserManager", "KeyguardManager", "TelecomManager", "TelephonyManager"):
            check("UNSUPPORTED", "missing=" + service)
        # Slot -> sub is static from API 34. Older versions use a manager.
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

        # Android 16 app_process without a populated public subscription cache.
        typed = ("typed=true", "sub=-1", "sdk=36")
        check("HNC-POLICY-1 1 LTE_NR LTE_NR LTE", *typed, reads="Ruc")
        check("HNC-POLICY-1 2 LTE_NR LTE LTE", *typed, "active=53428", reads="Ruc")
        check("HNC-POLICY-1 1 LTE_NR LTE_NR UNSUPPORTED", *typed,
              "fault=carrierMissing", reads="Ruc")
        check("DENIED", *typed, "fault=policyDenied", reads="Ru")
        check("DENIED", *typed, "fault=policyDenied", "after=3", reads="Ruc")
        check("CHANGED", *typed, "active=-1")
        check("CHANGED", *typed, "active=40205")
        check("CHANGED", "typed=true", "sub=-1", "sdk=35")
        check("CHANGED", *typed, "fault=missing-isub")
        check("UNSUPPORTED", *typed, "fault=missing-phone")
        check("DENIED", *typed, "fault=publicDenied")
        for fault, status in (
            ("subDenied", "DENIED"), ("binderDenied", "DENIED"),
            ("duplicate", "CHANGED"), ("noPeer", "CHANGED"),
            ("remap", "CHANGED"), ("reverse", "CHANGED"), ("wrongPhone", "CHANGED"),
            ("publicDefault", "CHANGED"), ("disagree", "CHANGED"), ("wrongSlot", "CHANGED"),
            ("wrong", "CHANGED"), ("background", "LOCKED"), ("call", "CALL"),
        ):
            for after in (0, 2):
                check(status, *typed, "fault=" + fault, f"after={after}", reads="Ruc"[:after])
        for fault in ("peerChanged", "newActive", "switch"):
            for after in (1, 3):
                check("CHANGED", *typed, "fault=" + fault, f"after={after}", reads="Ruc"[:after])
        # Plain policy reads never require location. Explicit cell guards
        # stop before the first getter or discard already-read data on change.
        check("UNSUPPORTED", args=("cells", "1"))
        check("LOCATION_OFF", "missing=LocationManager", args=("cells",))
        for props, value, trace in (
            ((), "HNC-POLICY-1 2 LTE_NR LTE NR", "RUC"),
            (typed, "HNC-POLICY-1 1 LTE_NR LTE_NR LTE", "Ruc"),
        ):
            check(value, *props, args=("cells",), reads=trace)
            for fault, status in (("locationOff", "LOCATION_OFF"), ("permission", "DENIED")):
                check(value, *props, "fault=" + fault, reads=trace)
                for after in (0, 3):
                    check(status, *props, "fault=" + fault, f"after={after}", args=("cells",),
                          reads=trace[:after])

        # Android 16 explicit USER comparison always reads in logical slot order.
        def slots(expected, *properties, trace=""):
            check(expected, *typed, "both=true", *properties, args=("slots",), reads=trace)

        check("UNSUPPORTED", "sdk=35", args=("slots",))
        check("UNSUPPORTED", args=("slots", "1"))
        check("HNC-SLOTS-1 1 LTE_NR LTE", "publicPair=true", "both=true", "typed=true",
              args=("slots",), reads="abab")
        slots("HNC-SLOTS-1 1 LTE_NR LTE", "fault=locationOff", trace="abab")
        slots("HNC-SLOTS-1 2 LTE_NR LTE", "active=53428", "fault=permission", trace="abab")
        slots("HNC-SLOTS-1 2 NR OTHER", "active=53428", "first=524288", "peer=1", trace="abab")
        for field, trace in (("first", "a"), ("peer", "ab")):
            for value in (-1, 0, 1 << 20, (1 << 21) | 4096):
                slots("UNCONFIRMED", f"{field}={value}", trace=trace)
        slots("CHANGED", "fault=firstEdit", "after=3", trace="aba")
        slots("CHANGED", "fault=peerEdit", "after=4", trace="abab")
        # A non-existent modem can report UNKNOWN. A missing SIM alone is
        # insufficient to treat a dual-modem device as a one-modem device.
        one = ("modems=1", "supported=1", "missingPeer=true")
        slots("UNSUPPORTED", *one)
        slots("CHANGED", "modems=1", "missingPeer=true")
        slots("CHANGED", "modems=1", "supported=1")
        slots("CHANGED", *one, "simBooting=true")
        slots("CHANGED", *one, "publicPair=true")
        for fault, expected in (("publicDefault", "CHANGED"), ("wrongPhone", "CHANGED"),
                                ("wrongSlot", "CHANGED"), ("disagree", "CHANGED"),
                                ("newActive", "CHANGED"), ("subDenied", "DENIED"),
                                ("locked", "LOCKED"), ("call", "CALL")):
            slots(expected, *one, "fault=" + fault)
        slots("CHANGED", "fault=noPeer")
        slots("UNSUPPORTED", "fault=noPeer", "single=true")
        slots("CHANGED", "fault=peerChanged", "after=1", "single=true", trace="a")
        zero = ("typed=true", "idA=0", "active=0", "sub=0")
        check("HNC-POLICY-1 1 LTE_NR LTE_NR LTE", *zero, "publicPair=true", reads="Ruc")
        check("HNC-POLICY-1 1 LTE_NR LTE_NR LTE", *typed, "idA=0", "active=0", reads="Ruc")
        check("HNC-POLICY-1 1 LTE_NR LTE_NR LTE", *zero, args=("cells",), reads="Ruc")
        check("CHANGED", *zero, "sdk=35")
        check("CHANGED", "sub=0", "typed=true")
        check("CHANGED", *zero, "fault=wrongPhone")
        check("CHANGED", *zero, "fault=switch", "after=1", reads="R")
        check("DENIED", *zero, "fault=subDenied")
        slots("HNC-SLOTS-1 1 LTE_NR LTE", "idA=0", "active=0", trace="abab")
        slots("HNC-SLOTS-1 2 LTE_NR LTE", "idA=0", "active=53428", trace="abab")
        slots("CHANGED", "idA=0", "active=0", "fault=duplicate")
        slots("CHANGED", "idA=-2", "active=53428")
        slots("CHANGED", "idA=2147483647", "active=53428")
        slots("DENIED", "fault=policyDenied", "after=2", trace="ab")
        for fault, status in (("call", "CALL"), ("locked", "LOCKED"),
                              ("newActive", "CHANGED"), ("peerChanged", "CHANGED"),
                              ("publicDefault", "CHANGED"), ("subDenied", "DENIED")):
            for after in (1, 4):
                slots(status, "fault=" + fault, f"after={after}", trace="abab"[:after])

        print(f"RadioPolicy JVM doubles, {checks} cases, {len(failures)} failures")
        for failure in failures:
            print(*failure)
        if failures:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
