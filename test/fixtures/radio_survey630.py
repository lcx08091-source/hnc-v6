"""One-shot survey helper under JVM framework doubles. No Android, modem or network.

Run with python3 -B test/fixtures/radio_survey630.py and an installed JDK.
The simulated clock can advance during dispatch, delivery or completion.
"""
from pathlib import Path
import selectors
import subprocess
import tempfile

from usb_helper630 import STUBS as BASE

HELPER = Path(__file__).resolve().parents[2] / "tools/applabel/RadioSurvey.java"
STUBS = {k: BASE[k] for k in (
    "os.Build", "os.Looper", "app.ActivityThread", "app.ActivityManager",
    "app.KeyguardManager", "os.UserManager")}
STUBS.update({
    "Manifest": """public class Manifest {
        public static class permission { public static String ACCESS_FINE_LOCATION = "fine"; }
    }""",
    "content.pm.PackageManager": """public class PackageManager {
        public static int PERMISSION_GRANTED = 0;
    }""",
    "content.Context": """public class Context {
        public String getOpPackageName() { return Boolean.getBoolean("noAttribution") ? null : "same"; }
        public Context getApplicationContext() { return this; }
        public <T> T getSystemService(Class<T> c) {
            if (c.getSimpleName().equals(System.getProperty("missing"))) return null;
            try { return c.getConstructor().newInstance(); }
            catch (Exception e) { throw new AssertionError(e); }
        }
        public int checkSelfPermission(String p) {
            if (!"fine".equals(p)) throw new AssertionError();
            return Boolean.getBoolean("denied") || (android.telephony.TelephonyManager.sent &&
                Boolean.getBoolean("revoke")) ? -1 : 0;
        }
    }""",
    "os.SystemClock": """public class SystemClock {
        public static long elapsedRealtime() {
            if (!android.telephony.TelephonyManager.sent) return 10000;
            if (android.telephony.TelephonyManager.expired) return 26100;
            return Long.getLong("callbackMS", 10200L);
        }
    }""",
    "system.ErrnoException": """public final class ErrnoException extends Exception {}""",
    "system.StructPollfd": """public final class StructPollfd {
        public java.io.FileDescriptor fd;
        public short events, revents;
    }""",
    "system.OsConstants": """public final class OsConstants {
        public static final int POLLIN=1, POLLHUP=16;
    }""",
    "system.Os": """public final class Os {
        private static int polls;
        public static int poll(StructPollfd[] fds, int timeout) throws ErrnoException {
            if (timeout != 0 || fds.length != 1 || fds[0].fd != java.io.FileDescriptor.in
                || fds[0].events != OsConstants.POLLIN) throw new AssertionError();
            if (Boolean.getBoolean("pollFailure")) throw new ErrnoException();
            if (++polls >= Integer.getInteger("closedAt", Integer.MAX_VALUE)) {
                fds[0].revents = OsConstants.POLLHUP;
                return 1;
            }
            return 0;
        }
    }""",
    "location.LocationManager": """public class LocationManager {
        public boolean isLocationEnabled() { return !Boolean.getBoolean("off") &&
            !(android.telephony.TelephonyManager.sent && Boolean.getBoolean("offAfter")); }
    }""",
    "os.UserManager": """public class UserManager {
        public boolean isSystemUser() { return true; }
        public boolean isUserForeground() { return true; }
        public boolean isUserUnlocked() { return !Boolean.getBoolean("booting"); }
    }""",
    "os.IBinder": """public interface IBinder {}""",
    "os.ServiceManager": """public class ServiceManager {
        public static IBinder getService(String name) {
            if (Integer.getInteger("sub",18362)==0 && !Boolean.getBoolean("isub")) return null;
            if (!"isub".equals(name) || !Boolean.getBoolean("isub")) throw new AssertionError();
            return new IBinder() {};
        }
    }""",
    "com.android.internal.telephony.ISub": """
        import android.telephony.TelephonyManager;
        public final class ISub {
            public static final class Stub {
                public static ISub asInterface(android.os.IBinder binder) { return new ISub(); }
            }
            public int getSubId(int slot) {
                if (Boolean.getBoolean("isubDenied")) throw new SecurityException("private-service");
                if (slot == 0 && TelephonyManager.sent && Boolean.getBoolean("swapPeer")) return 19428;
                return slot == 1 ? Integer.getInteger("idB",18362) : 19427;
            }
            public int getSlotIndex(int s) { return s == Integer.getInteger("idB",18362) ? 1 : 0; }
            public int getPhoneId(int s) { return Boolean.getBoolean("reverse") ? 0 : getSlotIndex(s); }
            public int getActiveDataSubscriptionId() {
                return TelephonyManager.sent && Boolean.getBoolean("swapActive")
                        ? 19427 : Integer.getInteger("idB",18362);
            }
            public int getDefaultDataSubId() {
                return Boolean.getBoolean("conflict") ? 19427 : getActiveDataSubscriptionId();
            }
        }""",
    "telecom.TelecomManager": """public class TelecomManager {
        public boolean isInCall() {
            return Boolean.getBoolean("call") ||
                (android.telephony.TelephonyManager.sent && Boolean.getBoolean("newCall"));
        }
    }""",
    "os.TelephonyServiceManager": """public class TelephonyServiceManager {}""",
    "telephony.TelephonyFrameworkInitializer": """import android.os.TelephonyServiceManager;
    public class TelephonyFrameworkInitializer {
        static TelephonyServiceManager service = Boolean.getBoolean("cold") ? null : new TelephonyServiceManager();
        public static TelephonyServiceManager getTelephonyServiceManager() { return service; }
        public static void setTelephonyServiceManager(TelephonyServiceManager manager) {
            if (service != null) throw new IllegalStateException();
            service = manager;
        }
    }""",
    "telephony.SubscriptionManager": """public class SubscriptionManager {
        public static int getActiveDataSubscriptionId() {
            if (TelephonyFrameworkInitializer.getTelephonyServiceManager() == null) return -1;
            if (Boolean.getBoolean("noService")) throw new SecurityException("private");
            if (TelephonyManager.sent && Boolean.getBoolean("slowGuard")) TelephonyManager.expired = true;
            return TelephonyManager.sent && Boolean.getBoolean("changed")
                ? 19427 : Integer.getInteger("sub", 18362);
        }
        public static int getSlotIndex(int sub) {
            return Boolean.getBoolean("isub") ? -1 : Integer.getInteger("slot",1);
        }
        public static int getDefaultDataSubscriptionId() { return -1; }
        private static int forward(int slot) {
            if (Boolean.getBoolean("isub")) return -1;
            if (Boolean.getBoolean("forwardDenied")) throw new SecurityException("private-sub");
            if (slot != Integer.getInteger("slot", 1)) throw new AssertionError("incorrect slot");
            if (Boolean.getBoolean("staleSlot") ||
                    (TelephonyManager.sent && Boolean.getBoolean("replaceSlot"))) return 19428;
            return Integer.getInteger("sub", 18362);
        }
        public static int getSubscriptionId(int slot) {
            if (android.os.Build.VERSION.SDK_INT < 34) throw new AssertionError();
            return forward(slot);
        }
        public int[] getSubscriptionIds(int slot) {
            if (android.os.Build.VERSION.SDK_INT >= 34) throw new AssertionError();
            if (Boolean.getBoolean("missingSlot")) return null;
            if (Boolean.getBoolean("ambiguousSlot")) return new int[] {forward(slot), 19428};
            return new int[] {forward(slot)};
        }
    }""",
    "telephony.TelephonyCallback": """public class TelephonyCallback {
        public interface CellInfoListener { void onCellInfoChanged(java.util.List<CellInfo> list); }
    }""",
    "telephony.CellInfo": """public class CellInfo {
        public boolean isRegistered() { return this instanceof CellInfoLte; }
        public int getCellConnectionStatus() { return isRegistered() ? 1 : 0; }
        public long getTimestampMillis() { return Long.getLong("stampMS", 10100L); }
        public Object getCellIdentity() { return null; }
        public Object getCellSignalStrength() { return null; }
        public String toString() { return "Private-nonmeasurement-field"; }
    }""",
    "telephony.CellInfoLte": """public class CellInfoLte extends CellInfo {
        public CellIdentityLte getCellIdentity() { return new CellIdentityLte(); }
        public CellSignalStrengthLte getCellSignalStrength() { return new CellSignalStrengthLte(); }
    }""",
    "telephony.CellIdentityLte": """public class CellIdentityLte {
        public int[] getBands() { return new int[] { 3 }; }
        public int getEarfcn() { return 1750; }
        public int getPci() { return 0; }
    }""",
    "telephony.CellSignalStrengthLte": """public class CellSignalStrengthLte {
        public int getRsrp() { return -85; }
        public int getRsrq() { return -11; }
    }""",
    "telephony.CellInfoNr": """public class CellInfoNr extends CellInfo {
        public Object getCellIdentity() {
            return Boolean.getBoolean("malformed") ? null : new CellIdentityNr();
        }
        public Object getCellSignalStrength() { return new CellSignalStrengthNr(); }
    }""",
    "telephony.CellIdentityNr": """public class CellIdentityNr {
        public int[] getBands() { return new int[] { 77, 78 }; }
        public int getNrarfcn() { return 625000; }
        public int getPci() { return 990; }
    }""",
    "telephony.CellSignalStrengthNr": """public class CellSignalStrengthNr {
        public int getSsRsrp() { return -98; }
        public int getSsRsrq() { return -10; }
    }""",
    "telephony.AccessNetworkConstants": """public class AccessNetworkConstants {
        public static class AccessNetworkType { public static int EUTRAN=3, NGRAN=6; }
    }""",
    "telephony.RadioAccessSpecifier": """public class RadioAccessSpecifier {
        final int rat;
        public RadioAccessSpecifier(int t, int[] bands, int[] channels) {
            if (bands != null || channels != null) throw new AssertionError();
            rat = t;
        }
    }""",
    "telephony.NetworkScanRequest": """public class NetworkScanRequest {
        public static int SCAN_TYPE_ONE_SHOT=0;
        public NetworkScanRequest(int type, RadioAccessSpecifier[] r, int search, int max,
                boolean inc, int step, java.util.ArrayList<String> plmns) {
            if (type != 0 || r.length != 2 || r[0].rat != 3 || r[1].rat != 6 ||
                search != 5 || max != 60 || !inc || step != 2 || !plmns.isEmpty()) {
                throw new AssertionError("scan outside request");
            }
        }
    }""",
    "telephony.TelephonyScanManager": """public class TelephonyScanManager {
        public static abstract class NetworkScanCallback {
            public abstract void onResults(java.util.List<CellInfo> list);
            public abstract void onComplete();
            public abstract void onError(int code);
        }
    }""",
    "telephony.NetworkScan": """public class NetworkScan {
        final TelephonyScanManager.NetworkScanCallback cb;
        NetworkScan(TelephonyScanManager.NetworkScanCallback c) { cb = c; }
        public void stopScan() {
            System.err.println("stop");
            if (Boolean.getBoolean("stopFailure")) throw new RuntimeException("private");
            if (Boolean.getBoolean("afterStop")) {
                cb.onResults(java.util.Arrays.asList(new CellInfoNr(),
                    new CellInfoNr() {
                        @Override public long getTimestampMillis() { return 25300; }
                    }));
            }
            if (Boolean.getBoolean("delayedStop")) {
                new Thread(() -> {
                    try { Thread.sleep(50); } catch (InterruptedException e) { return; }
                    System.err.println("ack");
                    cb.onComplete();
                }).start();
                return;
            }
            if (!Boolean.getBoolean("lostStop")) cb.onComplete();
        }
    }""",
    "telephony.TelephonyManager": """
        import java.util.*;
        import java.util.concurrent.Executor;
        public class TelephonyManager {
            public static final int SIM_STATE_ABSENT = 1, SIM_STATE_READY = 5;
            public int getActiveModemCount() { return Integer.getInteger("modems", 2); }
            public int getSupportedModemCount() { return Integer.getInteger("supported", 2); }
            public int getSimState(int slot) {
                return slot == 1 && Boolean.getBoolean("single") ? SIM_STATE_ABSENT : 5;
            }
            public static final int ALLOWED_NETWORK_TYPES_REASON_USER=0, ALLOWED_NETWORK_TYPES_REASON_CARRIER=2;
            public static final long NETWORK_TYPE_BITMASK_LTE=4096L, NETWORK_TYPE_BITMASK_LTE_CA=262144L,
                NETWORK_TYPE_BITMASK_NR=524288L;
            public long getAllowedNetworkTypesForReason(int reason) { throw new AssertionError(); }
            public long getSupportedRadioAccessFamily() { throw new AssertionError(); }
            public static final int INCLUDE_LOCATION_DATA_FINE=2;
            private TelephonyCallback listener;
            private CellInfoCallback late;
            public static volatile boolean sent, expired;
            int id;
            public TelephonyManager createForSubscriptionId(int s) {
                id = s;
                return this;
            }
            public int getSubscriptionId() { return Boolean.getBoolean("wrong") ? 3035 : id; }
            public static abstract class CellInfoCallback {
                public abstract void onCellInfo(List<CellInfo> list);
                public abstract void onError(int code, Throwable detail);
            }
            private List<CellInfo> dispatch(String op) {
                if (id != Integer.getInteger("idB",18362) || sent)
                    throw new AssertionError("wrong subscription/retry");
                System.err.println(op);
                sent = true;
                if (Boolean.getBoolean("reject")) throw new SecurityException("private");
                if (Boolean.getBoolean("null")) return null;
                if (Boolean.getBoolean("many")) return Collections.nCopies(73, new CellInfoLte());
                if (Boolean.getBoolean("empty")) return Collections.emptyList();
                return Arrays.asList(new CellInfoLte(), new CellInfoNr());
            }
            public void requestCellInfoUpdate(Executor e, CellInfoCallback cb) {
                List<CellInfo> cells = dispatch("refresh");
                if (Boolean.getBoolean("npe")) {
                    late = cb;
                    NullPointerException failure = new NullPointerException("private");
                    if (Boolean.getBoolean("cause")) failure.initCause(new SecurityException("private"));
                    throw failure;
                }
                if (Boolean.getBoolean("expired")) { expired = true; return; }
                e.execute(() -> {
                    if (Boolean.getBoolean("error")) cb.onError(2, new Error("private"));
                    cb.onCellInfo(cells);
                    cb.onError(2, new Error("late error"));
                });
            }
            public void registerTelephonyCallback(int loc, Executor e, TelephonyCallback cb) {
                if (loc != 2 || late == null || id != 18362 || listener != null) throw new AssertionError();
                listener = cb;
                System.err.println("listen");
                if (Boolean.getBoolean("listenerDenied")) throw new SecurityException("private");
                e.execute(() -> {
                    late.onError(2, new Error("private"));
                    late.onCellInfo(Arrays.asList(new CellInfoLte()));
                    TelephonyCallback.CellInfoListener h = (TelephonyCallback.CellInfoListener) cb;
                    h.onCellInfoChanged(Arrays.asList(new CellInfoLte(){
                        @Override public long getTimestampMillis() { return 9000; }
                    }));
                    if (Boolean.getBoolean("noFresh")) { expired = true; return; }
                    h.onCellInfoChanged(Arrays.asList(new CellInfoNr()));
                    h.onCellInfoChanged(Arrays.asList(new CellInfoLte()));
                });
            }
            public void unregisterTelephonyCallback(TelephonyCallback cb) {
                if (cb != listener) throw new AssertionError();
                System.err.println("unlisten");
                listener = null;
            }
            public NetworkScan requestNetworkScan(NetworkScanRequest req, Executor e,
                    TelephonyScanManager.NetworkScanCallback cb) {
                List<CellInfo> cells = dispatch("scan");
                if (Boolean.getBoolean("noHandle")) return null;
                e.execute(() -> {
                    cb.onResults(cells);
                    expired = Boolean.getBoolean("expired") || Boolean.getBoolean("lateComplete");
                    if (Boolean.getBoolean("error")) cb.onError(2);
                    if (!Boolean.getBoolean("expired") && !Boolean.getBoolean("wait")) {
                        cb.onComplete();
                        cb.onResults(cells);
                    }
                });
                return new NetworkScan(cb);
            }
        }""",
})

LTE = "\nLTE 3 1750 0 1 1 -85 -11 10100"
NR = "\nNR 0 625000 990 0 0 -98 -10 10100"


def main():
    with tempfile.TemporaryDirectory(prefix="hnc-radio-jvm-") as out:
        root = Path(out)
        sources = [HELPER, HELPER.with_name("RadioPolicy.java")]
        for name, body in STUBS.items():
            package, _, cls = name.rpartition(".")
            path = root / (cls + ".java")
            namespace = package if package.startswith("com.") else "android" + ("." + package if package else "")
            path.write_text("package " + namespace + ";\n" + body + "\n", encoding="utf-8")
            sources.append(path)
        subprocess.run(["javac", "-encoding", "UTF-8", "-d", root, *sources], check=True)

        failures = []
        checks = 0

        def check(output, *args, op="refresh", dispatch="", cancel=False):
            nonlocal checks
            checks += 1
            argv = ["java", "-cp", root, *("-D" + arg for arg in args),
                    "io.hnc.applabel.RadioSurvey", op]
            with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True) as proc:
                prefix = ""
                try:
                    if cancel:
                        with selectors.DefaultSelector() as sel:
                            sel.register(proc.stderr, selectors.EVENT_READ)
                            if not sel.select(timeout=6):
                                raise AssertionError("no scan dispatch")
                        prefix = proc.stderr.readline()
                        proc.stdin.close()
                    proc.wait(timeout=12)
                except BaseException:
                    proc.kill()
                    raise
                actual = proc.returncode, proc.stdout.read(), prefix + proc.stderr.read()
            target = (0 if output.startswith("HNC-CELL-1 ") else 1, output + "\n", dispatch)
            if actual != target:
                failures.append((op, args, str(target)[:170], str(actual)[:170]))

        for operation in ("other", "stop"):
            check("UNSUPPORTED", op=operation)
        for op in ("refresh", "scan"):
            for key, expected in (
                ("sdk=29", "UNSUPPORTED"), ("missing=TelecomManager", "UNSUPPORTED"),
                ("booting=true", "LOCKED"), ("user=11", "LOCKED"), ("locked=true", "LOCKED"),
                ("keyguard=true", "LOCKED"), ("off=true", "LOCATION_OFF"), ("call=true", "CALL"),
                ("denied=true", "DENIED"), ("slot=2", "CHANGED"), ("sub=0", "CHANGED"),
                ("wrong=true", "CHANGED"),
            ):
                check(expected, key, op=op)
            for key, expected in (
                ("error", "FAILED"), ("null", "FAILED"), ("malformed", "FAILED"),
                ("changed", "CHANGED"), ("newCall", "CALL"), ("reject", "DENIED"),
            ):
                check(expected, key + "=true", op=op, dispatch=op + "\n")
            header = f"HNC-CELL-1 {op} COMPLETE 2 10000 10200 "
            check(header + "2 0" + LTE + NR, op=op, dispatch=op + "\n")
            check(header + "2 0" + LTE + NR, "slowGuard=true", op=op, dispatch=op + "\n")
            deadline = 16000 if op == "refresh" else 25000
            check(f"HNC-CELL-1 {op} COMPLETE 2 10000 {deadline} 2 0" + LTE + NR,
                  f"callbackMS={deadline}", op=op, dispatch=op + "\n")
            check(header + "0 0", "empty=true", op=op, dispatch=op + "\n")
            check(header + "64 9" + LTE * 64, "many=true", op=op, dispatch=op + "\n")
            # EOF may arrive before the new input-monitor thread ever runs.
            for at in (1, 2):
                check("CANCELLED", "closedAt=" + str(at), op=op)
            check("CANCELLED", "closedAt=3", op=op, dispatch=op + "\n")
            check("UNCONFIRMED", "pollFailure=true", op=op)

        check("TIMEOUT", "expired=true", dispatch="refresh\n")
        check("TIMEOUT", "callbackMS=16600", "stampMS=16400", dispatch="refresh\n")
        check("HNC-CELL-1 scan PARTIAL 2 10000 25800 0 0", "callbackMS=25800",
              "stampMS=25400", op="scan", dispatch="scan\n")
        check("HNC-CELL-1 scan PARTIAL 2 10000 26100 2 0" + LTE + NR,
              "lateComplete=true", op="scan", dispatch="scan\n")
        # A future timestamp in an early batch must not become valid merely
        # because the final callback arrived later. 0 counts as stale in Go.
        check("HNC-CELL-1 scan PARTIAL 2 10000 26100 2 0" + (LTE + NR).replace("10100", "0"),
              "lateComplete=true", "stampMS=19000", op="scan", dispatch="scan\n")
        check("HNC-CELL-1 scan PARTIAL 2 10000 26100 0 0", "expired=true",
              "empty=true", "afterStop=true", op="scan", dispatch="scan\nstop\n")
        check("HNC-CELL-1 scan PARTIAL 2 10000 25000 0 0", "callbackMS=25000",
              "wait=true", "empty=true", "afterStop=true", op="scan", dispatch="scan\nstop\n")
        check("UNCONFIRMED", "noHandle=true", op="scan", dispatch="scan\n")
        check("CANCELLED", "wait=true", op="scan", dispatch="scan\nstop\n", cancel=True)
        check("CANCELLED", "wait=true", "delayedStop=true", op="scan",
              dispatch="scan\nstop\nack\n", cancel=True)
        check("CHANGED", "wait=true", "changed=true", op="scan", dispatch="scan\nstop\n")
        check("CALL", "wait=true", "newCall=true", op="scan", dispatch="scan\nstop\n")
        check("HNC-CELL-1 scan PARTIAL 2 10000 26100 2 0" + LTE + NR,
              "expired=true", op="scan", dispatch="scan\nstop\n")
        for failure in ("stopFailure", "lostStop"):
            check("UNCONFIRMED", "expired=true", failure + "=true", op="scan", dispatch="scan\nstop\n")
        fallback = ("sub=-1", "isub=true")
        for op in ("refresh", "scan"):
            header = f"HNC-CELL-1 {op} COMPLETE 2 10000 10200 "
            check(header + "2 0" + LTE + NR, *fallback, op=op, dispatch=op + "\n")
            cold=("cold=true","isub=true")
            check(header + "2 0" + LTE + NR, *cold, op=op, dispatch=op+"\n")
            check("CHANGED", *cold, "conflict=true", op=op)
            check("CHANGED", *cold, "swapPeer=true", op=op, dispatch=op+"\n")
            check("DENIED", *cold, "isubDenied=true", op=op)
            for api in (30,31,32,33,34,35,37):
                check(header + "2 0" + LTE + NR, "cold=true", f"sdk={api}", op=op, dispatch=op+"\n")
            # Simulate a stale active handle and sub-to-slot cache. Only
            # the slot-to-sub lookup can observe the replacement.
            for api in (30, 33, 34, 37):
                sdk = f"sdk={api}"
                check(header.replace("COMPLETE 2", "COMPLETE 1") + "2 0" + LTE + NR,
                      sdk, "slot=0", op=op, dispatch=op + "\n")
                check("CHANGED", sdk, "staleSlot=true", op=op)
                check("CHANGED", sdk, "replaceSlot=true", op=op, dispatch=op + "\n")
                check("DENIED", sdk, "forwardDenied=true", op=op)
                if api < 34:
                    check("UNSUPPORTED", sdk, "missing=SubscriptionManager", op=op)
                    check("CHANGED", sdk, "missingSlot=true", op=op)
                    check("CHANGED", sdk, "ambiguousSlot=true", op=op)
                if op == "scan":
                    check("CHANGED", sdk, "wait=true", "replaceSlot=true",
                          op=op, dispatch="scan\nstop\n")
            zero = ("sub=0", "isub=true", "idB=0")
            check(header + "2 0" + LTE + NR, *zero, op=op, dispatch=op + "\n")
            check(header + "2 0" + LTE + NR, *fallback, "idB=0", op=op, dispatch=op + "\n")
            check("CHANGED", *zero, "sdk=35", op=op)
            check("CHANGED", "sub=0", "isub=true", op=op)
            check("CHANGED", *zero, "reverse=true", op=op)
            check("CHANGED", *zero, "swapPeer=true", op=op, dispatch=op + "\n")
            check("DENIED", *zero, "isubDenied=true", op=op)
            check(header + "2 0" + LTE + NR, "sub=2147483647", "isub=true", op=op, dispatch=op + "\n")
            check("CHANGED", "slot=-1", op=op)
            check("CHANGED", "sub=-1", "sdk=35", op=op)
            check("DENIED", "noService=true", op=op)
            check("DENIED", *fallback, "isubDenied=true", op=op)
            for flag in ("conflict", "reverse"):
                check("CHANGED", *fallback, flag + "=true", op=op)
            for flag in ("swapActive", "swapPeer"):
                check("CHANGED", *fallback, flag + "=true", op=op, dispatch=op + "\n")
        passive = "refresh\nlisten\nunlisten\n"
        check("HNC-CELL-1 refresh COMPLETE 2 10000 10200 1 0" + NR,
              *fallback, "npe=true", dispatch=passive)
        check("DENIED", "npe=true", "listenerDenied=true", dispatch=passive)
        check("TIMEOUT", "npe=true", "noFresh=true", dispatch=passive)
        check("CANCELLED", "npe=true", "closedAt=4", dispatch=passive)
        for status, flag in (("CHANGED", "changed=true"), ("DENIED", "revoke=true"),
                             ("CALL", "newCall=true"), ("LOCATION_OFF", "offAfter=true"),
                             ("CANCELLED", "closedAt=3"), ("UNCONFIRMED", "sdk=35"),
                             ("UNCONFIRMED", "noAttribution=true"), ("UNCONFIRMED", "cause=true")):
            check(status, "npe=true", flag, dispatch="refresh\n")
        print(f"JVM doubles, {checks} cases, {len(failures)} failures")
        for failure in failures:
            print(*failure)
        if failures:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
