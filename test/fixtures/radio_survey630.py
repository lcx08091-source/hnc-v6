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
        public <T> T getSystemService(Class<T> c) {
            if (c.getSimpleName().equals(System.getProperty("missing"))) return null;
            try { return c.getConstructor().newInstance(); }
            catch (Exception e) { throw new AssertionError(e); }
        }
        public int checkSelfPermission(String p) {
            if (!"fine".equals(p)) throw new AssertionError();
            return Boolean.getBoolean("denied") ? -1 : 0;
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
        public boolean isLocationEnabled() { return !Boolean.getBoolean("off"); }
    }""",
    "telecom.TelecomManager": """public class TelecomManager {
        public boolean isInCall() {
            return Boolean.getBoolean("call") ||
                (android.telephony.TelephonyManager.sent && Boolean.getBoolean("newCall"));
        }
    }""",
    "telephony.SubscriptionManager": """public class SubscriptionManager {
        public static int getActiveDataSubscriptionId() {
            if (TelephonyManager.sent && Boolean.getBoolean("slowGuard")) TelephonyManager.expired = true;
            return TelephonyManager.sent && Boolean.getBoolean("changed")
                ? 19427 : Integer.getInteger("sub", 18362);
        }
        public static int getSlotIndex(int sub) { return Integer.getInteger("slot",1); }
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
                if (id != 18362 || sent) throw new AssertionError("wrong subscription/retry");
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
                if (Boolean.getBoolean("expired")) { expired = true; return; }
                e.execute(() -> {
                    if (Boolean.getBoolean("error")) cb.onError(2, new Error("private"));
                    cb.onCellInfo(cells);
                    cb.onError(2, new Error("late error"));
                });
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
        sources = [HELPER]
        for name, body in STUBS.items():
            package, _, cls = name.rpartition(".")
            path = root / (cls + ".java")
            path.write_text("package android" + ("." + package if package else "") +
                            ";\n" + body + "\n", encoding="utf-8")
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
        print(f"JVM doubles, {checks} cases, {len(failures)} failures")
        for failure in failures:
            print(*failure)
        if failures:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
