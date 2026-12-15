"""Offline JVM contract for UsbTether. Run manually with python3 test/fixtures/usb_helper630.py.

Requires a JDK. All framework services, USB states and callbacks are local
stubs. This does not exercise Android permissions, hardware or connectivity.
"""
from pathlib import Path
import subprocess
import tempfile

HELPER = Path(__file__).resolve().parents[2] / "tools/applabel/UsbTether.java"

STUBS = {
    "os.Build": """public class Build {
        public static class VERSION { public static int SDK_INT = Integer.getInteger("sdk", 36); }
    }""",
    "os.Looper": """public class Looper {
        public static Looper getMainLooper() { return null; }
        public static void prepareMainLooper() {}
    }""",
    "app.ActivityThread": """public class ActivityThread {
        public static ActivityThread systemMain() { return new ActivityThread(); }
        public android.content.Context getSystemContext() { return new android.content.Context(); }
    }""",
    "app.ActivityManager": """public class ActivityManager {
        public static int getCurrentUser() { return Integer.getInteger("user", 0); }
    }""",
    "app.KeyguardManager": """public class KeyguardManager {
        public boolean isDeviceLocked() { return Boolean.getBoolean("locked"); }
        public boolean isKeyguardLocked() { return Boolean.getBoolean("keyguard"); }
    }""",
    "os.UserManager": """public class UserManager {
        public static final String DISALLOW_CONFIG_TETHERING = "no_config_tethering";
        public boolean isUserUnlocked() { return !Boolean.getBoolean("booting"); }
        public boolean hasUserRestriction(String key) {
            if (!DISALLOW_CONFIG_TETHERING.equals(key)) throw new AssertionError();
            return Boolean.getBoolean("restricted");
        }
    }""",
    "content.IntentFilter": """public class IntentFilter {
        public IntentFilter(String action) {
            if (!"android.hardware.usb.action.USB_STATE".equals(action)) throw new AssertionError();
        }
    }""",
    "os.Bundle": "public class Bundle extends java.util.HashMap<String, Boolean> {}",
    "content.Intent": """public class Intent {
        private final android.os.Bundle extras = new android.os.Bundle();
        public Intent() {
            extras.put("connected", !Boolean.getBoolean("disconnected"));
            extras.put("host_connected", Boolean.getBoolean("host"));
            extras.put("configured", true);
            extras.put("unlocked", false);
            extras.put(System.getProperty("function","none"), true);
        }
        public android.os.Bundle getExtras() { return extras; }
        public boolean getBooleanExtra(String key, boolean def) { return extras.getOrDefault(key, def); }
    }""",
    "content.Context": """public class Context {
        public <T> T getSystemService(Class<T> t) {
            if (t.getSimpleName().equals(System.getProperty("missing"))) return null;
            try { return t.getConstructor().newInstance(); }
            catch (Exception e) { throw new AssertionError(e); }
        }
        public Intent registerReceiver(Object receiver, IntentFilter filter) {
            if (receiver != null) throw new AssertionError();
            return Boolean.getBoolean("noState") ? null : new Intent();
        }
    }""",
    "hardware.usb.UsbManager": """public class UsbManager {
        public long getCurrentFunctions() { return Long.getLong("mask", 0); }
    }""",
    "net.TetheringManager": """public class TetheringManager {
        public static final int TETHERING_USB = 1;
        public static class TetheringRequest {
            public static class Builder {
                public Builder(int type) { if (type != TETHERING_USB) throw new AssertionError(); }
                public TetheringRequest build() { return new TetheringRequest(); }
            }
        }
        public interface StartTetheringCallback {
            default void onTetheringStarted() {}
            default void onTetheringFailed(int code) {}
        }
        public void startTethering(TetheringRequest req, java.util.concurrent.Executor executor,
                                   StartTetheringCallback cb) {
            System.err.println("start USB");
            if (Boolean.getBoolean("deny")) throw new SecurityException("not for stdout");
            if (Boolean.getBoolean("late")) throw new IllegalStateException();
            if (Boolean.getBoolean("timeout")) return;
            executor.execute(() -> {
                int result = Integer.getInteger("result", 0);
                if (result == 0) cb.onTetheringStarted();
                else cb.onTetheringFailed(result);
                cb.onTetheringFailed(11); // a duplicate callback must not overwrite the first
            });
        }
    }""",
}


def main():
    with tempfile.TemporaryDirectory(prefix="hnc-usb-helper-") as work:
        root = Path(work)
        sources = [HELPER]
        for name, body in STUBS.items():
            package, cls = name.rsplit(".", 1)
            path = root / (cls + ".java")
            path.write_text(f"package android.{package};\n{body}\n", encoding="utf-8")
            sources.append(path)
        subprocess.run(["javac", "-encoding", "UTF-8", "-d", root, *sources], check=True)

        def check(expect, *options, op="start", sent=False):
            proc = subprocess.run(
                ["java", "-cp", root, *("-D" + arg for arg in options),
                 "io.hnc.applabel.UsbTether", op],
                text=True, capture_output=True, timeout=10,
            )
            actual = proc.returncode, proc.stdout, proc.stderr
            status = 0 if expect in ("READY", "REQUESTED") else 1
            target = status, expect + "\n", "start USB\n" if sent else ""
            if actual != target:
                raise AssertionError((op, options, target, actual))

        check("UNSUPPORTED", op="enable")
        check("UNSUPPORTED", "sdk=30")
        check("UNSUPPORTED", "missing=TetheringManager", op="probe")
        check("READY", "locked=true", "disconnected=true", op="probe")
        for key in ("user=10", "booting=true", "locked=true", "keyguard=true"):
            check("LOCKED", key)
        check("DENIED", "restricted=true")
        check("DISCONNECTED", "noState=true")
        check("DISCONNECTED", "disconnected=true")
        check("BUSY", "host=true")
        for function in ("mtp", "ptp", "midi", "rndis", "ncm", "other"):
            check("BUSY", "function=" + function)
        check("BUSY", "function=adb", "mask=5")
        check("REQUESTED", "sdk=31", sent=True)
        check("REQUESTED", "function=adb", "mask=1", sent=True)
        check("DENIED", "deny=true", sent=True)
        check("DENIED", "result=11", sent=True)
        check("UNSUPPORTED", "result=3", sent=True)
        check("FAILED", "result=5", sent=True)
        check("UNCONFIRMED", "late=true", sent=True)
        check("UNCONFIRMED", "timeout=true", sent=True)
        print("PASS JVM USB probe, owner, policy, keyguard, functions, single request, callbacks and timeout")


if __name__ == "__main__":
    main()
