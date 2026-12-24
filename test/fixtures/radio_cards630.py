# SPDX-License-Identifier: GPL-3.0-only
"""JVM doubles for RadioCards. Run python3 -B test/fixtures/radio_cards630.py.
No real phone, commands or network. Only the fake service writes a test trace.
"""

import hashlib
from pathlib import Path
import subprocess
import tempfile

from radio_policy630 import STUBS, HELPER


def compile_bridge(root, arrays=False, readonly=False, setter_shape="legacy"):
    classes = {"android." + key: body for key, body in STUBS.items()}
    classes["android.os.Process"] = """public class Process {
        public static int myUid() { return Integer.getInteger("uid", 0); }
    }"""
    classes["android.os.ServiceManager"] = classes["android.os.ServiceManager"].replace(
        '!name.equals("phone")', '!name.equals("phone") && !name.equals("telecom")')
    context = "android.content.Context"
    classes[context] = classes[context].replace(
        "public class Context {", """public class Context {
        public static final String TELECOM_SERVICE = "telecom";
        public String getOpPackageName() { return System.getProperty("pkg", "owner"); }
        public String getAttributionTag() { return null; }""")
    tm = "android.telephony.TelephonyManager"
    classes[tm] = classes[tm].replace("public class TelephonyManager {", """public class TelephonyManager {
        public static final int DATA_CONNECTED = 2, DATA_DISCONNECTED = 0;""")
    classes["android.telephony.UiccSlotMapping"] = """
    public final class UiccSlotMapping {
        private final int port, physical, logical;
        public UiccSlotMapping(int port, int physical, int logical) {
            this.port = port;
            this.physical = physical;
            this.logical = logical;
        }
        public int getPortIndex() { return port; }
        public int getLogicalSlotIndex() { return logical; }
        public int getPhysicalSlotIndex() { return physical; }
        @Override public String toString() { throw new AssertionError(); }
    }"""
    classes["com.android.internal.telecom.ITelecomService"] = """
    public class ITelecomService {
        public static class Stub {
            public static ITelecomService asInterface(android.os.IBinder b) {
                return new ITelecomService();
            }
        }
        public boolean isInCall(String pkg, String tag) {
            if (!System.getProperty("pkg", "owner").equals(pkg) || tag != null)
                throw new AssertionError();
            return new android.telecom.TelecomManager().isInCall();
        }
    }"""
    # Android 12/13 use an array. Android 14+ AOSP services return a single ID.
    forward = """
        public int[] getSubId(int index) {
            int id = forward(index);
            if (index == 0 && fault("multiple")) return new int[]{id, 77444};
            if (index == 0 && fault("empty")) return new int[0];
            return id == -1 ? null : new int[]{id};
        }
    """ if arrays else "public int getSubId(int index) { return forward(index); }"
    classes["com.android.internal.telephony.ISub"] = """
    import static android.content.Context.fault;
    public class ISub {
        public static class Stub {
            public static ISub asInterface(android.os.IBinder b) { return new ISub(); }
        }
        static final int a = Integer.getInteger("firstId", 14921);
        static final int b = Integer.getInteger("otherId", 53428);
        int forward(int index) {
            if (fault("subDenied")) throw new SecurityException("private-sub");
            if (index == 1 && fault("peerUnavailable"))
                throw new IllegalStateException("private-peer");
            if (index == 0) return fault("swap") ? 71629 : a;
            if (index == 1) return fault("noPeer") ? -1 : b;
            throw new AssertionError();
        }
        public int getSlotIndex(int id) {
            if (id < 0 || id == Integer.MAX_VALUE) throw new AssertionError();
            if (id == a && fault("mismatch")) return -1;
            return id == b ? 1 : 0;
        }
        public int getPhoneId(int id) {
            if (fault("noModem") && id == a) return -1;
            if (fault("sharedModem")) return 0;
            return fault("reordered") ? 1 - getSlotIndex(id) : getSlotIndex(id);
        }
        public int getActiveDataSubscriptionId() {
            if (fault("noActive")) throw new UnsupportedOperationException("private-active");
            return fault("changeActive") ? b : Integer.getInteger("active", a);
        }
        public int getDefaultDataSubId() {
            return fault("changeDefault") ? a : Integer.getInteger("preferred", b);
        }
    """ + forward + "}"
    setter = "" if readonly else """
        public boolean setAllowedNetworkTypesForReason(int id, int reason, long value) {
            System.err.print("W" + slot(id) + "/" + reason + "/" + value);
            if (fault("setDenied")) throw new SecurityException("private-set");
            if (fault("lostAck")) throw new IllegalStateException("private-set");
            return !fault("refuse");
        }"""
    if setter_shape in ("android17", "both", "badreturn"):
        # Android 17 adds callingPackage. Trace the selected signature and
        # ensure a failed dispatch cannot be retried through another overload.
        modern = setter.replace("long value) {", """long value, String pkg) {
            if (!"owner".equals(pkg)) throw new AssertionError();
            System.err.print("P");""")
        if setter_shape == "badreturn":
            modern = modern.replace("public boolean setAllowed", "public Boolean setAllowed")
        setter = modern + (setter if setter_shape == "both" else "")
    topology = "" if readonly else """
        int mappings;
        String mode() {
            String name = System.getProperty("map", "normal");
            if ("denied".equals(name)) throw new SecurityException("private-topology");
            if ("around".equals(name)) {
                int reads = android.telephony.TelephonyManager.reads;
                if (mappings == 0 ? reads != 0 : reads != 4) throw new AssertionError();
            }
            if ("change".equals(name) && mappings != 0) name = "swap";
            mappings++;
            return name;
        }
        public int[] getSlotsMapping() {
            if (android.os.Build.VERSION.SDK_INT >= 33) throw new AssertionError();
            switch (mode()) {
                case "null": return null;
                case "empty": return new int[]{};
                case "many": return new int[]{0, 1, 2};
                case "invalid": return new int[]{1, 2};
                case "negative": return new int[]{-2, 1};
                case "duplicate": return new int[]{0, 0};
                case "partial": return new int[]{1};
                case "only2": return new int[]{-1, 0};
                case "swap": return new int[]{1, 0};
                default: return new int[]{0, 1};
            }
        }
        public java.util.List<?> getSlotsMapping(String pkg) {
            if (android.os.Build.VERSION.SDK_INT < 33 || !"owner".equals(pkg))
                throw new AssertionError();
            UiccSlotMapping a = new UiccSlotMapping(0, 0, 0);
            UiccSlotMapping b = new UiccSlotMapping(0, 1, 1);
            switch (mode()) {
                case "null": return null;
                case "empty": return java.util.Collections.emptyList();
                case "many": return java.util.Arrays.asList(a, b, new UiccSlotMapping(0, 2, 2));
                case "invalid": return java.util.Arrays.asList(a, new UiccSlotMapping(0, 2, 1));
                case "negative": return java.util.Arrays.asList(new UiccSlotMapping(0, -1, 0), b);
                case "duplicate": return java.util.Arrays.asList(a, new UiccSlotMapping(0, 0, 1));
                case "logicdup": return java.util.Arrays.asList(a, new UiccSlotMapping(0, 1, 0));
                case "multisim": return java.util.Arrays.asList(a, new UiccSlotMapping(1, 1, 1));
                case "mep": return java.util.Arrays.asList(a, new UiccSlotMapping(1, 0, 1));
                case "badport": return java.util.Arrays.asList(new UiccSlotMapping(-1, 0, 0), b);
                case "badlogic": return java.util.Arrays.asList(new UiccSlotMapping(0, 0, -1), b);
                case "wrongtype": return java.util.Arrays.asList(a, "private-topology");
                case "nullitem": return java.util.Arrays.asList(a, null);
                case "partial": return java.util.Arrays.asList(new UiccSlotMapping(0, 1, 0));
                case "only2": return java.util.Arrays.asList(new UiccSlotMapping(0, 0, 1));
                case "swap": return java.util.Arrays.asList(new UiccSlotMapping(0, 1, 0),
                                                             new UiccSlotMapping(0, 0, 1));
                case "reorder": if (mappings > 1) return java.util.Arrays.asList(a, b);
            }
            return java.util.Arrays.asList(b, a); // List order need not be logical slot order.
        }"""
    classes["com.android.internal.telephony.ITelephony"] = """
    import static android.content.Context.fault;
    import android.telephony.UiccSlotMapping;
    public class ITelephony {
        public static class Stub {
            public static ITelephony asInterface(android.os.IBinder b) { return new ITelephony(); }
        }
        int slot(int id) {
            if (id < 0 || id == Integer.MAX_VALUE) throw new AssertionError();
            if (id == ISub.a) return 1;
            if (id == ISub.b) return 2;
            throw new AssertionError();
        }
        public long getAllowedNetworkTypesForReason(int id, int reason) {
            if (reason != 0) throw new AssertionError();
            android.telephony.TelephonyManager.reads++;
            if (fault("getDenied")) throw new SecurityException("private-mask");
            if (slot(id) == 1) {
                if (fault("changed")) return 528390;
                if (fault("folded")) return 528391;
                return Long.getLong("first", 528391);
            }
            if (fault("peerDenied")) throw new SecurityException("private-peer");
            if (fault("missingMask")) throw new UnsupportedOperationException("private-peer");
            if (fault("peerChanged")) return 4102;
            return Long.getLong("other", 4103);
        }
        public int getDataStateForSubId(int id) throws Exception {
            if (fault("linkMissing")) throw new SecurityException("private-data");
            if (fault("linkSlow")) Thread.sleep(20000);
            return slot(id) == 1 ? Integer.getInteger("data", 2) : 0;
        }
    """ + setter + topology + "}"
    sources = [HELPER, HELPER.with_name("RadioCards.java")]
    root.mkdir()
    for name, body in classes.items():
        package, _, cls = name.rpartition(".")
        path = root / (cls + ".java")
        path.write_text(f"package {package};\n{body}\n", encoding="utf-8")
        sources.append(path)
    subprocess.run(["javac", "-encoding", "UTF-8", "-d", root, *sources],
                   check=True, timeout=45)


def run(tmp):
    def digest(index, sub):
        return hashlib.sha256(f"HNC-card/{index}/{sub}".encode()).hexdigest()

    first, other = digest(0, 14921), digest(1, 53428)
    a, b = f"{first},528391,UP", f"{other},4103,DOWN"
    slots = f"CARDS 1 2 OK {a} {b}"
    drop = f"SET 1 {first} 528391 4103 {other} 4103"
    enable = f"SET 2 {other} 4103 528391 {first} 528391"
    back = f"RESTORE 1 {first} 4103 528391"
    w1, w2 = "W1/0/4103", "W2/0/528391"
    count = 0
    def check(request, expected, *options, write="", raw=False, argv=()):
        nonlocal count
        count += 1
        row = request if raw else request + "\n"
        cmd = ["java", "-cp", root, "-Dtyped=true", "-Dsdk=36", *("-D" + p for p in options),
               "io.hnc.applabel.RadioCards", *argv]
        result = subprocess.run(cmd, input=row, encoding="utf-8", capture_output=True, timeout=6)
        got = result.returncode, result.stdout, result.stderr
        want = (0 if expected.startswith(("CARDS ", "MAP ")) or expected == "ACK" else 1,
                expected + "\n", write)
        if got != want:
            raise AssertionError((request, options, got, want))

    for shape in ("android17", "both"):
        root = tmp / shape
        compile_bridge(root, setter_shape=shape)
        check("READ", slots, "sdk=37")
        check("READ", slots.replace("OK", "READONLY"), "sdk=37", "pkg=")
        check(drop, "UNAVAILABLE", "sdk=37", "pkg=")
        check(drop, "ACK", "sdk=37", write="P" + w1)
        check(enable, "ACK", "sdk=37", write="P" + w2)
        check(back, "ACK", "sdk=37", "first=4103", write="PW1/0/528391")
        check(back, "CALL", "sdk=37", "first=4103", "fault=call")
        for problem, result in (("refuse", "REJECTED"), ("lostAck", "UNAVAILABLE"),
                                ("setDenied", "DENIED")):
            check(drop, result, "sdk=37", "fault=" + problem, write="P" + w1)
        if shape == "both":
            check(drop, "ACK", "sdk=36", write=w1)
    root = tmp / "badreturn"
    compile_bridge(root, setter_shape="badreturn")
    check("READ", slots.replace("OK", "READONLY"), "sdk=37")
    check(drop, "UNAVAILABLE", "sdk=37")
    root = tmp / "modern"
    compile_bridge(root)

    def check_topology(sdk):
        api = f"sdk={sdk}"
        check("MAP", "MAP 1 2 " + slots, api, "map=around")
        check("MAP", "MAP 2 1 " + slots, api, "map=swap")
        check("RECOVER_MAP", "MAP 2 1 " + slots, api, "map=swap", "fault=locked")
        check("MAP", "LOCKED", api, "fault=keyguard")
        check("MAP", "MAP 1 2 " + slots.replace("OK", "CALL"), api, "fault=call")
        check("MAP", "MAP 1 0 " + slots.replace("1 2", "1 0").replace(b, "ABSENT"),
              api, "otherId=-1")
        check("MAP", "MAP 2 0 " + slots.replace("1 2", "1 0").replace(b, "ABSENT"),
              api, "map=partial", "otherId=-1")
        check("MAP", "MAP 0 1 " + slots.replace("1 2", "0 2").replace(a, "ABSENT"),
              api, "map=only2", "firstId=-1")
        check("MAP", "TOPOLOGY", api, "firstId=-1", "otherId=-1")
        check("MAP", "TOPOLOGY", api, "fault=missingMask")
        check("READ", slots, api, "map=denied")
        check(drop, "ACK", api, "map=denied", write=w1)
        check("RECOVER_MAP", "TOPOLOGY", api, "map=change")
        for mode in ("null", "empty", "many", "duplicate", "invalid", "negative", "change",
                     "partial", "only2", "denied"):
            check("MAP", "TOPOLOGY", api, "map=" + mode)

    check_topology(36)
    check("MAP", "MAP 1 2 " + slots, "sdk=37", "map=reorder")
    for mode in ("badlogic", "logicdup", "multisim", "mep", "badport", "wrongtype", "nullitem"):
        check("MAP", "TOPOLOGY", "map=" + mode)
    check("MAP", "DENIED", "uid=2000")
    check("RECOVER_MAP", "LOCKED", "fault=profile")
    check("MAP 1", "INVALID")
    check("RECOVER_MAP 1", "INVALID")
    check("MAP", "LEGACY", "sdk=30")

    # A disappearing or unavailable peer must not strand the original target.
    for cause in ("peerDenied", "peerChanged", "peerUnavailable"):
        frame = slots.replace(b, "UNAVAILABLE")
        if cause == "peerUnavailable":
            frame = frame.replace("1 2", "1 0")
        check("CHECK", frame, f"fault={cause}", "after=3")
        check(back, "ACK", "first=4103", f"fault={cause}", write="W1/0/528391")
    check("CHECK", slots.replace("1 2", "1 0").replace(b, "UNAVAILABLE"), "fault=noPeer", "after=4")
    check("CHECK", slots.replace("1 2", "0 2").replace(a, "UNAVAILABLE"), "fault=swap", "after=4")
    check("CHECK", "AMBIGUOUS", "fault=sharedModem")
    check("CHECK", "AMBIGUOUS", "otherId=14921")
    check(back, "AMBIGUOUS", "first=4103", "otherId=14921")
    check(back, "VOLATILE", "first=4103", "fault=swap", "after=2")

    # Default data and currently active data intentionally point to different cards.
    for sdk in range(34, 38):
        check("READ", slots, f"sdk={sdk}", "cold=true")
        check(drop, "ACK", f"sdk={sdk}", write=w1)
        check(enable, "ACK", f"sdk={sdk}", write=w2)
    check("READ", slots, "sdk=37", "wmMissing=true")
    check("READ", slots, "fault=reordered")
    check("READ", slots.replace("1 2", "0 0"), "active=-1", "preferred=2147483647")
    check("READ", slots.replace("1 2", "0 2"), "fault=noActive")
    check("READ", slots.replace("1 2", "0 2"), "fault=changeActive", "after=2")
    check("READ", slots.replace("1 2", "1 0"), "fault=changeDefault", "after=2")
    check("READ", slots.replace("1 2", "1 0").replace(b, "ABSENT"), "otherId=-1")
    check("READ", slots.replace("1 2", "0 2").replace(a, "ABSENT"), "firstId=-1")
    check("READ", "CARDS 0 0 OK ABSENT ABSENT", "firstId=-1", "otherId=-1")
    check("READ", slots.replace(first, digest(0, 0)), "firstId=0")
    check("READ", slots.replace("1 2", "0 2").replace(a, "AMBIGUOUS"), "firstId=2147483647")
    check("READ", slots.replace("1 2", "0 2").replace(a, "AMBIGUOUS"), "fault=mismatch")
    check("READ", slots.replace("1 2", "0 2").replace(a, "AMBIGUOUS"), "fault=noModem")
    check("READ", slots.replace(b, "UNSUPPORTED"), "fault=missingMask")
    check("READ", slots.replace("UP", "NA"), "data=4")
    for problem in ("linkSlow", "linkMissing"):
        check("CHECK", slots.replace("UP", "NA").replace("DOWN", "NA"), f"fault={problem}")
    check("READ", slots.replace("OK", "CALL"), "fault=call")
    check("READ", slots.replace("OK", "READONLY"), "fault=unavailable")
    check("READ", slots.replace("OK", "READONLY"), "fault=missing-telecom")
    for value in ("-1", "0", "2097152"):
        check("READ", slots.replace(a, "MASK_INVALID"), f"first={value}")
    for cause in ("binderDenied", "subDenied", "getDenied"):
        check("READ", "DENIED", f"fault={cause}")
    for service in ("isub", "phone"):
        check("READ", "UNAVAILABLE", "fault=missing-" + service)
    for sdk in (29, 30):
        check("READ", "LEGACY", f"sdk={sdk}")
        check(drop, "LEGACY", f"sdk={sdk}")
    for sdk in (28, 38):
        check("READ", "UNSUPPORTED", f"sdk={sdk}")

    # The selected slot alone determines the USER write. No data, location
    # or primary/secondary policy may redirect or inhibit a verified target.
    check(drop, "ACK", "active=53428", "preferred=14921", write=w1)
    check(enable, "ACK", "active=-1", "preferred=-1", "data=0", write=w2)
    check(drop.replace(first, digest(0, 0)), "ACK", "firstId=0", write=w1)
    check(f"SET 1 {first} 528391 4103 - 0", "ACK", "otherId=-1", write=w1)
    check(f"SET 2 {other} 4103 528391 - 0", "ACK", "firstId=-1", write=w2)
    check(f"SET 1 {first} 528391 4103 - 0", "CHANGED")
    check(drop, "CHANGED", "otherId=-1")
    check(drop, "CHANGED", "firstId=17923")
    check(drop, "CHANGED", "first=528390")
    check(drop, "CHANGED", "other=4096")
    check(drop, "MASK_INVALID", "other=0")
    check(drop, "AMBIGUOUS", "fault=sharedModem")
    check(drop, "AMBIGUOUS", "otherId=14921")
    check(drop, "AMBIGUOUS", "fault=mismatch")
    check(drop, "ACK", "fault=changeActive", "after=3", write=w1)
    check(drop, "ACK", "fault=permission", write=w1)
    check(drop, "ACK", "fault=locationOff", write=w1)
    for cause in ("noPeer", "peerChanged", "changed", "mismatch"):
        check(drop, "VOLATILE", f"fault={cause}", "after=3" if cause in ("changed", "peerChanged") else "after=2")
    check(drop, "VOLATILE", "fault=swap", "after=4")
    check(drop, "UNAVAILABLE", "fault=missing-telecom")
    check(drop, "REJECTED", "fault=refuse", write=w1)
    check(drop, "DENIED", "fault=setDenied", write=w1)
    check(drop, "UNAVAILABLE", "fault=lostAck", write=w1)
    for request in (drop, back):
        check(request, "DENIED", "uid=2000")
        check(request, "CALL", "fault=call")
        check(request, "LOCKED", "fault=profile")
        check(request, "LOCKED", "fault=background")
        check(request, "LOCKED", "fault=booting")
        check(request, "UNAVAILABLE", "fault=security")
    for cause in ("locked", "keyguard"):
        check("READ", "LOCKED", f"fault={cause}")
        check("CHECK", slots, f"fault={cause}")
        check(drop, "LOCKED", f"fault={cause}", "after=4")
        check(back, "ACK", "first=4103", f"fault={cause}", write="W1/0/528391")
    check(drop, "CALL", "fault=call", "after=4")
    check(back, "CALL", "fault=call", "after=2", "first=4103")
    check(back, "CHANGED", "first=4102")
    check(back, "CHANGED", "firstId=17923", "first=4103")
    check(back, "CHANGED", "firstId=-1")
    check(back, "ACK", "otherId=-1", "first=4103", "active=-1", write="W1/0/528391")
    check(back, "ACK", "other=0", "first=4103", "active=53428", write="W1/0/528391")
    check(f"RESTORE 2 {other} 528391 4103", "ACK", "other=528391", write="W2/0/4103")

    # Raw old LTE_CA, LTE and satellite bits survive. Only the LTE alias
    # may differ on readback. Any other external edit cancels the write.
    ca = f"SET 1 {first} 790535 266247 {other} 4103"
    check(ca, "ACK", "first=790535", write="W1/0/266247")
    check(ca, "ACK", "first=790535", "fault=folded", "after=3", write=w1)
    check(ca, "ACK", "first=786439", write="W1/0/262151")
    check(ca, "CHANGED", "first=786438")
    check(f"RESTORE 1 {first} 266247 790535", "ACK", "first=4103", write="W1/0/790535")
    check(f"SET 1 {first} 1576967 1052679 {other} 4103", "ACK", "first=1576967",
          write="W1/0/1052679")

    for frame in ("", drop, drop + "\n\n", drop + "\nREAD\n", drop + "\r\n", "READ\x00\n",
                  "!" * 512 + "\n", "读\n", "SET\n", "SET 0\n", "RESTORE 1\n", "DISABLE\n"):
        check(frame, "INVALID", raw=True)
    for frame in (drop + " ", drop.replace("SET 1", "SET 3"), drop.replace(first, "AA"),
                  drop.replace("528391", "0528391"), drop.replace(other, first), back + " - 0",
                  "READ ", "SET", "CHECK 1", drop.replace("4103", "-1")):
        check(frame, "INVALID")
    check(drop.replace("528391", "2097152"), "MASK_INVALID")
    check(drop.replace("528391", "528390"), "MASK_INVALID")
    check(f"SET 1 {first} 524295 7 - 0", "MASK_INVALID")
    check("READ", "INVALID", argv=("READ",))

    root = tmp / "arrays"
    compile_bridge(root, arrays=True)
    check_topology(31)
    for sdk in (31, 32, 33):
        check("READ", slots, f"sdk={sdk}")
        check("MAP", "MAP 1 2 " + slots, f"sdk={sdk}")
        check(drop, "ACK", f"sdk={sdk}", write=w1)
        check(enable, "ACK", f"sdk={sdk}", write=w2)
    check("READ", slots.replace("1 2", "0 2").replace(a, "ABSENT"), "sdk=33", "fault=empty")
    check("READ", slots.replace("1 2", "0 2").replace(a, "AMBIGUOUS"), "sdk=33", "fault=multiple")
    check(drop, "AMBIGUOUS", "sdk=33", "fault=multiple")
    check(f"SET 2 {other} 4103 528391 - 0", "ACK", "sdk=32", "firstId=-1", write=w2)
    check(f"SET 2 {other} 4103 528391 - 0", "VOLATILE", "sdk=32", "firstId=-1",
          "fault=multiple", "after=2")
    root = tmp / "readonly"
    compile_bridge(root, readonly=True)
    check("READ", slots.replace("OK", "READONLY"))
    check("MAP", "TOPOLOGY")
    check(drop, "UNAVAILABLE")
    print(f"RadioCards JVM mock passed {count} cases")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="hnc-cards-") as temp:
        run(Path(temp))
