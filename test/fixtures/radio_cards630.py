# SPDX-License-Identifier: GPL-3.0-only
"""JVM doubles for RadioCards. Run python3 -B test/fixtures/radio_cards630.py.
No real phone, commands or network. Only the fake service emits a test trace.
"""

import hashlib
from pathlib import Path
import subprocess
import tempfile

from radio_policy630 import STUBS, HELPER


def compile_bridge(root, arrays=False, readonly=False, setter_shape="legacy", data_shape="typed"):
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
    # A permission check on any other path (especially recovery) is a
    # regression even if the bridge catches its exception and succeeds.
    classes[context] = classes[context].replace(
        "public int checkSelfPermission(String name) {", """
        private static void checkRF() {
            if (!Boolean.getBoolean("rfRequest")) {
                System.err.print("unexpected location lookup");
                throw new AssertionError();
            }
        }
        public int checkSelfPermission(String name) {
            checkRF();
            if (fault("permissionDenied")) throw new SecurityException("private-permission");
        """).replace(
        "public <T> T getSystemService(Class<T> c) {", """
        public <T> T getSystemService(Class<T> c) {
            if (c == android.location.LocationManager.class) {
                checkRF();
                if (fault("locationFailure")) throw new IllegalStateException("private-service");
                if (fault("locationABI")) throw new NoSuchMethodError("private-api");
            }
        """)
    tm = "android.telephony.TelephonyManager"
    classes[tm] = classes[tm].replace("public class TelephonyManager {", """public class TelephonyManager {
        public static final int NETWORK_TYPE_LTE = 13, NETWORK_TYPE_NR = 20;
        public static final int DATA_CONNECTED = 2, DATA_DISCONNECTED = 0;""")
    # The typed framework wrapper binds an explicit subscription. No
    # implicit/default manager or no-callback overload is permitted.
    range_setter = """
        public void setSystemSelectionChannels(java.util.List<RadioAccessSpecifier> rows) {
            System.err.print("unexpected fire-and-forget");
            throw new AssertionError();
        }
        public void setSystemSelectionChannels(java.util.List<RadioAccessSpecifier> rows,
                java.util.concurrent.Executor executor, java.util.function.Consumer<Boolean> result) {
            if (reads != 2 || bound != Integer.getInteger("sub", 14921))
                throw new AssertionError();
            System.err.print("S" + (bound == 14921 ? "1" : "2"));
            for (RadioAccessSpecifier row : rows) {
                System.err.print("/" + row.getRadioAccessNetwork()
                    + java.util.Arrays.toString(row.getBands())
                    + java.util.Arrays.toString(row.getChannels()));
            }
            if (fault("rangeDenied")) throw new SecurityException("private-set");
            if (fault("rangeLost")) throw new IllegalStateException("private-set");
            if (fault("rangeSilent")) return;
            if (fault("rangeNull")) { result.accept(null); return; }
            if (fault("rangeRace")) { result.accept(false); result.accept(true); return; }
            new Thread(() -> executor.execute(() -> result.accept(!fault("refuse")))).start();
        }"""
    if setter_shape == "badreturn":
        range_setter = """
        public int setSystemSelectionChannels(java.util.List<RadioAccessSpecifier> rows,
                java.util.concurrent.Executor executor, java.util.function.Consumer<Boolean> result) {
            throw new AssertionError();
        }"""
    classes[tm] = classes[tm].rstrip()[:-1] + range_setter + "}"
    classes["android.telephony.RadioAccessSpecifier"] = """
    public final class RadioAccessSpecifier {
        private final int ran;
        private final int[] bands, channels;
        public RadioAccessSpecifier(int ran, int[] bands, int[] channels) {
            this.ran = ran; this.bands = bands; this.channels = channels;
        }
        public int getRadioAccessNetwork() { return ran; }
        public int[] getBands() { return bands == null ? null : bands.clone(); }
        public int[] getChannels() { return channels == null ? null : channels.clone(); }
        @Override public String toString() { throw new AssertionError(); }
    }"""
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
    range_getter = """
        public java.util.List<?> getSystemSelectionChannels(int id) {
            if (id != Integer.getInteger("sub", 14921)) throw new AssertionError();
            slot(id);
            int n = ++android.telephony.TelephonyManager.reads;
            String code = System.getProperty("table", "normal");
            if (n > 1) code = System.getProperty("again", code);
            switch (code) {
                case "throw": throw new IllegalStateException("private-get");
                case "noPackage": throw new NullPointerException("private-name");
                case "denied": throw new SecurityException("private-sub");
                case "unsupported": throw new UnsupportedOperationException("private-modem");
                case "null": return null;
                case "empty": return java.util.Collections.emptyList();
                case "bad": return java.util.Arrays.asList("private-row");
                case "nullitem": return java.util.Collections.singletonList(null);
                case "negative": return one(3, new int[]{1}, new int[]{-1});
                case "nullbands": return one(6, null, new int[]{});
                case "emptybands": return one(6, new int[]{}, null);
                case "zero": return one(1, new int[]{0}, null);
                case "hidl": return one(4, new int[]{78}, null);
                case "max": return one(3, new int[]{1,2,3,4,5,6,7,8}, null);
                case "many": return one(6, new int[]{1,2,3,4,5,6,7,8,9}, null);
                case "manyLTE": return java.util.Arrays.asList(row(6,78),
                        row(3,1,2,3,4,5,6,7,8,9));
                case "manyChannels": return one(6, new int[]{1}, new int[33]);
                case "dupband": return one(6, new int[]{1,2,1}, null);
                case "dupchannel": return one(3, new int[]{1}, new int[]{0,1,0});
                case "dup": return java.util.Arrays.asList(row(6, 78), row(6, 41));
                case "only": return one(3, new int[]{1}, new int[]{0});
                case "band3": return java.util.Arrays.asList(row(6,78), row(3,3));
                case "earfcn": return java.util.Arrays.asList(row(6,78),
                    new RadioAccessSpecifier(3, new int[]{3}, new int[]{1212}));
                case "lte": return java.util.Arrays.asList(
                    row(6,78,41), new RadioAccessSpecifier(3, new int[]{1}, new int[]{0}), row(1,2,1));
                case "nr": return java.util.Arrays.asList(row(6,78), row(3,41,3,1), row(1,2,1));
                case "sorted": return java.util.Arrays.asList(row(1,1,2), row(3,1,3,41), row(6,41,78));
                case "all": return java.util.Arrays.asList(row(2,1), row(1,2,1),
                    new RadioAccessSpecifier(3, new int[]{1}, new int[]{2,0,1}), row(6,78,41));
                default: return java.util.Arrays.asList(row(6,78,41), row(3,41,3,1), row(1,2,1));
            }
        }
        java.util.List<?> one(int rat, int[] bands, int[] channels) {
            return java.util.Arrays.asList(new RadioAccessSpecifier(rat, bands, channels));
        }
        RadioAccessSpecifier row(int rat, int... bands) {
            return new RadioAccessSpecifier(rat, bands, null);
        }"""
    if setter_shape == "both":
        range_getter = ""  # No typed GET on this double.
    # Trace only the queried logical slot, including on optional failures.
    # A missing method must not trigger an implicit/default phone read.
    data_getter = """
        int typeReads;
        public int getDataNetworkTypeForSubscriber(int id, String pkg, String tag) throws Exception {
            System.err.print(id == ISub.a ? "a" : id == ISub.b ? "b" : "?");
            if (!"owner".equals(pkg) || tag != null) throw new AssertionError();
            String type = System.getProperty("rat", "20");
            if (++typeReads == 2) {
                type = System.getProperty("againRat", type);
                String late = System.getProperty("lateFault");
                if (late != null) System.setProperty("fault", late);
            }
            switch (type) {
                case "denied": throw new SecurityException("private-type");
                case "abi": throw new NoSuchMethodError("private-api");
                case "stall": Thread.sleep(20000); return 13;
                default: return Integer.parseInt(type);
            }
        }"""
    if data_shape == "missing":
        data_getter = ""
    if data_shape == "boxed":
        data_getter = data_getter.replace("public int getData", "public Integer getData")
    classes["com.android.internal.telephony.ITelephony"] = """
    import static android.content.Context.fault;
    import android.telephony.UiccSlotMapping;
    import android.telephony.RadioAccessSpecifier;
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
        public int getDataNetworkType(String pkg, String tag) {
            System.err.print("unexpected implicit query");
            throw new AssertionError();
        }
    """ + setter + topology + range_getter + data_getter + "}"
    sources = [HELPER, HELPER.with_name("RadioCards.java"), HELPER.with_name("RadioRanges.java")]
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
    def check(request, expected, *options, write="", reads="", raw=False, argv=(), malformed=False):
        nonlocal count
        count += 1
        row = request if raw else request + "\n"
        rf = row in ("RF_MAP\n", "SERVING_MAP\n") and not argv
        cmd = ["java", "-cp", root, "-Dtyped=true", "-Dsdk=36", f"-DrfRequest={str(rf).lower()}",
               *("-D" + p for p in options),
               "io.hnc.applabel.RadioCards", *argv]
        result = subprocess.run(cmd, input=row, encoding="utf-8", capture_output=True, timeout=6)
        got = result.returncode, result.stdout, result.stderr
        # A parsed write which never reached the fake setter must say so.
        # In particular identical permission/transport errors before and
        # after the setter carry different evidence about ownership.
        if (request.startswith(("SET ", "RESTORE ", "RANGE_SET ", "RANGE_RESTORE "))
                and not write and "uid=2000" not in options and expected != "INVALID" and not malformed):
            expected = "NOT_SENT " + expected
        want = (0 if expected.startswith(("CARDS ", "MAP ", "RANGES ")) or expected == "ACK" else 1,
                expected + "\n", reads + write)
        if got != want:
            raise AssertionError((request, options, got, want))

    base = "1:1,2:-;3:1,3,41:-;6:41,78:-"
    nr = base.replace("6:41,78", "6:78")
    lte = base.replace("3:1,3,41:-", "3:1:0")
    read_ranges = f"RANGES 1 {first}"
    narrow = f"RANGE_SET 1 {first} {base} {nr}"
    undo = f"RANGE_RESTORE 1 {first} {nr} {base}"
    nr_trace = "S1/6[78][]/3[41, 3, 1]null/1[2, 1]null"
    restore_trace = "S1/6[41, 78][]/3[41, 3, 1]null/1[2, 1]null"

    serving = "SERVING_MAP"
    mapped = "MAP 1 2 " + slots
    for shape in ("android17", "both"):
        root = tmp / shape
        compile_bridge(root, setter_shape=shape, data_shape="typed" if shape == "android17" else "missing")
        check("READ", slots, "sdk=37")
        check("READ", slots.replace("OK", "READONLY"), "sdk=37", "pkg=")
        check("RF_MAP", "DENIED", "sdk=37", "pkg=")
        check(drop, "UNAVAILABLE", "sdk=37", "pkg=")
        check(drop, "ACK", "sdk=37", write="P" + w1)
        check(enable, "ACK", "sdk=37", write="P" + w2)
        check(back, "ACK", "sdk=37", "first=4103", write="PW1/0/528391")
        check(back, "CALL", "sdk=37", "first=4103", "fault=call")
        for problem, result in (("refuse", "REJECTED"), ("lostAck", "UNAVAILABLE"),
                                ("setDenied", "DENIED")):
            check(drop, result, "sdk=37", "fault=" + problem, write="P" + w1)
        if shape == "android17":
            check(serving, mapped + " NR", "sdk=37", reads="aa")
            check(narrow, "ACK", "sdk=37", write=nr_trace)
        if shape == "both":
            check(serving, mapped + " NA", "sdk=37")
            check(read_ranges, "UNSUPPORTED", "sdk=37")
            check(narrow, "UNSUPPORTED", "sdk=37")
            check(drop, "ACK", "sdk=36", write=w1)
    root = tmp / "badreturn"
    compile_bridge(root, setter_shape="badreturn")
    check("READ", slots.replace("OK", "READONLY"), "sdk=37")
    check(drop, "UNAVAILABLE", "sdk=37")
    check(narrow, "UNSUPPORTED")
    root = tmp / "boxed"
    compile_bridge(root, data_shape="boxed")
    check(serving, mapped + " NA")
    root = tmp / "modern"
    compile_bridge(root)

    # Range frames stay on one explicit subscription, including on DSDS
    # where active and default differ. Only canonical rows cross the pipe.
    check(read_ranges, "RANGES " + base, "again=sorted", "fault=locationOff")
    check(read_ranges, "RANGES 1:1,2:-;2:1:-;3:1:0,1,2;6:41,78:-", "table=all")
    check(read_ranges, "RANGES 3:1:0", "table=only")
    check(read_ranges, "EMPTY", "table=empty")
    check(read_ranges, "UNAVAILABLE", "table=null")
    check(read_ranges, "RANGE_STATE", "table=throw")
    check(read_ranges, "RANGE_FRAMEWORK", "table=noPackage")
    check("CHECK_" + read_ranges, "RANGE_STATE", "table=throw")
    check(narrow, "RANGE_STATE", "table=throw")
    check(narrow, "RANGE_FRAMEWORK", "table=noPackage")
    check(narrow, "UNAVAILABLE", "table=null")
    check(narrow, "DENIED", "table=denied")
    check(read_ranges, "DENIED", "table=denied")
    check(read_ranges, "RANGES 3:1,2,3,4,5,6,7,8:-", "table=max")
    for request in (read_ranges, "CHECK_" + read_ranges, narrow, undo):
        for table in ("many", "manyLTE"):
            check(request, "RANGE_WIDE", "table=" + table)
            check(request, "RANGE_WIDE", "again=" + table)
    # The diagnostic is for service responses. Caller input stays INVALID.
    for request in (narrow, undo):
        check(request.replace("3:1,3,41:-", "3:1,2,3,4,5,6,7,8,9:-", 1), "INVALID")
        check(request.replace("6:78:-", "6:1,2,3,4,5,6,7,8,9:-"), "INVALID")
    for table in ("bad", "unsupported", "nullitem", "negative", "zero", "nullbands",
                  "emptybands", "hidl", "manyChannels", "dup", "dupband", "dupchannel"):
        check(read_ranges, "UNSUPPORTED", "table=" + table)
    for request in (read_ranges, narrow):
        check(request, "VOLATILE", "again=nr")
        check(request, "VOLATILE", "table=empty", "again=normal")
        check(request, "VOLATILE", "again=empty")
        check(request, "VOLATILE", "after=2", "fault=swap")
        check(request, "CHANGED", "firstId=29147")
        check(request, "AMBIGUOUS", "fault=sharedModem")
        check(request, "DENIED", "uid=2000")
        check(request, "CALL", "fault=call")
        check(request, "LOCKED", "fault=keyguard")
        check(request, "LOCKED", "after=2", "fault=locked")
        check(request, "LEGACY", "sdk=30")
        check(request, "UNSUPPORTED", "sdk=38")
    check("CHECK_" + read_ranges, "RANGES " + base, "fault=keyguard")
    check("CHECK_" + read_ranges, "LOCKED", "fault=booting")
    check(narrow, "ACK", "active=53428", "preferred=14921", write=nr_trace)
    check(narrow, "ACK", "otherId=-1", write=nr_trace)
    check(narrow, "CHANGED", "table=nr")
    check(narrow, "CHANGED", "fault=wrong")
    check(narrow, "CHANGED", "fault=wrong", "after=2")
    check(narrow, "UNAVAILABLE", "fault=nophone")
    check(narrow, "CALL", "fault=call", "after=2")
    check(narrow, "EMPTY", "table=empty")
    check(narrow, "ACK", "fault=permission", write=nr_trace)
    check(narrow, "ACK", "fault=locationOff", write=nr_trace)
    for mode, result in (("rangeSilent", "TIMEOUT"), ("rangeNull", "UNAVAILABLE"),
                         ("rangeRace", "REJECTED"), ("refuse", "REJECTED"),
                         ("rangeDenied", "DENIED"), ("rangeLost", "UNAVAILABLE")):
        check(narrow, result, "fault=" + mode, write=nr_trace)
    check(undo, "ACK", "table=nr", "fault=locked", write=restore_trace)
    check(undo, "ACK", "table=nr", "fault=peerUnavailable", write=restore_trace)
    check(undo, "CHANGED", "table=nr", "firstId=8130")
    check(undo, "CHANGED", "table=normal")
    check(undo, "RANGE_REPLACED", "table=lte")
    check(undo, "VOLATILE", "table=nr", "again=lte")
    check(undo, "CALL", "table=nr", "fault=call")
    check(undo, "LOCKED", "table=nr", "fault=profile")
    # A single LTE band can still be narrowed by adding one channel.
    # Preserve the untouched NR row, including order and null channels.
    band, channel = "3:3:-;6:78:-", "3:3:1212;6:78:-"
    apply_channel = f"RANGE_SET 1 {first} {band} {channel}"
    check(apply_channel, "ACK", "table=band3", write="S1/6[78]null/3[3][1212]")
    check(apply_channel, "REJECTED", "table=band3", "fault=refuse",
          write="S1/6[78]null/3[3][1212]")
    check(f"RANGE_RESTORE 1 {first} {channel} {band}", "ACK", "table=earfcn",
          write="S1/6[78]null/3[3][]")
    for which, binding in ((1, first), (2, other)):
        target = "sub=" + ("14921" if which == 1 else "53428")
        check(f"RANGES {which} {binding}", "RANGES " + base, target)
        check(f"RANGE_SET {which} {binding} {base} {lte}", "ACK", target,
              write=f"S{which}/6[78, 41]null/3[1][0]/1[2, 1]null")
        check(f"RANGE_RESTORE {which} {binding} {lte} {base}", "ACK", "table=lte", target,
              write=f"S{which}/6[78, 41]null/3[1, 3, 41][]/1[2, 1]null")
    for invalid in (narrow + " ", read_ranges + " extra", "RANGES", "CHECK_RANGES",
                    narrow.replace(first, "ABC"), narrow.replace("SET 1", "SET 3"),
                    narrow.replace("SET", "RESTORE"), undo.replace("RESTORE", "SET"),
                    f"RANGE_SET 1 {first} {lte} 1:1,2:-;3:1:1;6:41,78:-",
                    f"RANGE_SET 1 {first} {base} " + "7" * 2049, narrow + "\nRANGES"):
        check(invalid, "INVALID")
    for bad in ("", base, base + ";", base + ";6:78:-", base + ";2:1:-",
                nr.replace("1:1,2", "1:1"), nr.replace("1:1,2", "1:1,1"),
                nr.replace("1:1,2", "1:2,1"), base.replace("1:1,2", "1:1"),
                base.replace("3:1,3,41", "3:1,41,3"), nr.replace("6:78", "6:0"),
                nr.replace("6:78", "6:79"), nr.replace("6:78", "6:078"),
                nr.replace("6:78", "6:78,"), nr.replace("6:78:-", "6:78:-1"),
                nr.replace("6:78:-", "6:78:0,1"), nr.replace("6:78:-", "6:78:2147483648"),
                base.replace("6:41,78:-", "6:41,78:1"), nr.replace("6:78", "6:"),
                nr.replace("3:1,3,41", "3:3,41"), "3:1,3,41:-;6:78:-", "6:78:-;3:1,3,41:-;1:1,2:-"):
        check(f"RANGE_SET 1 {first} {base} {bad}", "INVALID")

    def check_topology(sdk):
        api = f"sdk={sdk}"
        check("MAP", "MAP 1 2 " + slots, api, "map=around")
        check("MAP", "MAP 2 1 " + slots, api, "map=swap")
        # Active and preferred are deliberately different. RF_MAP uses
        # the exact same mapping frame without any RF identifiers.
        check("RF_MAP", "MAP 2 1 " + slots, api, "map=swap")
        check("RF_MAP", "MAP 1 0 " + slots.replace("1 2", "1 0").replace(b, "ABSENT"),
              api, "otherId=-1")
        check("RF_MAP", "TOPOLOGY", api, "fault=missingMask")
        check("RF_MAP", "TOPOLOGY", api, "map=change")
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

    # Location is required only for explicit, argument-free RF queries.
    # Fail before touching topology, then recheck after both preference reads.
    for fault, expected in (
            ("profile", "LOCKED"), ("background", "LOCKED"), ("booting", "LOCKED"),
            ("locked", "LOCKED"), ("keyguard", "LOCKED"), ("call", "CALL"),
            ("security", "DENIED"), ("unavailable", "DENIED"),
            ("permission", "DENIED"), ("permissionDenied", "DENIED"),
            ("locationOff", "LOCATION_OFF"), ("locationFailure", "DENIED"),
            ("locationABI", "DENIED")):
        check("RF_MAP", expected, f"fault={fault}", "map=denied")
        check("RF_MAP", expected, f"fault={fault}", "after=4")
        check(serving, expected, f"fault={fault}", "map=denied")
        check(serving, expected, f"fault={fault}", "after=4", reads="a")
        check(serving, expected, f"lateFault={fault}", reads="aa")
    check("RF_MAP", "LOCATION_OFF", "missing=LocationManager")
    check("RF_MAP", "DENIED", "fault=missing-telecom")
    check("RF_MAP", "DENIED", "uid=2000")
    check("RF_MAP", "MAP 1 2 " + slots, "sdk=37", "map=reorder")
    for sdk in (29, 30):
        check("RF_MAP", "LEGACY", f"sdk={sdk}")
    for request in ("RF_MAP 1", "RF_MAP ", "RF_MAP\nMAP", "RECOVER_RF_MAP"):
        check(request, "INVALID")
    check("RF_MAP", "INVALID", argv=("MAP",))
    for frame in (serving + " 1", serving + " ", serving + "\nMAP", "RECOVER_SERVING_MAP"):
        check(frame, "INVALID")
    check(serving, "INVALID", argv=("MAP",))
    check(serving, "DENIED", "uid=2000")
    check(serving, "DENIED", "fault=missing-telecom")
    for sdk in (29, 30):
        check(serving, "LEGACY", f"sdk={sdk}")
    check(serving, "UNSUPPORTED", "sdk=38")

    # Never infer a RAT from preferences, the default data card, or a
    # different logical slot. Distinguish a type change from a role change.
    for start, end, label in ((20, 20, "NR"), (13, 13, "LTE"), (19, 13, "LTE"),
                              (18, 18, "OTHER"), (1, 1, "OTHER"), (20, 13, "CHANGED"),
                              (2, 3, "CHANGED"), (13, 0, "NA"), (20, "denied", "NA"),
                              (13, "stall", "NA")):
        check(serving, mapped + " " + label, f"rat={start}", f"againRat={end}", reads="aa")
    for missing in ("denied", "abi", "stall", "0", "-1", "21", "71355"):
        check(serving, mapped + " NA", "rat=" + missing, reads="a")
    check(serving, mapped.replace("CARDS 1 2", "CARDS 0 2") + " NA", "fault=noActive")
    check(serving, mapped.replace("CARDS 1 2", "CARDS 0 2") + " NA", "active=-1")
    check(serving, f"MAP 2 1 CARDS 2 1 OK {a} {b} LTE",
          "active=53428", "preferred=14921", "map=swap", "rat=13", reads="bb")
    check(serving, f"MAP 0 1 CARDS 2 2 OK ABSENT {b} NR",
          "firstId=-1", "map=only2", "active=53428", reads="bb")
    check(serving, "CHANGED", "fault=changeActive", "after=2", reads="a")
    check(serving, "CHANGED", "fault=changeActive", "after=2", "rat=0", reads="a")
    check(serving, "CHANGED", "fault=swap", "after=2", reads="a")
    for missing in ("0", "denied", "stall"):
        check(serving, "CHANGED", "fault=swap", "after=2", "rat=" + missing, reads="a")
    for fault in ("changeActive", "changeDefault"):
        check(serving, "CHANGED", "lateFault=" + fault, reads="aa")
    check(serving, "TOPOLOGY", "map=change", reads="aa")
    check(serving, "VOLATILE", "fault=changed", "after=3", reads="aa")
    check("RF_MAP", mapped.replace("CARDS 1 2", "CARDS 0 2"), "fault=changeActive", "after=2")
    check("RF_MAP", mapped.replace("CARDS 1 2", "CARDS 1 0"), "fault=changeDefault", "after=2")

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
        check("RF_MAP", "MAP 1 2 " + slots, f"sdk={sdk}", "cold=true")
        check(serving, mapped + " NR", f"sdk={sdk}", "cold=true", reads="aa")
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
        check(drop, "DENIED", f"fault={cause}")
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
    check(back, "MASK_REPLACED", "first=4102")
    check(back, "CHANGED", "first=528391")
    check(back, "CHANGED", "first=790535")
    check(back, "CHANGED", "firstId=17923", "first=4102")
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
    check(drop.replace("528391", "2097152"), "MASK_INVALID", malformed=True)
    check(drop.replace("528391", "528390"), "MASK_INVALID", malformed=True)
    check(f"SET 1 {first} 524295 7 - 0", "MASK_INVALID", malformed=True)
    check("READ", "INVALID", argv=("READ",))

    root = tmp / "arrays"
    compile_bridge(root, arrays=True)
    check_topology(31)
    check(read_ranges, "RANGES " + base, "sdk=31")
    check(narrow, "ACK", "sdk=32", write=nr_trace)
    check(narrow, "AMBIGUOUS", "sdk=33", "fault=multiple")
    check(f"RANGE_SET 2 {other} {base} {nr}", "AMBIGUOUS", "sdk=33", "fault=multiple", "sub=53428")
    check(f"RANGE_SET 2 {other} {base} {nr}", "ACK", "sdk=33", "firstId=-1", "sub=53428",
          write=nr_trace.replace("S1", "S2"))
    for sdk in (31, 32, 33):
        check("READ", slots, f"sdk={sdk}")
        check("MAP", "MAP 1 2 " + slots, f"sdk={sdk}")
        check("RF_MAP", "MAP 1 2 " + slots, f"sdk={sdk}")
        check(serving, mapped + " LTE", f"sdk={sdk}", "rat=13", reads="aa")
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
    check("RF_MAP", "DENIED")
    check(serving, "DENIED")
    check(drop, "UNAVAILABLE")
    check(read_ranges, "RANGES " + base)
    check(narrow, "ACK", write=nr_trace)
    print(f"RadioCards JVM mock passed {count} cases")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="hnc-cards-") as temp:
        run(Path(temp))
