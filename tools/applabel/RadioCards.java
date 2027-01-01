// SPDX-License-Identifier: GPL-3.0-only
package io.hnc.applabel;

import android.app.KeyguardManager;
import android.content.Context;
import android.os.Build;
import android.os.IBinder;
import android.os.Looper;
import android.os.UserManager;
import android.telephony.TelephonyManager;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Collection;
import java.util.Objects;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

/**
 * One private request over a pipe from hnc_httpd. The caller owns consent,
 * timing, recovery and readback. ACK never means that a network was acquired.
 * Only an explicitly selected, freshly rechecked logical slot can be written.
 */
public final class RadioCards {
    private static final long LTE = TelephonyManager.NETWORK_TYPE_BITMASK_LTE;
    @SuppressWarnings("deprecation")
    private static final long LTE_CA = TelephonyManager.NETWORK_TYPE_BITMASK_LTE_CA;
    private static final long NR = TelephonyManager.NETWORK_TYPE_BITMASK_NR;
    private static final int USER = TelephonyManager.ALLOWED_NETWORK_TYPES_REASON_USER;
    private static final String DIGEST = "[0-9a-f]{64}";
    private final Context context;
    private final Class<?> subType, phoneType;
    private final Object subs, phone;
    private final Method forward, reverse, phoneId, getter, setter;
    private final String setterPackage;

    static final class Stop extends Exception {
        final String code;
        Stop(String code) { this.code = code; }
    }

    // Match TelephonyManager's LTE_CA alias handling for comparison only.
    // Preserve the raw preference in the journal, including NB_IOT_NTN.
    private static long canonical(long mask) {
        return (mask & LTE_CA) == 0 ? mask : (mask & ~LTE_CA) | LTE;
    }

    private static boolean valid(long mask) {
        return mask > 0 && mask <= 0x1fffffL;
    }

    private static long parseMask(String value) throws Stop {
        if (!value.matches("[1-9][0-9]{0,6}")) throw new Stop("INVALID");
        long mask = Long.parseLong(value);
        if (!valid(mask)) throw new Stop("MASK_INVALID");
        return mask;
    }

    static final class Request {
        boolean dispatched;
        final boolean recovery, withMap, rfMap, servingMap, ranges;
        RadioRanges expectedRange, targetRange;
        int changedRan;
        final int index;
        String binding, peer;
        long expected, target, peerMask;

        Request() throws Exception {
            StringBuilder line = new StringBuilder();
            for (;;) {
                int c = System.in.read();
                if (c == '\n') break;
                if (c < 32 || c > 126 || line.length() >= 2 * RadioRanges.LIMIT + 96)
                    throw new Stop("INVALID");
                line.append((char)c);
            }
            if (System.in.read() != -1) throw new Stop("INVALID");
            String[] f = line.toString().split(" ", -1);
            String op = f[0];
            servingMap = "SERVING_MAP".equals(op);
            rfMap = servingMap || "RF_MAP".equals(op);
            withMap = rfMap || "MAP".equals(op) || "RECOVER_MAP".equals(op);
            boolean rangeRead = "RANGES".equals(op) || "CHECK_RANGES".equals(op);
            ranges = rangeRead || "RANGE_SET".equals(op) || "RANGE_RESTORE".equals(op);
            recovery = "CHECK".equals(op) || "RESTORE".equals(op) || "RECOVER_MAP".equals(op)
                    || "CHECK_RANGES".equals(op) || "RANGE_RESTORE".equals(op);
            if (ranges) {
                if (f.length != (rangeRead ? 3 : 5) || !f[1].matches("[12]") || !f[2].matches(DIGEST))
                    throw new Stop("INVALID");
                index = Integer.parseInt(f[1]) - 1;
                binding = f[2];
                if (!rangeRead) {
                    expectedRange = RadioRanges.parse(f[3]);
                    targetRange = RadioRanges.parse(f[4]);
                    changedRan = recovery ? targetRange.narrowedBy(expectedRange)
                            : expectedRange.narrowedBy(targetRange);
                }
                return;
            }
            if (line.length() > 511) throw new Stop("INVALID");
            if (f.length == 1 && (withMap || "READ".equals(op) || "CHECK".equals(op))) {
                index = -1;
                return;
            }
            if (!(f.length == 5 && "RESTORE".equals(op) || f.length == 7 && "SET".equals(op))
                    || !f[1].matches("[12]") || !f[2].matches(DIGEST)) throw new Stop("INVALID");
            index = Integer.parseInt(f[1]) - 1;
            binding = f[2];
            expected = parseMask(f[3]);
            target = parseMask(f[4]);
            if ((expected ^ target) != NR || (expected & (LTE | LTE_CA)) == 0)
                throw new Stop("MASK_INVALID");
            if (!recovery) {
                if ("-".equals(f[5]) && "0".equals(f[6])) return;
                if (!f[5].matches(DIGEST) || f[5].equals(binding)) throw new Stop("INVALID");
                peer = f[5];
                peerMask = parseMask(f[6]);
            }
        }
    }

    private static Object service(String name, Class<?> type) throws Exception {
        Object binder = Class.forName("android.os.ServiceManager")
                .getMethod("getService", String.class).invoke(null, name);
        if (binder == null) throw new Stop("UNAVAILABLE");
        Object proxy = Class.forName(type.getName() + "$Stub")
                .getMethod("asInterface", IBinder.class).invoke(null, binder);
        if (proxy == null) throw new Stop("UNAVAILABLE");
        return proxy;
    }

    private RadioCards() throws Exception {
        if (Looper.getMainLooper() == null) Looper.prepareMainLooper();
        Class<?> at = Class.forName("android.app.ActivityThread");
        Object thread = at.getMethod("systemMain").invoke(null);
        context = (Context)at.getMethod("getSystemContext").invoke(thread);
        RadioPolicy.initializeTelephony();
        subType = Class.forName("com.android.internal.telephony.ISub");
        phoneType = Class.forName("com.android.internal.telephony.ITelephony");
        subs = service("isub", subType);
        phone = service("phone", phoneType);
        forward = subType.getMethod("getSubId", int.class);
        reverse = subType.getMethod("getSlotIndex", int.class);
        phoneId = subType.getMethod("getPhoneId", int.class);
        getter = phoneType.getMethod("getAllowedNetworkTypesForReason", int.class, int.class);
        if ((forward.getReturnType() != int.class && forward.getReturnType() != int[].class)
                || reverse.getReturnType() != int.class || phoneId.getReturnType() != int.class
                || getter.getReturnType() != long.class) throw new Stop("UNSUPPORTED");
        Method set = findSetter();
        setterPackage = set != null && set.getParameterTypes().length == 4
                ? context.getOpPackageName() : null;
        if (set != null && (set.getReturnType() != boolean.class
                || (set.getParameterTypes().length == 4 && (setterPackage == null || setterPackage.isEmpty()))))
            set = null;
        setter = set;
    }

    // Android 17 ITelephony.aidl adds callingPackage to this setter only.
    // Resolve the signature before dispatch. Never retry a failed write
    // through another overload, even if the service exposes both.
    private Method findSetter() {
        String name = "setAllowedNetworkTypesForReason";
        if (Build.VERSION.SDK_INT >= 37) {
            try {
                return phoneType.getMethod(name, int.class, int.class, long.class, String.class);
            } catch (NoSuchMethodException olderInterface) {
                // An older vendor interface may still use the three arguments.
            }
        }
        try {
            return phoneType.getMethod(name, int.class, int.class, long.class);
        } catch (NoSuchMethodException absent) {
            return null;
        }
    }

    private String guard(Request request) throws Stop {
        UserManager owner = context.getSystemService(UserManager.class);
        if (owner == null || !owner.isSystemUser() || !owner.isUserForeground()
                || !owner.isUserUnlocked()) throw new Stop("LOCKED");
        if (!request.recovery) {
            KeyguardManager lock = RadioPolicy.keyguardService(context);
            if (lock == null || lock.isDeviceLocked() || lock.isKeyguardLocked())
                throw new Stop("LOCKED");
        }
        // TelecomManager.isInCall() returns false on binder failure. Call
        // the same typed method directly to distinguish failure from idle.
        String state = !request.ranges && setter == null ? "READONLY" : "OK";
        try {
            Class<?> telecom = Class.forName("com.android.internal.telecom.ITelecomService");
            Method inCall = telecom.getMethod("isInCall", String.class, String.class);
            if (inCall.getReturnType() != boolean.class) state = "READONLY";
            else if ((Boolean)inCall.invoke(service(Context.TELECOM_SERVICE, telecom),
                    context.getOpPackageName(), context.getAttributionTag())) state = "CALL";
        } catch (Exception | LinkageError failure) {
            state = "READONLY";
        }
        // Only RF_MAP and SERVING_MAP use location access. Both must
        // pass the strict guard before sampling and before returning.
        // Never release a CALL/READONLY map to the RF worker.
        if (request.rfMap) {
            if (!"OK".equals(state)) throw new Stop("CALL".equals(state) ? "CALL" : "DENIED");
            try {
                String problem = RadioPolicy.locationAccess(context);
                if (problem != null) throw new Stop(problem);
            } catch (RuntimeException | LinkageError denied) {
                throw new Stop("DENIED");
            }
        } else if (request.index >= 0 && !"OK".equals(state)) {
            throw new Stop("CALL".equals(state) ? "CALL" : "UNAVAILABLE");
        }
        return state;
    }

    // Only the private pipe and the protected recovery record see this
    // continuity marker. It is not a credential or a permanent SIM identity.
    private static String binding(int index, int id) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(
                ("HNC-card/" + index + "/" + id).getBytes(StandardCharsets.US_ASCII));
        String hex = "0123456789abcdef";
        StringBuilder result = new StringBuilder(64);
        for (byte b : digest) result.append(hex.charAt((b >> 4) & 15)).append(hex.charAt(b & 15));
        return result.toString();
    }

    private static final class Slot {
        int id = -1, modem = -1;
        String issue, binding;
        long mask;

        boolean sameMapping(Slot other) {
            return id == other.id && modem == other.modem && Objects.equals(binding, other.binding)
                    && (binding != null || Objects.equals(issue, other.issue));
        }

        void check(String hash, long expected) throws Stop {
            if (hash == null) {
                if (!"ABSENT".equals(issue)) throw new Stop("CHANGED");
            } else {
                if (issue != null && !"ABSENT".equals(issue)) throw new Stop(issue);
                if (!hash.equals(binding) || canonical(mask) != canonical(expected))
                    throw new Stop("CHANGED");
            }
        }
    }

    private void identify(int index, Slot s) throws Exception {
        Object value = forward.invoke(subs, index);
        if (forward.getReturnType() == int[].class) {
            // Android 12/13 can return null for a disabled or absent peer.
            int[] ids = (int[])value;
            if (ids != null && ids.length > 1) {
                s.issue = "AMBIGUOUS";
                return;
            }
            if (ids != null && ids.length == 1) s.id = ids[0];
        } else {
            s.id = (Integer)value;
        }
        if (s.id == -1) s.issue = "ABSENT";
        else if (s.id < 0 || s.id == Integer.MAX_VALUE || (Integer)reverse.invoke(subs, s.id) != index)
            s.issue = "AMBIGUOUS";
        else {
            // AOSP may read the default phone for an unmapped subscription.
            // Check modem mapping, but do not equate phone and slot numbers.
            s.modem = (Integer)phoneId.invoke(subs, s.id);
            if (s.modem < 0 || s.modem == Integer.MAX_VALUE) s.issue = "AMBIGUOUS";
            else s.binding = binding(index, s.id);
        }
    }

    private Slot[] mapping(boolean recovery) throws Exception {
        Slot a = new Slot(), b = new Slot();
        for (int i = 0; i < 2; i++) {
            Slot s = i == 0 ? a : b;
            try {
                identify(i, s);
            } catch (InvocationTargetException failure) {
                if (!recovery) throw failure;
                s.issue = "UNAVAILABLE";
            }
        }
        if ((a.id >= 0 && a.id == b.id) || (a.modem >= 0 && a.modem == b.modem))
            throw new Stop("AMBIGUOUS");
        return new Slot[] {a, b};
    }

    // The optional mapping is isolated from the USER preference path. Use
    // only ITelephony's slot/port indices. A port other than zero or two
    // logical slots sharing a physical slot would require MEP-aware routing.
    private int[] topology() throws Stop {
        int[] physical = new int[2]; // 1-based per logical slot, zero if unmapped
        try {
            if (Build.VERSION.SDK_INT < 33) {
                Method get = phoneType.getMethod("getSlotsMapping");
                if (get.getReturnType() != int[].class) throw new Stop("TOPOLOGY");
                int[] map = (int[])get.invoke(phone);
                if (map == null || map.length == 0 || map.length > 2) throw new Stop("TOPOLOGY");
                for (int i = 0; i < map.length; i++) {
                    if (map[i] < -1 || map[i] > 1) throw new Stop("TOPOLOGY");
                    physical[i] = map[i] + 1;
                }
            } else {
                Method get = phoneType.getMethod("getSlotsMapping", String.class);
                String pkg = context.getOpPackageName();
                if (pkg == null || pkg.isEmpty() || !Collection.class.isAssignableFrom(get.getReturnType()))
                    throw new Stop("TOPOLOGY");
                Collection<?> entries = (Collection<?>)get.invoke(phone, pkg);
                if (entries == null || entries.isEmpty() || entries.size() > 2)
                    throw new Stop("TOPOLOGY");
                Class<?> entry = Class.forName("android.telephony.UiccSlotMapping");
                Method logical = entry.getMethod("getLogicalSlotIndex");
                Method socket = entry.getMethod("getPhysicalSlotIndex");
                Method port = entry.getMethod("getPortIndex");
                for (Object row : entries) {
                    if (!entry.isInstance(row) || (Integer)port.invoke(row) != 0)
                        throw new Stop("TOPOLOGY");
                    int i = (Integer)logical.invoke(row), p = (Integer)socket.invoke(row);
                    if (i < 0 || i > 1 || p < 0 || p > 1 || physical[i] != 0)
                        throw new Stop("TOPOLOGY");
                    physical[i] = p + 1;
                }
            }
        } catch (ReflectiveOperationException | RuntimeException | LinkageError unavailable) {
            throw new Stop("TOPOLOGY");
        }
        if (physical[0] == physical[1]) throw new Stop("TOPOLOGY");
        return physical;
    }

    private String mapPrefix(int[] before, Slot[] slots) throws Stop {
        if (!Arrays.equals(before, topology())) throw new Stop("TOPOLOGY");
        for (int i = 0; i < 2; i++) {
            // A logical modem can be assigned to an empty physical socket.
            if ("ABSENT".equals(slots[i].issue)) before[i] = 0;
            else if (slots[i].issue != null || before[i] == 0) throw new Stop("TOPOLOGY");
        }
        if (before[0] == 0 && before[1] == 0) throw new Stop("TOPOLOGY");
        return "MAP " + before[0] + " " + before[1] + " ";
    }

    private int role(String method, Slot[] slots) {
        try {
            int id = (Integer)subType.getMethod(method).invoke(subs);
            for (int i = 0; i < 2; i++)
                if (slots[i].binding != null && id == slots[i].id) return i + 1;
        } catch (ReflectiveOperationException | RuntimeException | LinkageError unknown) {
            // Data roles are optional labels. Never use them to select a target.
        }
        return 0;
    }

    private void sample(Slot s, boolean recovery) throws Exception {
        if (s.issue != null) return;
        try {
            s.mask = (Long)getter.invoke(phone, s.id, USER);
            if (!valid(s.mask)) s.issue = "MASK_INVALID";
        } catch (InvocationTargetException failure) {
            Throwable cause = failure.getCause();
            if (cause instanceof SecurityException && !recovery) throw failure;
            s.issue = cause instanceof UnsupportedOperationException ? "UNSUPPORTED" : "UNAVAILABLE";
        }
    }

    // Do not let an optional binder stall a recovery read. This process
    // exits immediately after one reply, even if the binder fails to return.
    private static final class Links implements Callable<String[]> {
        final Slot[] slots;
        final Object phone;
        final Class<?> phoneType;

        Links(RadioCards reader, Slot[] slots) {
            this.phone = reader.phone;
            this.phoneType = reader.phoneType;
            this.slots = slots;
        }

        @Override public String[] call() {
            String[] values = {"NA", "NA"};
            for (int i = 0; i < 2; i++) {
                if (slots[i].binding == null) continue;
                try {
                    int value = (Integer)phoneType.getMethod("getDataStateForSubId", int.class)
                            .invoke(phone, slots[i].id);
                    if (value == TelephonyManager.DATA_CONNECTED) values[i] = "UP";
                    if (value == TelephonyManager.DATA_DISCONNECTED) values[i] = "DOWN";
                } catch (ReflectiveOperationException | RuntimeException | LinkageError unavailable) {
                    // An unreported data link is not a disconnected link.
                }
            }
            return values;
        }
    }

    private static <T> T optional(Callable<T> call, int millis, T fallback) {
        FutureTask<T> query = new FutureTask<>(call);
        Thread worker = new Thread(query, "hnc-phone-read");
        worker.setDaemon(true);
        worker.start();
        try {
            return query.get(millis, TimeUnit.MILLISECONDS);
        } catch (Exception unknown) {
            query.cancel(true);
            return fallback;
        }
    }

    // AOSP 12–17 exposes the ServiceState data network type for one
    // explicit subscription. It cannot establish SA/NSA or a serving cell.
    // Never fall back to a different subscription or the default phone.
    private static final class DataType implements Callable<Integer> {
        final RadioCards reader;
        final int id;

        DataType(RadioCards reader, int id) {
            this.reader = reader;
            this.id = id;
        }

        @Override public Integer call() throws Exception {
            Method read = reader.phoneType.getMethod("getDataNetworkTypeForSubscriber",
                    int.class, String.class, String.class);
            String pkg = reader.context.getOpPackageName();
            if (read.getReturnType() != int.class || pkg == null || pkg.isEmpty()) return 0;
            int type = (Integer)read.invoke(reader.phone, id, pkg, reader.context.getAttributionTag());
            if (type == 19) return TelephonyManager.NETWORK_TYPE_LTE; // hidden LTE_CA
            return type > 0 && type <= TelephonyManager.NETWORK_TYPE_NR ? type : 0;
        }
    }

    private int dataType(Slot slot) {
        if (slot.issue != null || slot.binding == null) return 0;
        return optional(new DataType(this, slot.id), 300, 0);
    }

    private static String dataLabel(int a, int b) {
        if (a == 0 || b == 0) return "NA";
        if (a != b) return "CHANGED";
        if (a == TelephonyManager.NETWORK_TYPE_NR) return "NR";
        if (a == TelephonyManager.NETWORK_TYPE_LTE) return "LTE";
        return "OTHER";
    }

    private String ranges(Request request) throws Exception {
        int target = request.index;
        Slot[] first = mapping(request.recovery);
        Slot selected = first[target];
        if (selected.issue != null && !"ABSENT".equals(selected.issue)) throw new Stop(selected.issue);
        if (!request.binding.equals(selected.binding)) throw new Stop("CHANGED");
        // A multi-ID peer (older ISub) might also contain the target. A
        // missing peer is valid and must not prevent recovery.
        String peer = first[1 - target].issue;
        if (!request.recovery && request.targetRange != null && peer != null && !"ABSENT".equals(peer))
            throw new Stop(peer);
        RadioRanges.Writer writer = request.targetRange == null ? null
                : new RadioRanges.Writer(context, selected.id);
        RadioRanges current = null;
        for (int i = 0; i < 2; i++) {
            RadioRanges observed = RadioRanges.read(phoneType, phone, selected.id);
            Slot[] after = mapping(request.recovery);
            if (!selected.sameMapping(after[target])
                    || (!request.recovery && !first[1 - target].sameMapping(after[1 - target]))
                    || (current != null && !current.wire.equals(observed.wire)))
                throw new Stop("VOLATILE");
            current = observed;
        }
        guard(request);
        if (current.wire.isEmpty()) throw new Stop("EMPTY");
        if (writer == null) return "RANGES " + current.wire;
        if (!current.wire.equals(request.expectedRange.wire)) {
            // A third stable table, independently read on the bound
            // subscription, means a later writer now owns selection.
            if (request.recovery && !current.wire.equals(request.targetRange.wire))
                throw new Stop("RANGE_REPLACED");
            throw new Stop("CHANGED");
        }
        return writer.send(selected.id, current, request);
    }

    private String execute(Request request) throws Exception {
        guard(request);
        if (request.ranges) return ranges(request);
        boolean read = request.index < 0;
        int[] physical = request.withMap ? topology() : null;
        Slot[] first = mapping(request.recovery);
        int active = read ? role("getActiveDataSubscriptionId", first) : 0;
        int preferred = read ? role("getDefaultDataSubId", first) : 0;
        int target = read ? 0 : request.index;
        // Recheck the target last. Recovery is independent of the peer's
        // current policy and of a change to the active or default data card.
        boolean peer = read || !request.recovery;
        if (peer) sample(first[1 - target], request.recovery);
        sample(first[target], request.recovery);
        int typeBefore = request.servingMap && active != 0 ? dataType(first[active - 1]) : 0;
        String[] links = read ? optional(new Links(this, first), 600, new String[] {"NA", "NA"}) : null;
        Slot[] second = mapping(request.recovery);
        if (peer) sample(second[1 - target], request.recovery);
        sample(second[target], request.recovery);
        int typeAfter = 0;
        // A changed data subscription takes precedence even when the
        // optional network-type read was unavailable or timed out.
        if (request.servingMap && active != 0 && !first[active - 1].sameMapping(second[active - 1]))
            throw new Stop("CHANGED");
        if (typeBefore != 0) {
            if (role("getActiveDataSubscriptionId", second) != active) throw new Stop("CHANGED");
            guard(request);
            typeAfter = dataType(second[active - 1]);
        }
        Slot[] last = mapping(request.recovery);
        for (int i = 0; i < 2; i++) {
            if (i != target && !peer) continue;
            Slot a = first[i], b = second[i], end = last[i];
            if (!a.sameMapping(b) || !b.sameMapping(end)
                    || canonical(a.mask) != canonical(b.mask) || !Objects.equals(a.issue, b.issue)) {
                // CHECK can still prove the other card safe to restore. An
                // unstable card is never returned with a usable binding.
                if (!read || !request.recovery) throw new Stop("VOLATILE");
                b.issue = "UNAVAILABLE";
            }
        }
        if (read) {
            if (active != role("getActiveDataSubscriptionId", last)) {
                if (request.servingMap) throw new Stop("CHANGED");
                active = 0;
            }
            if (preferred != role("getDefaultDataSubId", last)) {
                if (request.servingMap) throw new Stop("CHANGED");
                preferred = 0;
            }
            String prefix = request.withMap ? mapPrefix(physical, second) : "";
            StringBuilder row = new StringBuilder(prefix).append("CARDS ").append(active).append(' ')
                    .append(preferred).append(' ').append(guard(request));
            for (int i = 0; i < 2; i++) {
                Slot s = second[i];
                row.append(' ');
                if (s.issue != null) row.append(s.issue);
                else row.append(s.binding).append(',').append(s.mask).append(',').append(links[i]);
            }
            if (request.servingMap) row.append(' ').append(dataLabel(typeBefore, typeAfter));
            return row.toString();
        }
        Slot selected = second[target];
        // 两次稳定读数已核对订阅。将第三值与换卡、原值分别报告给恢复控制器。
        if (request.recovery && selected.issue == null && request.binding.equals(selected.binding)
                && canonical(selected.mask) != canonical(request.expected)
                && canonical(selected.mask) != canonical(request.target))
            throw new Stop("MASK_REPLACED");
        selected.check(request.binding, request.expected);
        if (peer) second[1 - target].check(request.peer, request.peerMask);
        guard(request);
        long mask = request.recovery ? request.target : selected.mask ^ NR;
        request.dispatched = true;
        boolean accepted = (Boolean)(setterPackage == null
                ? setter.invoke(phone, selected.id, USER, mask)
                : setter.invoke(phone, selected.id, USER, mask, setterPackage));
        return accepted ? "ACK" : "REJECTED";
    }

    public static void main(String[] args) {
        String result;
        Request request = null;
        try {
            if (args.length != 0) throw new Stop("INVALID");
            if (android.os.Process.myUid() != 0) throw new Stop("DENIED");
            request = new Request();
            int api = Build.VERSION.SDK_INT;
            if (api == 29 || api == 30) throw new Stop("LEGACY");
            if (api < 31 || api > 37) throw new Stop("UNSUPPORTED");
            result = new RadioCards().execute(request);
        } catch (Stop stop) {
            result = stop.code;
        } catch (Throwable failure) {
            Throwable cause = failure instanceof InvocationTargetException ? failure.getCause() : failure;
            if (cause instanceof SecurityException) result = "DENIED";
            else if (cause instanceof UnsupportedOperationException
                    || cause instanceof NoSuchMethodException || cause instanceof LinkageError
                    || cause instanceof ClassNotFoundException) result = "UNSUPPORTED";
            else result = "UNAVAILABLE";
        }
        // Distinguish an exception during the last GET from the exact same
        // exception thrown after dispatch. Never infer ownership from a
        // coincidental match when no setter was called.
        if (request != null && request.index >= 0 && (!request.ranges || request.targetRange != null)
                && !request.dispatched) result = "NOT_SENT " + result;
        byte[] line = (result + "\n").getBytes(StandardCharsets.US_ASCII);
        System.out.write(line, 0, line.length);
        System.out.flush();
        System.exit(result.startsWith("CARDS ") || result.startsWith("MAP ")
                || result.startsWith("RANGES ") || result.equals("ACK") ? 0 : 1);
    }
}
