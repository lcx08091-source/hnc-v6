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

    private static final class Stop extends Exception {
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

    private static final class Request {
        final boolean recovery;
        final int index;
        String binding, peer;
        long expected, target, peerMask;

        Request() throws Exception {
            StringBuilder line = new StringBuilder();
            for (;;) {
                int c = System.in.read();
                if (c == '\n') break;
                if (c < 32 || c > 126 || line.length() >= 511) throw new Stop("INVALID");
                line.append((char)c);
            }
            if (System.in.read() != -1) throw new Stop("INVALID");
            String[] f = line.toString().split(" ", -1);
            String op = f[0];
            recovery = "CHECK".equals(op) || "RESTORE".equals(op);
            if (f.length == 1 && ("READ".equals(op) || "CHECK".equals(op))) {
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
        Method set = null;
        try {
            Method method = phoneType.getMethod("setAllowedNetworkTypesForReason",
                    int.class, int.class, long.class);
            if (method.getReturnType() == boolean.class) set = method;
        } catch (NoSuchMethodException absent) {
            // Reading the user's preference remains useful on a read-only build.
        }
        setter = set;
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
        String state = setter == null ? "READONLY" : "OK";
        try {
            Class<?> telecom = Class.forName("com.android.internal.telecom.ITelecomService");
            Method inCall = telecom.getMethod("isInCall", String.class, String.class);
            if (inCall.getReturnType() != boolean.class) state = "READONLY";
            else if ((Boolean)inCall.invoke(service(Context.TELECOM_SERVICE, telecom),
                    context.getOpPackageName(), context.getAttributionTag())) state = "CALL";
        } catch (Exception | LinkageError failure) {
            state = "READONLY";
        }
        if (request.index >= 0 && !"OK".equals(state))
            throw new Stop("CALL".equals(state) ? "CALL" : "UNAVAILABLE");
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

    private String[] links(Slot[] slots) {
        FutureTask<String[]> query = new FutureTask<>(new Links(this, slots));
        Thread worker = new Thread(query, "hnc-links");
        worker.setDaemon(true);
        worker.start();
        try {
            return query.get(600, TimeUnit.MILLISECONDS);
        } catch (Exception unknown) {
            query.cancel(true);
            return new String[] {"NA", "NA"};
        }
    }

    private String execute(Request request) throws Exception {
        guard(request);
        boolean read = request.index < 0;
        Slot[] first = mapping(request.recovery);
        int active = read ? role("getActiveDataSubscriptionId", first) : 0;
        int preferred = read ? role("getDefaultDataSubId", first) : 0;
        int target = read ? 0 : request.index;
        // Recheck the target last. Recovery is independent of the peer's
        // current policy and of a change to the active or default data card.
        boolean peer = read || !request.recovery;
        if (peer) sample(first[1 - target], request.recovery);
        sample(first[target], request.recovery);
        String[] links = read ? links(first) : null;
        Slot[] second = mapping(request.recovery);
        if (peer) sample(second[1 - target], request.recovery);
        sample(second[target], request.recovery);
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
            if (active != role("getActiveDataSubscriptionId", last)) active = 0;
            if (preferred != role("getDefaultDataSubId", last)) preferred = 0;
            StringBuilder row = new StringBuilder("CARDS ").append(active).append(' ')
                    .append(preferred).append(' ').append(guard(request));
            for (int i = 0; i < 2; i++) {
                Slot s = second[i];
                row.append(' ');
                if (s.issue != null) row.append(s.issue);
                else row.append(s.binding).append(',').append(s.mask).append(',').append(links[i]);
            }
            return row.toString();
        }
        Slot selected = second[target];
        selected.check(request.binding, request.expected);
        if (peer) second[1 - target].check(request.peer, request.peerMask);
        guard(request);
        long mask = request.recovery ? request.target : selected.mask ^ NR;
        return (Boolean)setter.invoke(phone, selected.id, USER, mask) ? "ACK" : "REJECTED";
    }

    public static void main(String[] args) {
        String result;
        try {
            if (args.length != 0) throw new Stop("INVALID");
            if (android.os.Process.myUid() != 0) throw new Stop("DENIED");
            Request request = new Request();
            int api = Build.VERSION.SDK_INT;
            if (api == 29 || api == 30) throw new Stop("LEGACY");
            if (api < 31 || api > 37) throw new Stop("UNSUPPORTED");
            result = new RadioCards().execute(request);
        } catch (Stop stop) {
            result = stop.code;
        } catch (Throwable failure) {
            Throwable cause = failure instanceof InvocationTargetException ? failure.getCause() : failure;
            if (cause instanceof SecurityException) result = "DENIED";
            else if (cause instanceof NoSuchMethodException || cause instanceof LinkageError
                    || cause instanceof ClassNotFoundException) result = "UNSUPPORTED";
            else result = "UNAVAILABLE";
        }
        byte[] line = (result + "\n").getBytes(StandardCharsets.US_ASCII);
        System.out.write(line, 0, line.length);
        System.out.flush();
        System.exit(result.startsWith("CARDS ") || result.equals("ACK") ? 0 : 1);
    }
}
