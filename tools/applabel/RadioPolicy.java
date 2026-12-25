package io.hnc.applabel;

import android.Manifest;
import android.app.KeyguardManager;
import android.content.Context;
import android.content.pm.PackageManager;
import android.location.LocationManager;
import android.os.Build;
import android.os.IBinder;
import android.os.Looper;
import android.os.UserManager;
import android.telecom.TelecomManager;
import android.telephony.SubscriptionManager;
import android.telephony.TelephonyManager;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Reads the active data subscription's modem capabilities and two independent
 * policy masks. Only the UI slot and coarse RAT categories leave this process.
 * The caller bounds the lifetime of this one-shot app_process helper.
 */
public final class RadioPolicy {
    private RadioPolicy() {}

    // Not an Android reason. Only USER and CARRIER are passed to the framework.
    private static final int MODEM = -1;
    private static final int[] COLUMNS = {
        MODEM, TelephonyManager.ALLOWED_NETWORK_TYPES_REASON_USER,
        TelephonyManager.ALLOWED_NETWORK_TYPES_REASON_CARRIER
    };

    public static void main(String[] args) {
        String result;
        try {
            result = run(args);
        } catch (Throwable failure) {
            Throwable cause = failure instanceof InvocationTargetException
                    ? failure.getCause() : failure;
            if (cause instanceof SecurityException) {
                result = "DENIED";
            } else if (cause instanceof ReflectiveOperationException || cause instanceof LinkageError
                    || cause instanceof UnsupportedOperationException) {
                result = "UNSUPPORTED";
            } else {
                result = "UNCONFIRMED";
            }
        }
        byte[] line = (result + "\n").getBytes(StandardCharsets.UTF_8);
        System.out.write(line, 0, line.length);
        System.out.flush();
        System.exit(result.startsWith("HNC-POLICY-1 ") || result.startsWith("HNC-SLOTS-1 ")
                || result.startsWith("HNC-PREFERRED-1 ") ? 0 : 1);
    }

    @SuppressWarnings("deprecation")
    private static String run(String[] args) throws Exception {
        boolean cells = args.length == 1 && "cells".equals(args[0]);
        int api = Build.VERSION.SDK_INT;
        boolean legacy = api == 29 || api == 30;
        boolean slots = args.length == 1 && "slots".equals(args[0]) && (legacy || api == 36);
        if (api < 29 || (legacy && !slots) || (args.length != 0 && !cells && !slots))
            return "UNSUPPORTED";
        if (Looper.getMainLooper() == null) Looper.prepareMainLooper();
        Class<?> at = Class.forName("android.app.ActivityThread");
        Object thread = at.getMethod("systemMain").invoke(null);
        Context context = (Context) at.getMethod("getSystemContext").invoke(thread);
        if (context == null) return "UNSUPPORTED";

        boolean initialized = initializeTelephony();
        Guard guard = new Guard(context, cells);
        String problem = guard.access();
        if (problem != null) return problem;
        if (legacy) return legacyPreference(guard, context);
        if (slots) return slotPreferences(guard, context);
        int sub = SubscriptionManager.getActiveDataSubscriptionId();
        TelephonyManager service = context.getSystemService(TelephonyManager.class);
        if (service == null) return "UNSUPPORTED";
        int[] fallback;
        if (requiresPair(initialized, sub, service)) {
            // Restoring the public API must not drop the original dual-SIM
            // checks on app_process builds with a previously empty cache.
            fallback = serviceIds();
            if (fallback == null || fallback[fallback[2]] != sub) return "CHANGED";
        } else {
            fallback = activeServiceIds(sub);
        }
        int slot;
        if (fallback != null) {
            slot = fallback[2];
            sub = fallback[slot];
        } else {
            if (sub <= 0 || sub == Integer.MAX_VALUE) return "CHANGED";
            slot = SubscriptionManager.getSlotIndex(sub);
        }
        if (slot < 0 || slot > 1) return "CHANGED";
        TelephonyManager phone = service.createForSubscriptionId(sub);
        if (phone == null) return "CHANGED";

        StringBuilder line = new StringBuilder("HNC-POLICY-1 ").append(slot + 1);
        problem = guard.check(phone, sub, slot, fallback);
        if (problem != null) return problem;
        TypedPolicy policy = fallback == null ? null : new TypedPolicy();
        for (int column : COLUMNS) {
            line.append(' ').append(policy != null && column != MODEM
                    ? policy.read(sub, column) : read(phone, column));
            // A card switch, new call or lock invalidates the entire sample.
            problem = guard.check(phone, sub, slot, fallback);
            if (problem != null) return problem;
        }
        return line.toString();
    }

    // app_process calls our main directly. ActivityThread.systemMain does
    // not perform the ordinary ActivityThread.main telephony bootstrap.
    // Only fill this process's missing service lookup, never replace a ROM's.
    static boolean initializeTelephony() throws ReflectiveOperationException {
        if (Build.VERSION.SDK_INT < 30 || Build.VERSION.SDK_INT > 37) return false;
        try {
            Class<?> init = Class.forName("android.telephony.TelephonyFrameworkInitializer");
            if (init.getMethod("getTelephonyServiceManager").invoke(null) != null) return false;
            Class<?> manager = Class.forName("android.os.TelephonyServiceManager");
            init.getMethod("setTelephonyServiceManager", manager)
                    .invoke(null, manager.getConstructor().newInstance());
            return true;
        } catch (ClassNotFoundException | NoSuchMethodException absent) {
            // Non-AOSP implementation. Preserve the existing checked read path.
            return false;
        }
    }

    // Q/R expose a preferred mode, not the per-reason USER mask introduced
    // on S. Keep the two wire formats separate. Never use this as a write
    // snapshot or substitute the default subscription for the active one.
    @SuppressWarnings("deprecation")
    private static String legacyPreference(Guard guard, Context context) throws Exception {
        int sub = SubscriptionManager.getDefaultDataSubscriptionId();
        if (sub <= 0 || missing(sub)) return "CHANGED";
        int slot = SubscriptionManager.getSlotIndex(sub);
        if (slot < 0 || slot > 1) return "CHANGED";
        TelephonyManager service = context.getSystemService(TelephonyManager.class);
        if (service == null || guard.subscriptions == null) return "UNSUPPORTED";
        TelephonyManager phone = service.createForSubscriptionId(sub);
        if (phone == null) return "CHANGED";
        Method getter = TelephonyManager.class.getMethod("getPreferredNetworkTypeBitmask");
        long value = 0;
        for (int pass = 0; pass <= 2; pass++) {
            String problem = guard.access();
            if (problem != null) return problem;
            int[] ids = guard.subscriptions.getSubscriptionIds(slot);
            if (ids == null || ids.length != 1 || ids[0] != sub ||
                    SubscriptionManager.getSlotIndex(sub) != slot ||
                    SubscriptionManager.getDefaultDataSubscriptionId() != sub) return "CHANGED";
            if (Build.VERSION.SDK_INT == 30 && (phone.getSubscriptionId() != sub ||
                    SubscriptionManager.getActiveDataSubscriptionId() != sub)) return "CHANGED";
            if (pass == 2) break;
            long mask = (Long)getter.invoke(phone);
            if (mask <= 0 || (mask >>> 20) != 0) return "UNCONFIRMED";
            if (pass == 1 && value != mask) return "CHANGED";
            value = mask;
        }
        String problem = guard.access();
        return problem == null ? "HNC-PREFERRED-1 " + (slot + 1) + " " + classify(value) : problem;
    }

    static boolean requiresPair(boolean initialized, int sub, TelephonyManager service) {
        return initialized && Build.VERSION.SDK_INT == 36 && sub > 0
                && !missing(sub) && !singleModem(service);
    }

    private static boolean singleModem(TelephonyManager tm) {
        return tm != null && tm.getActiveModemCount() == 1 && tm.getSupportedModemCount() == 1;
    }

    // Check both original masks twice. Equal LTE/NR labels can conceal
    // concurrent edits to other bits. No handle or raw mask leaves the helper.
    private static String slotPreferences(Guard guard, Context context) throws Exception {
        TelephonyManager tm = context.getSystemService(TelephonyManager.class);
        // AOSP reports UNKNOWN for a nonexistent phone. Only use the
        // read-only command fallback after confirming an actual single modem,
        // a stable first slot and no conflicting second subscription.
        boolean single = singleModem(tm);
        int[] pair = serviceIds(single);
        if (single) {
            if (pair == null || tm.getSimState(0) != TelephonyManager.SIM_STATE_READY) return "CHANGED";
            String problem = guard.access();
            return problem != null ? problem : "UNSUPPORTED";
        }
        if (pair == null) {
            // On a single-SIM phone the existing per-slot reader is still useful.
            // Never treat a contradictory pair or a mid-check swap as single-SIM.
            if (tm != null && (tm.getSimState(0) == TelephonyManager.SIM_STATE_ABSENT
                    || tm.getSimState(1) == TelephonyManager.SIM_STATE_ABSENT)) {
                String problem = guard.access();
                return problem != null ? problem : "UNSUPPORTED";
            }
            return "CHANGED";
        }
        TypedPolicy policy = new TypedPolicy();
        long[] masks = new long[2];
        for (int pass = 0; pass < 2; pass++) {
            for (int slot = 0; slot < 2; slot++) {
                String problem = guard.access();
                if (problem != null) return problem;
                long value = policy.mask(pair[slot], TelephonyManager.ALLOWED_NETWORK_TYPES_REASON_USER);
                if ("UNKNOWN".equals(classify(value))) return "UNCONFIRMED";
                if (pass != 0 && masks[slot] != value) return "CHANGED";
                masks[slot] = value;
                problem = guard.access();
                if (problem != null) return problem;
                if (!Arrays.equals(pair, serviceIds())) return "CHANGED";
            }
        }
        String problem = guard.access();
        if (problem != null) return problem;
        return "HNC-SLOTS-1 " + (pair[2] + 1) + " " + classify(masks[0]) + " " + classify(masks[1]);
    }

    // Android 16 app_process can lack a populated public subscription cache.
    // Use the ROM's own typed interfaces under the same identity. A denied
    // public call or conflicting positive result never enables a second path.
    private static Object service(String name, Class<?> type) throws Exception {
        IBinder binder = (IBinder) Class.forName("android.os.ServiceManager")
                .getMethod("getService", String.class).invoke(null, name);
        if (binder == null) return null;
        return Class.forName(type.getName() + "$Stub").getMethod("asInterface", IBinder.class)
                .invoke(null, binder);
    }

    private static boolean missing(int id) {
        return id == -1 || id == Integer.MAX_VALUE;
    }

    // API 36 permits subscription 0. Accept it only after the full dual-slot
    // service check, and never let a subsequent active-SIM change replace it.
    static int[] activeServiceIds(int active) throws Exception {
        if (Build.VERSION.SDK_INT != 36 || (active != 0 && !missing(active))) return null;
        int[] pair = serviceIds();
        return pair != null && active == 0 && pair[pair[2]] != 0 ? null : pair;
    }

    // In-process only. Both callers recheck after the operation and discard
    // readings on a change, including a replacement of the non-data SIM.
    static int[] serviceIds() throws Exception {
        return serviceIds(false);
    }

    // The one-modem variant is only used to select the read-only slots path.
    private static int[] serviceIds(boolean single) throws Exception {
        if (Build.VERSION.SDK_INT != 36) return null;
        Class<?> type = Class.forName("com.android.internal.telephony.ISub");
        Object cards = service("isub", type);
        if (cards == null) return null;
        int[] pair = new int[3];
        for (int slot = 0; slot < 2; slot++) {
            int id = (Integer) type.getMethod("getSubId", int.class).invoke(cards, slot);
            if (single && slot == 1) {
                if (!missing(id) || !missing(SubscriptionManager.getSubscriptionId(slot))) return null;
                pair[slot] = -1;
                break;
            }
            if (id < 0 || id == Integer.MAX_VALUE ||
                    (Integer) type.getMethod("getSlotIndex", int.class).invoke(cards, id) != slot ||
                    (Integer) type.getMethod("getPhoneId", int.class).invoke(cards, id) != slot)
                return null;
            int forward = SubscriptionManager.getSubscriptionId(slot);
            int reverse = SubscriptionManager.getSlotIndex(id);
            if ((!missing(forward) && forward != id) || (reverse != -1 && reverse != slot))
                return null;
            pair[slot] = id;
        }
        int active = (Integer) type.getMethod("getActiveDataSubscriptionId").invoke(cards);
        int preferred = (Integer) type.getMethod("getDefaultDataSubId").invoke(cards);
        if (active < 0 || pair[0] == pair[1] || (active != pair[0] && active != pair[1]) || preferred != active)
            return null;
        int current = SubscriptionManager.getActiveDataSubscriptionId();
        int def = SubscriptionManager.getDefaultDataSubscriptionId();
        if ((!missing(current) && current != active) || (!missing(def) && def != active))
            return null;
        pair[2] = active == pair[0] ? 0 : 1;
        return pair;
    }

    private static final class TypedPolicy {
        final Object phone;
        final Method getAllowed;

        TypedPolicy() throws Exception {
            Class<?> type = Class.forName("com.android.internal.telephony.ITelephony");
            phone = service("phone", type);
            if (phone == null) throw new UnsupportedOperationException();
            getAllowed = type.getMethod("getAllowedNetworkTypesForReason", int.class, int.class);
        }

        long mask(int sub, int reason) throws Exception {
            return (Long) getAllowed.invoke(phone, sub, reason);
        }

        String read(int sub, int reason) throws Exception {
            try {
                return classify(mask(sub, reason));
            } catch (InvocationTargetException failure) {
                if (failure.getCause() instanceof UnsupportedOperationException) return "UNSUPPORTED";
                throw failure;
            }
        }
    }

    private static String read(TelephonyManager phone, int column) {
        try {
            long mask = column == MODEM ? phone.getSupportedRadioAccessFamily()
                    : phone.getAllowedNetworkTypesForReason(column);
            return classify(mask);
        } catch (SecurityException denied) {
            return "DENIED";
        } catch (UnsupportedOperationException | LinkageError missing) {
            return "UNSUPPORTED";
        } catch (RuntimeException unavailable) {
            return "UNKNOWN";
        }
    }

    @SuppressWarnings("deprecation")
    private static String classify(long mask) {
        // Android 14 assigns consecutive RAT bits from GPRS through NR,
        // including legacy iDEN and the old separate LTE_CA bit.
        final long known = (TelephonyManager.NETWORK_TYPE_BITMASK_NR << 1) - 1;
        if (mask <= 0) return "UNKNOWN";
        boolean lte = (mask & (TelephonyManager.NETWORK_TYPE_BITMASK_LTE
                | TelephonyManager.NETWORK_TYPE_BITMASK_LTE_CA)) != 0;
        boolean nr = (mask & TelephonyManager.NETWORK_TYPE_BITMASK_NR) != 0;
        // Some satellite-capable frameworks append NB_IOT_NTN (type 21).
        // It must neither hide known LTE/NR bits nor establish either RAT.
        final long extra = mask & ~known;
        if (extra != 0 && (extra != (1L << 20) || !(lte || nr))) return "UNKNOWN";
        if (lte) return nr ? "LTE_NR" : "LTE";
        return nr ? "NR" : "OTHER";
    }

    static KeyguardManager keyguardService(Context context) {
        try {
            return context.getSystemService(KeyguardManager.class);
        } catch (IllegalStateException failure) {
            // Android 17 may cache the window binder, then fail reading the
            // animator scale because app_process has no app shared memory.
            // Retry only that lookup once. Never infer that a device is unlocked.
            if (Build.VERSION.SDK_INT == 37 &&
                    "ApplicationSharedMemory not initialized".equals(failure.getMessage())) {
                for (StackTraceElement frame : failure.getStackTrace()) {
                    if ("android.view.WindowManagerGlobal".equals(frame.getClassName())
                            && "getWindowManagerService".equals(frame.getMethodName())) {
                        return context.getSystemService(KeyguardManager.class);
                    }
                }
            }
            throw failure;
        }
    }

    static String locationAccess(Context context) {
        LocationManager location = context.getSystemService(LocationManager.class);
        if (location == null || !location.isLocationEnabled()) return "LOCATION_OFF";
        if (context.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION)
                != PackageManager.PERMISSION_GRANTED) return "DENIED";
        return null;
    }

    private static final class Guard {
        final UserManager users;
        final KeyguardManager keyguard;
        final TelecomManager calls;
        final SubscriptionManager subscriptions;

        final Context cellContext;

        Guard(Context context, boolean cells) {
            cellContext = cells ? context : null;
            users = context.getSystemService(UserManager.class);
            keyguard = keyguardService(context);
            calls = context.getSystemService(TelecomManager.class);
            subscriptions = Build.VERSION.SDK_INT >= 34 ? null
                    : context.getSystemService(SubscriptionManager.class);
        }

        private boolean foregroundOwner() throws ReflectiveOperationException {
            if (Build.VERSION.SDK_INT >= 31) return users.isUserForeground();
            Object current = Class.forName("android.app.ActivityManager")
                    .getMethod("getCurrentUser").invoke(null);
            return Integer.valueOf(0).equals(current);
        }

        String access() throws ReflectiveOperationException {
            if (users == null || keyguard == null || calls == null) return "UNSUPPORTED";
            if (!users.isSystemUser() || !foregroundOwner() || !users.isUserUnlocked()
                    || keyguard.isDeviceLocked() || keyguard.isKeyguardLocked()) return "LOCKED";
            if (calls.isInCall()) return "CALL";
            return cellContext == null ? null : locationAccess(cellContext);
        }

        @SuppressWarnings("deprecation")
        String check(TelephonyManager phone, int sub, int slot, int[] fallback) throws Exception {
            String problem = access();
            if (problem != null) return problem;
            if (phone.getSubscriptionId() != sub) return "CHANGED";
            if (fallback != null) {
                if (!Arrays.equals(fallback, serviceIds())) return "CHANGED";
                return access();
            }
            // Check both directions. A default-slot fallback during SIM change
            // must not attribute a different subscription's result to this slot.
            if (SubscriptionManager.getSlotIndex(sub) != slot) return "CHANGED";
            if (Build.VERSION.SDK_INT >= 34) {
                if (SubscriptionManager.getSubscriptionId(slot) != sub) return "CHANGED";
            } else {
                if (subscriptions == null) return "UNSUPPORTED";
                int[] ids = subscriptions.getSubscriptionIds(slot);
                if (ids == null || ids.length != 1 || ids[0] != sub) return "CHANGED";
            }
            return SubscriptionManager.getActiveDataSubscriptionId() == sub ? null : "CHANGED";
        }
    }
}
