package io.hnc.applabel;

import android.app.KeyguardManager;
import android.content.Context;
import android.os.Build;
import android.os.Looper;
import android.os.UserManager;
import android.telecom.TelecomManager;
import android.telephony.SubscriptionManager;
import android.telephony.TelephonyManager;

import java.lang.reflect.InvocationTargetException;
import java.nio.charset.StandardCharsets;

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
        System.exit(result.startsWith("HNC-POLICY-1 ") ? 0 : 1);
    }

    @SuppressWarnings("deprecation")
    private static String run(String[] args) throws Exception {
        if (Build.VERSION.SDK_INT < 33 || args.length != 0) return "UNSUPPORTED";
        if (Looper.getMainLooper() == null) Looper.prepareMainLooper();
        Class<?> at = Class.forName("android.app.ActivityThread");
        Object thread = at.getMethod("systemMain").invoke(null);
        Context context = (Context) at.getMethod("getSystemContext").invoke(thread);
        if (context == null) return "UNSUPPORTED";

        Guard guard = new Guard(context);
        String problem = guard.access();
        if (problem != null) return problem;
        int sub = SubscriptionManager.getActiveDataSubscriptionId();
        if (sub <= 0 || sub == Integer.MAX_VALUE) return "CHANGED";
        int slot = SubscriptionManager.getSlotIndex(sub);
        if (slot < 0 || slot > 1) return "CHANGED";
        TelephonyManager service = context.getSystemService(TelephonyManager.class);
        if (service == null) return "UNSUPPORTED";
        TelephonyManager phone = service.createForSubscriptionId(sub);
        if (phone == null) return "CHANGED";

        StringBuilder line = new StringBuilder("HNC-POLICY-1 ").append(slot + 1);
        problem = guard.check(phone, sub, slot);
        if (problem != null) return problem;
        for (int column : COLUMNS) {
            line.append(' ').append(read(phone, column));
            // A card switch, new call or lock invalidates the entire sample.
            problem = guard.check(phone, sub, slot);
            if (problem != null) return problem;
        }
        return line.toString();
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

    private static final class Guard {
        final UserManager users;
        final KeyguardManager keyguard;
        final TelecomManager calls;
        final SubscriptionManager subscriptions;

        Guard(Context context) {
            users = context.getSystemService(UserManager.class);
            keyguard = context.getSystemService(KeyguardManager.class);
            calls = context.getSystemService(TelecomManager.class);
            subscriptions = Build.VERSION.SDK_INT >= 34 ? null
                    : context.getSystemService(SubscriptionManager.class);
        }

        String access() {
            if (users == null || keyguard == null || calls == null) return "UNSUPPORTED";
            if (!users.isSystemUser() || !users.isUserForeground() || !users.isUserUnlocked()
                    || keyguard.isDeviceLocked() || keyguard.isKeyguardLocked()) return "LOCKED";
            if (calls.isInCall()) return "CALL";
            return null;
        }

        @SuppressWarnings("deprecation")
        String check(TelephonyManager phone, int sub, int slot) {
            String problem = access();
            if (problem != null) return problem;
            // Check both directions. A default-slot fallback during SIM change
            // must not attribute a different subscription's result to this slot.
            if (phone.getSubscriptionId() != sub || SubscriptionManager.getSlotIndex(sub) != slot)
                return "CHANGED";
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
