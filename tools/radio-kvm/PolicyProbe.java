// Host-side build fixture, never included in the HNC helper or Android module.
package io.hnc.avd;

import android.app.KeyguardManager;
import android.content.Context;
import android.os.Looper;
import android.os.UserManager;
import android.os.Build;
import android.os.IBinder;
import android.telephony.SubscriptionManager;
import android.telephony.TelephonyManager;

import java.lang.reflect.Method;
import java.lang.reflect.InvocationTargetException;

/** AVD-only triage. Print categories, never exception text, identifiers or raw masks. */
public final class PolicyProbe {
    private static String kind(int id) {
        return id == -1 || id == Integer.MAX_VALUE ? "absent" :
                id < 0 ? "invalid" : id == 0 ? "zero" : "present";
    }

    private static void failed(String stage, Throwable t) {
        while (t instanceof InvocationTargetException && t.getCause() != null) t = t.getCause();
        StringBuilder msg = new StringBuilder(stage + " exception=" + t.getClass().getSimpleName());
        int frames = 0;
        for (StackTraceElement e : t.getStackTrace()) {
            String name = e.getClassName();
            if (name.startsWith("android.") || name.startsWith("io.hnc.")) {
                msg.append(" ").append(name).append(".").append(e.getMethodName())
                        .append("@").append(e.getLineNumber());
                if (++frames >= 5) break;
            }
        }
        System.out.println(msg);
    }

    private static void inspect(String mode) throws Exception {
        if ("ready".equals(mode)) {
            inspectSubscription(true);
            return;
        }
        Class<?> policy = Class.forName("io.hnc.applabel.RadioPolicy");
        Method run = policy.getDeclaredMethod("run", String[].class);
        run.setAccessible(true);
        try {
            String[] args = "slots".equals(mode) ? new String[]{"slots"} : new String[0];
            String reply = (String)run.invoke(null, (Object)args);
            System.out.println(mode + " result=" + (reply.startsWith("HNC-") ? "sampled" :
                    reply.matches("[A-Z_]{1,16}") ? reply : "unrecognized"));
        } catch (Throwable t) {
            failed(mode, t);
        }
        if ("slots".equals(mode)) return;
        Class<?> at = Class.forName("android.app.ActivityThread");
        Object thread = at.getMethod("currentActivityThread").invoke(null);
        if (thread != null) {
            Context ctx = (Context)at.getMethod("getSystemContext").invoke(thread);
            TelephonyManager tm = ctx.getSystemService(TelephonyManager.class);
            try {
                System.out.println("modems active=" + tm.getActiveModemCount()
                        + " supported=" + tm.getSupportedModemCount()
                        + " ready0=" + (tm.getSimState(0) == TelephonyManager.SIM_STATE_READY)
                        + " absent1=" + (tm.getSimState(1) == TelephonyManager.SIM_STATE_ABSENT));
            } catch (Throwable t) { failed("modemCount", t); }
        }
        inspectSubscription(false);
    }

    // AVD startup only. wm dismiss-keyguard can return before SystemUI
    // finishes starting. Never treat a missing service as proof of unlock.
    @SuppressWarnings("deprecation")
    private static String ownerState() throws Exception {
        if (Looper.getMainLooper() == null) Looper.prepareMainLooper();
        Class<?> at = Class.forName("android.app.ActivityThread");
        Object thread = at.getMethod("systemMain").invoke(null);
        Context context = (Context)at.getMethod("getSystemContext").invoke(thread);
        UserManager users = context.getSystemService(UserManager.class);
        if (users == null || !users.isSystemUser() || !users.isUserUnlocked()) return "user_wait";
        boolean owner = Build.VERSION.SDK_INT >= 31 ? users.isUserForeground()
                : Integer.valueOf(0).equals(Class.forName("android.app.ActivityManager")
                        .getMethod("getCurrentUser").invoke(null));
        if (!owner) return "user_wait";
        KeyguardManager guard;
        try {
            guard = context.getSystemService(KeyguardManager.class);
        } catch (IllegalStateException ex) {
            // Android 17 app_process may initialize the window service before
            // an unavailable animation scale throws. Still require both checks.
            if (Build.VERSION.SDK_INT != 37 ||
                    !"ApplicationSharedMemory not initialized".equals(ex.getMessage())) throw ex;
            guard = context.getSystemService(KeyguardManager.class);
        }
        if (guard == null) return "user_wait";
        if (guard.isDeviceLocked()) return "device_locked";
        if (guard.isKeyguardLocked()) return "keyguard_locked";
        return "selected";
    }

    // The virtual SIM can be LOADED before Android selects a data subscription.
    // Wait on the OS only, without running HNC or changing the default SIM.
    private static void inspectSubscription(boolean readiness) throws Exception {
        Class<?> type = Class.forName("com.android.internal.telephony.ISub");
        IBinder binder = (IBinder)Class.forName("android.os.ServiceManager")
                .getMethod("getService", String.class).invoke(null, "isub");
        Object cards = Class.forName(type.getName() + "$Stub")
                .getMethod("asInterface", IBinder.class).invoke(null, binder);
        int preferred = (Integer)type.getMethod("getDefaultDataSubId").invoke(cards);
        int active = Build.VERSION.SDK_INT == 29 ? preferred :
                (Integer)type.getMethod("getActiveDataSubscriptionId").invoke(cards);
        int id = slotId(type, cards, 0);
        if (readiness) {
            System.out.println(id >= 0 && id != Integer.MAX_VALUE && active == id && preferred == id
                    ? ownerState() : "waiting");
            return;
        }
        System.out.println("service active=" + kind(active) + " preferred=" + kind(preferred)
                + " first=" + kind(id) + " selected=" + (active == id && preferred == id));
        if (id < 0 || id == Integer.MAX_VALUE) return;
        System.out.println("service reverse=" + ((Integer)type.getMethod("getSlotIndex", int.class).invoke(cards, id) == 0)
                + " phone=" + ((Integer)type.getMethod("getPhoneId", int.class).invoke(cards, id) == 0));
        try {
            System.out.println("service second=" + kind(slotId(type, cards, 1)));
        } catch (Throwable t) { failed("second", t); }
        try {
            System.out.println("public active=" + kind(SubscriptionManager.getActiveDataSubscriptionId())
                    + " preferred=" + kind(SubscriptionManager.getDefaultDataSubscriptionId()));
        } catch (Throwable t) { failed("publicActive", t); }
        try {
            if (Build.VERSION.SDK_INT >= 34) System.out.println("public first=" + kind(SubscriptionManager.getSubscriptionId(0))
                    + " reverse=" + (SubscriptionManager.getSlotIndex(id) == 0));
        } catch (Throwable t) { failed("publicSlot", t); }
        Class<?> tel = Class.forName("com.android.internal.telephony.ITelephony");
        System.out.println("typed user read method=" + (tel.getMethod("getAllowedNetworkTypesForReason",
                int.class, int.class).getReturnType() == long.class));
    }

    private static int slotId(Class<?> type, Object cards, int slot) throws Exception {
        Object value = type.getMethod("getSubId", int.class).invoke(cards, slot);
        if (value instanceof Integer) return (Integer)value;
        if (value instanceof int[] && ((int[])value).length == 1) return ((int[])value)[0];
        return -1;
    }

    public static void main(String[] args) {
        if (!"ranchu".equals(Build.HARDWARE) || android.os.Process.myUid() != 0
                || args.length != 1 || !"test".equals(System.getenv("HNC_KVM"))) System.exit(2);
        try { inspect(args[0]); } catch (Throwable t) { failed("inspection", t); }
        System.exit(0);
    }
}
