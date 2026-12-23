// SPDX-License-Identifier: GPL-3.0-only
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
import android.telephony.TelephonyManager;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

/**
 * One-shot Android 16 experiment. Private pipes to the lab runner only.
 * A binding digest detects a slot change, it is not an authentication token.
 * The runner owns confirmation, a bounded lifetime, recovery and readback.
 */
public final class Trial {
    private static final long LTE = TelephonyManager.NETWORK_TYPE_BITMASK_LTE;
    private static final long NR = TelephonyManager.NETWORK_TYPE_BITMASK_NR;
    private static final int USER = TelephonyManager.ALLOWED_NETWORK_TYPES_REASON_USER;
    private final Context context;
    private final Class<?> phoneType, subType;
    private final Object phone, cards;
    private final Method getter;

    private static final class Stop extends Exception {
        final String code;
        Stop(String code) { this.code = code; }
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

    private Trial() throws Exception {
        if (Looper.getMainLooper() == null) Looper.prepareMainLooper();
        Class<?> at = Class.forName("android.app.ActivityThread");
        Object thread = at.getMethod("systemMain").invoke(null);
        context = (Context) at.getMethod("getSystemContext").invoke(thread);
        RadioPolicy.initializeTelephony();
        phoneType = Class.forName("com.android.internal.telephony.ITelephony");
        subType = Class.forName("com.android.internal.telephony.ISub");
        phone = service("phone", phoneType);
        cards = service("isub", subType);
        getter = phoneType.getMethod("getAllowedNetworkTypesForReason", int.class, int.class);
        if (getter.getReturnType() != long.class) throw new Stop("UNAVAILABLE");
    }

    private void guard(boolean recovery) throws Stop {
        UserManager owner = context.getSystemService(UserManager.class);
        TelecomManager calls = context.getSystemService(TelecomManager.class);
        if (owner == null || calls == null) throw new Stop("UNAVAILABLE");
        if (!owner.isSystemUser() || !owner.isUserForeground() || !owner.isUserUnlocked())
            throw new Stop("LOCKED");
        if (calls.isInCall()) throw new Stop("CALL");
        if (recovery) return;
        KeyguardManager keyguard = RadioPolicy.keyguardService(context);
        if (keyguard == null || keyguard.isDeviceLocked() || keyguard.isKeyguardLocked())
            throw new Stop("LOCKED");
        LocationManager location = context.getSystemService(LocationManager.class);
        if (location == null || !location.isLocationEnabled() ||
                context.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION)
                        != PackageManager.PERMISSION_GRANTED) throw new Stop("LOCATION");
    }

    private int number(String method, int value) throws Exception {
        return (Integer) subType.getMethod(method, int.class).invoke(cards, value);
    }

    private int optionalSlot(String method, int[] ids) {
        try {
            int id = (Integer) subType.getMethod(method).invoke(cards);
            return id == ids[0] ? 1 : id == ids[1] ? 2 : 0;
        } catch (ReflectiveOperationException | RuntimeException | LinkageError unknown) {
            return 0;
        }
    }

    // IDs in logical-slot order, followed by one-based active and default slots.
    // On restore never substitute the newly active card for the original one.
    private int[] mapping(boolean recovery) throws Exception {
        if (!recovery) {
            int[] p = RadioPolicy.serviceIds();
            if (p == null) throw new Stop("CHANGED");
            return new int[]{p[0], p[1], p[2] + 1, p[2] + 1};
        }
        int[] p = new int[4];
        for (int i = 0; i < 2; i++) {
            int id = number("getSubId", i);
            if (id < 0 || id == Integer.MAX_VALUE || number("getSlotIndex", id) != i
                    || number("getPhoneId", id) != i) throw new Stop("CHANGED");
            p[i] = id;
        }
        if (p[0] == p[1]) throw new Stop("CHANGED");
        p[2] = optionalSlot("getActiveDataSubscriptionId", p);
        p[3] = optionalSlot("getDefaultDataSubId", p);
        return p;
    }

    private static String binding(int[] ids) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256")
                .digest((ids[0] + "/" + ids[1]).getBytes(StandardCharsets.US_ASCII));
        String hex = "0123456789abcdef";
        StringBuilder out = new StringBuilder(64);
        for (int b : digest) out.append(hex.charAt((b >> 4) & 15)).append(hex.charAt(b & 15));
        return out.toString();
    }

    // This is cellular data state only. Don't stall recovery on an optional read.
    private String link(int id) {
        FutureTask<String> query = new FutureTask<>(new Callable<String>() {
            @Override public String call() throws Exception {
                int value = (Integer) phoneType.getMethod("getDataStateForSubId", int.class)
                        .invoke(phone, id);
                if (value == TelephonyManager.DATA_CONNECTED) return "UP";
                if (value == TelephonyManager.DATA_DISCONNECTED) return "DOWN";
                return "NA";
            }
        });
        Thread worker = new Thread(query, "hnc-link");
        worker.setDaemon(true);
        worker.start();
        try {
            return query.get(650, TimeUnit.MILLISECONDS);
        } catch (Exception unknown) {
            query.cancel(true);
            return "NA";
        }
    }

    private static long checked(long mask) throws Stop {
        // Reject unknown and LTE_CA alias bits that might not round trip.
        if (mask <= 0 || mask > 0x1fffffL
                || (mask & TelephonyManager.NETWORK_TYPE_BITMASK_LTE_CA) != 0)
            throw new Stop("CHANGED");
        return mask;
    }

    private static String[] original() throws Exception {
        StringBuilder line = new StringBuilder();
        for (;;) {
            int c = System.in.read();
            if (c == '\n') break;
            if (c < 32 || c > 126 || line.length() >= 100) throw new Stop("CHANGED");
            line.append((char) c);
        }
        String row = line.toString();
        if (System.in.read() != -1 ||
                !row.matches("R65 [0-9a-f]{64} [1-9][0-9]{0,6} [1-9][0-9]{0,6} [12] [12] UP"))
            throw new Stop("CHANGED");
        String[] parts = row.split(" ");
        long first = checked(Long.parseLong(parts[2]));
        long second = checked(Long.parseLong(parts[3]));
        long saved = parts[4].equals("1") ? first : second;
        long peer = parts[4].equals("1") ? second : first;
        if (!parts[4].equals(parts[5]) || (saved & (LTE | NR)) != (LTE | NR)
                || (peer & (LTE | NR)) == 0)
            throw new Stop("CHANGED");
        return parts;
    }

    private String execute(boolean recovery, String[] before) throws Exception {
        guard(recovery);
        int[] ids = mapping(recovery);
        String token = binding(ids);
        int slot = before == null ? ids[2] : Integer.parseInt(before[4]);
        Method setter = null;
        if (before != null) {
            if (!token.equals(before[1]) || (!recovery && slot != ids[2]))
                throw new Stop("CHANGED");
            setter = phoneType.getMethod("setAllowedNetworkTypesForReason",
                    int.class, int.class, long.class);
            if (setter.getReturnType() != boolean.class) throw new Stop("UNAVAILABLE");
        }
        long[] masks = new long[2];
        String state = "NA";
        for (int pass = 0; pass < 2; pass++) {
            if (pass == 1 && ids[2] != 0 && !(recovery && before != null)) {
                state = link(ids[ids[2] - 1]);
                if (before != null && !"UP".equals(state)) throw new Stop("CHANGED");
            }
            // Read the target last, then recheck the pair and safety gates.
            for (int j = 0; j < 2; j++) {
                int i = slot == 1 ? 1 - j : j;
                long mask = checked((Long) getter.invoke(phone, ids[i], USER));
                if (pass > 0 && masks[i] != mask) throw new Stop("CHANGED");
                masks[i] = mask;
            }
            int[] now = mapping(recovery);
            if (ids[0] != now[0] || ids[1] != now[1]) throw new Stop("CHANGED");
            if (ids[2] != now[2] || ids[3] != now[3]) {
                if (!recovery) throw new Stop("CHANGED");
                ids[2] = ids[3] = 0;
                state = "NA";
            }
            guard(recovery);
        }
        if (before == null) return "R65 " + token + " " + masks[0] + " " + masks[1]
                + " " + ids[2] + " " + ids[3] + " " + state;

        int i = slot - 1;
        long saved = Long.parseLong(before[2 + i]);
        long temporary = saved & ~NR;
        if (masks[i] != (recovery ? temporary : saved)
                || (!recovery && masks[1 - i] != Long.parseLong(before[3 - i])))
            throw new Stop("CHANGED");
        try {
            return (Boolean) setter.invoke(phone, ids[i], USER, recovery ? saved : temporary)
                    ? "ACCEPTED" : "REFUSED";
        } catch (Throwable uncertain) {
            return "UNCERTAIN";
        }
    }

    private static String run(String[] args) throws Exception {
        if (args.length != 1) return "UNAVAILABLE";
        if (Build.VERSION.SDK_INT != 36 || !"RMX5010".equals(Build.MODEL)) return "MODEL";
        if (android.os.Process.myUid() != 0) return "DENIED";
        switch (args[0]) {
            case "read": return new Trial().execute(false, null);
            case "verify": return new Trial().execute(true, null);
            case "drop": return new Trial().execute(false, original());
            case "back": return new Trial().execute(true, original());
            default: return "UNAVAILABLE";
        }
    }

    public static void main(String[] args) {
        String result;
        try {
            result = run(args);
        } catch (Stop stop) {
            result = stop.code;
        } catch (Throwable failed) {
            Throwable cause = failed instanceof InvocationTargetException ? failed.getCause() : failed;
            result = cause instanceof SecurityException ? "DENIED" : "UNAVAILABLE";
        }
        byte[] output = (result + "\n").getBytes(StandardCharsets.US_ASCII);
        System.out.write(output, 0, output.length);
        System.out.flush();
        System.exit(result.startsWith("R65 ") || result.equals("ACCEPTED") ? 0 : 1);
    }
}
