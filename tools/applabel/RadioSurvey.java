package io.hnc.applabel;

import android.Manifest;
import android.app.ActivityManager;
import android.app.KeyguardManager;
import android.content.Context;
import android.content.pm.PackageManager;
import android.location.LocationManager;
import android.os.Build;
import android.os.Looper;
import android.os.SystemClock;
import android.os.UserManager;
import android.telecom.TelecomManager;
import android.telephony.AccessNetworkConstants;
import android.telephony.CellIdentityLte;
import android.telephony.CellIdentityNr;
import android.telephony.CellInfo;
import android.telephony.CellInfoLte;
import android.telephony.CellInfoNr;
import android.telephony.CellSignalStrengthLte;
import android.telephony.CellSignalStrengthNr;
import android.telephony.NetworkScan;
import android.telephony.NetworkScanRequest;
import android.telephony.RadioAccessSpecifier;
import android.telephony.SubscriptionManager;
import android.telephony.TelephonyManager;
import android.telephony.TelephonyScanManager;

import java.lang.reflect.InvocationTargetException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;

/**
 * One foreground request by the local user. No permissions or radio settings
 * are changed. Only the numeric measurements in the protocol below may leave
 * this process, never a CellInfo dump or the identity of a subscriber.
 */
public final class RadioSurvey {
    private RadioSurvey() {}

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
        System.out.println(result);
        System.out.flush();
        System.exit(result.startsWith("HNC-CELL-1 ") ? 0 : 1);
    }

    @SuppressWarnings("deprecation")
    private static String run(String[] args) throws Exception {
        if (Build.VERSION.SDK_INT < 30 || args.length != 1 ||
                !("refresh".equals(args[0]) || "scan".equals(args[0]))) return "UNSUPPORTED";
        if (Looper.getMainLooper() == null) Looper.prepareMainLooper();
        Class<?> at = Class.forName("android.app.ActivityThread");
        Object thread = at.getMethod("systemMain").invoke(null);
        Context context = (Context) at.getMethod("getSystemContext").invoke(thread);
        Guard guard = new Guard(context);
        String problem = guard.check();
        if (problem != null) return problem;
        TelephonyManager tm = context.getSystemService(TelephonyManager.class);
        if (tm == null) return "UNSUPPORTED";
        tm = tm.createForSubscriptionId(guard.sub);
        if (tm == null || tm.getSubscriptionId() != guard.sub) return "CHANGED";
        final boolean scan = "scan".equals(args[0]);
        final Results results = new Results();
        // The parent holds a private pipe open. EOF means cancel, including
        // when httpd exits. The outer command timeout also bounds stuck Binder.
        Thread input = new Thread(new Runnable() {
            @Override public void run() {
                try { System.in.read(); } catch (Exception ignored) { }
                results.cancel();
            }
        }, "hnc-survey-cancel");
        input.setDaemon(true);
        input.start();
        Executor direct = new Executor() {
            @Override public void execute(Runnable r) { r.run(); }
        };
        NetworkScan handle = null;
        boolean stopRequested = false;
        try {
            problem = guard.check();
            if (problem != null) return problem;
            if (results.cancelled) return "CANCELLED";
            long start = SystemClock.elapsedRealtime();
            if (scan) {
                // 60 s is Android's minimum maxSearchTime. Ask for incremental
                // results and request an early stop at the shorter UI deadline.
                RadioAccessSpecifier[] specs = {
                    new RadioAccessSpecifier(AccessNetworkConstants.AccessNetworkType.EUTRAN, null, null),
                    new RadioAccessSpecifier(AccessNetworkConstants.AccessNetworkType.NGRAN, null, null)
                };
                NetworkScanRequest req = new NetworkScanRequest(NetworkScanRequest.SCAN_TYPE_ONE_SHOT,
                        specs, 5, 60, true, 2, new ArrayList<String>());
                handle = tm.requestNetworkScan(req, direct, new TelephonyScanManager.NetworkScanCallback() {
                    @Override public void onResults(List<CellInfo> list) { results.add(list); }
                    @Override public void onComplete() { results.finish(null); }
                    @Override public void onError(int error) { results.finish("FAILED"); }
                });
                if (handle == null) return "UNCONFIRMED";
            } else {
                tm.requestCellInfoUpdate(direct, new TelephonyManager.CellInfoCallback() {
                    @Override public void onCellInfo(List<CellInfo> list) {
                        results.add(list);
                        results.finish(null);
                    }
                    @Override public void onError(int error, Throwable detail) {
                        results.finish("FAILED");
                    }
                });
            }
            long until = start + (scan ? 15000 : 6000);
            while (!results.terminal && !results.cancelled) {
                long left = until - SystemClock.elapsedRealtime();
                if (left <= 0) {
                    if (handle == null) return "TIMEOUT";
                    stopRequested = true;
                    try {
                        handle.stopScan();
                    } catch (RuntimeException failedStop) {
                        return "UNCONFIRMED";
                    }
                    if (!results.done.await(1500, TimeUnit.MILLISECONDS)) return "UNCONFIRMED";
                    break;
                }
                if (!results.done.await(Math.min(750, left), TimeUnit.MILLISECONDS)) {
                    problem = guard.check();
                    if (problem != null) return problem;
                }
            }
            if (results.cancelled) return "CANCELLED";
            problem = guard.check();
            if (problem != null) return problem;
            return results.report(args[0], guard.slot, start, stopRequested);
        } finally {
            if (handle != null && !results.terminal && !stopRequested) handle.stopScan();
        }
    }

    // Only the device owner on an unlocked phone. Recheck the active
    // subscription before dispatch, during the wait and before returning.
    private static final class Guard {
        final Context context;
        final int sub, slot;

        Guard(Context c) {
            context = c;
            sub = SubscriptionManager.getActiveDataSubscriptionId();
            slot = SubscriptionManager.getSlotIndex(sub);
        }

        String check() throws Exception {
            UserManager users = context.getSystemService(UserManager.class);
            KeyguardManager keyguard = context.getSystemService(KeyguardManager.class);
            LocationManager location = context.getSystemService(LocationManager.class);
            TelecomManager calls = context.getSystemService(TelecomManager.class);
            if (users == null || keyguard == null || location == null || calls == null) return "UNSUPPORTED";
            if (!Integer.valueOf(0).equals(ActivityManager.class.getMethod("getCurrentUser").invoke(null))
                    || !users.isUserUnlocked() || keyguard.isDeviceLocked()
                    || keyguard.isKeyguardLocked()) return "LOCKED";
            if (!location.isLocationEnabled()) return "LOCATION_OFF";
            if (context.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION)
                    != PackageManager.PERMISSION_GRANTED) return "DENIED";
            if (calls.isInCall()) return "CALL";
            if (sub <= 0 || sub == Integer.MAX_VALUE || slot < 0 || slot > 1
                    || SubscriptionManager.getActiveDataSubscriptionId() != sub
                    || SubscriptionManager.getSlotIndex(sub) != slot) return "CHANGED";
            return null;
        }
    }

    private static final class Results {
        final CountDownLatch done = new CountDownLatch(1);
        final StringBuilder rows = new StringBuilder();
        volatile boolean terminal, cancelled;
        String error;
        int count, ignored;

        void cancel() {
            cancelled = true;
            done.countDown();
        }

        synchronized void finish(String failure) {
            if (terminal) return;
            // Completing a scan must not erase a malformed earlier batch.
            if (error == null) error = failure;
            terminal = true;
            done.countDown();
        }

        synchronized void add(List<CellInfo> list) {
            if (terminal || cancelled || error != null) return;
            try {
                if (list == null) {
                    error = "FAILED";
                    return;
                }
                int processed = 0;
                for (CellInfo info : list) {
                    if (count >= 64) {
                        ignored = (int) Math.min(65535L, (long) ignored + list.size() - processed);
                        break;
                    }
                    processed++;
                    if (info == null) {
                        error = "FAILED";
                        return;
                    }
                    if (info instanceof CellInfoLte) {
                        CellInfoLte cell = (CellInfoLte) info;
                        CellIdentityLte id = cell.getCellIdentity();
                        CellSignalStrengthLte signal = cell.getCellSignalStrength();
                        row(info, "LTE", id.getBands(), id.getEarfcn(), id.getPci(),
                                signal.getRsrp(), signal.getRsrq());
                    } else if (info instanceof CellInfoNr) {
                        CellIdentityNr id = (CellIdentityNr) info.getCellIdentity();
                        CellSignalStrengthNr signal = (CellSignalStrengthNr) info.getCellSignalStrength();
                        row(info, "NR", id.getBands(), id.getNrarfcn(), id.getPci(),
                                signal.getSsRsrp(), signal.getSsRsrq());
                    }
                }
            } catch (RuntimeException | LinkageError malformed) {
                error = "FAILED";
            }
        }

        private void row(CellInfo info, String rat, int[] bands, int channel, int pci, int rsrp, int rsrq) {
            int band = bands != null && bands.length == 1 ? bands[0] : 0;
            rows.append('\n').append(rat).append(' ').append(band).append(' ').append(channel)
                    .append(' ').append(pci).append(' ').append(info.isRegistered() ? 1 : 0)
                    .append(' ').append(info.getCellConnectionStatus()).append(' ').append(rsrp)
                    .append(' ').append(rsrq).append(' ').append(info.getTimestampMillis());
            count++;
        }

        synchronized String report(String kind, int slot, long start, boolean partial) {
            if (cancelled) return "CANCELLED";
            if (!terminal) return "UNCONFIRMED";
            if (error != null) return error;
            return "HNC-CELL-1 " + kind + (partial ? " PARTIAL " : " COMPLETE ") + (slot + 1)
                    + " " + start + " " + SystemClock.elapsedRealtime() + " " + count + " " + ignored + rows;
        }
    }
}
