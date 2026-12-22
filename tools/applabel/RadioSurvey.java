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
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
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
import android.telephony.TelephonyCallback;
import android.telephony.TelephonyManager;
import android.telephony.TelephonyScanManager;

import java.io.FileDescriptor;
import java.lang.reflect.InvocationTargetException;
import java.util.ArrayList;
import java.util.Arrays;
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

    // The parent never writes to this pipe. Readiness, hangup or an error
    // means cancel, even if the thread waiting for EOF has not run yet.
    private static boolean parentGone() throws ErrnoException {
        StructPollfd input = new StructPollfd();
        input.fd = FileDescriptor.in;
        input.events = (short) OsConstants.POLLIN;
        return Os.poll(new StructPollfd[] { input }, 0) != 0;
    }

    @SuppressWarnings("deprecation")
    private static String run(String[] args) throws Exception {
        if (Build.VERSION.SDK_INT < 30 || args.length != 1 ||
                !("refresh".equals(args[0]) || "scan".equals(args[0]))) return "UNSUPPORTED";
        if (parentGone()) return "CANCELLED";
        if (Looper.getMainLooper() == null) Looper.prepareMainLooper();
        Class<?> at = Class.forName("android.app.ActivityThread");
        Object thread = at.getMethod("systemMain").invoke(null);
        Context context = (Context) at.getMethod("getSystemContext").invoke(thread);
        boolean initialized = RadioPolicy.initializeTelephony();
        String problem = access(context);
        if (problem != null) return problem;
        Guard guard = new Guard(context, initialized);
        problem = guard.check();
        if (problem != null) return problem;
        TelephonyManager tm = context.getSystemService(TelephonyManager.class);
        if (tm == null) return "UNSUPPORTED";
        tm = tm.createForSubscriptionId(guard.sub);
        if (tm == null || tm.getSubscriptionId() != guard.sub) return "CHANGED";
        guard.bound = tm;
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
        NetworkScanRequest req = null;
        if (scan) {
            // 60 s is Android's minimum maxSearchTime. Ask for incremental
            // results and request an early stop at the shorter UI deadline.
            RadioAccessSpecifier[] specs = {
                new RadioAccessSpecifier(AccessNetworkConstants.AccessNetworkType.EUTRAN, null, null),
                new RadioAccessSpecifier(AccessNetworkConstants.AccessNetworkType.NGRAN, null, null)
            };
            req = new NetworkScanRequest(NetworkScanRequest.SCAN_TYPE_ONE_SHOT,
                    specs, 5, 60, true, 2, new ArrayList<String>());
        }
        NetworkScan handle = null;
        Passive passive = null;
        try {
            problem = guard.check();
            if (problem != null) return problem;
            // Closing the pipe cannot be atomic with the Binder transaction.
            // If cancellation races dispatch, discard data and stop the scan.
            if (results.cancelled || parentGone()) return "CANCELLED";
            results.begin(scan);
            if (scan) {
                handle = tm.requestNetworkScan(req, direct, new TelephonyScanManager.NetworkScanCallback() {
                    @Override public void onResults(List<CellInfo> list) { results.add(list); }
                    @Override public void onComplete() { results.finish(null); }
                    @Override public void onError(int error) { results.finish("FAILED"); }
                });
                if (handle == null) return "UNCONFIRMED";
            } else {
                try {
                    tm.requestCellInfoUpdate(direct, new TelephonyManager.CellInfoCallback() {
                        @Override public void onCellInfo(List<CellInfo> list) {
                            results.refresh(list, false);
                        }
                        @Override public void onError(int error, Throwable detail) {
                            results.refreshError();
                        }
                    });
                } catch (NullPointerException failure) {
                    // An Android 16 app_process wrapper may have no application
                    // context. Do not retry the request or change its attribution.
                    if (Build.VERSION.SDK_INT != 36 || failure.getCause() != null
                            || !sameCaller(context)) throw failure;
                    problem = guard.check();
                    if (problem != null) return problem;
                    if (results.cancelled || parentGone()) return "CANCELLED";
                    if (results.switchToListener()) {
                        passive = new Passive(results);
                        passive.listen(tm, direct);
                    }
                }
            }
            while (!results.terminal && !results.cancelled) {
                long left = results.until - SystemClock.elapsedRealtime();
                if (left <= 0) {
                    if (handle == null) return "TIMEOUT";
                    if (!results.stop(handle)) return "UNCONFIRMED";
                    break;
                }
                if (!results.wake.await(Math.min(750, left), TimeUnit.MILLISECONDS)) {
                    problem = guard.check();
                    if (problem != null) return problem;
                }
            }
            if (results.cancelled) return "CANCELLED";
            problem = guard.check();
            if (problem != null) return problem;
            if (parentGone()) return "CANCELLED";
            return results.report(args[0], guard.slot);
        } finally {
            if (handle != null) results.stop(handle);
            if (passive != null) passive.close(tm);
        }
    }

    private static boolean sameCaller(Context context) {
        String pkg = context.getOpPackageName();
        Context app = context.getApplicationContext();
        return pkg != null && !pkg.isEmpty() && (app == null || pkg.equals(app.getOpPackageName()));
    }

    // Refer to the API 31+ listener and API 33+ registration overload only
    // inside this Android 16 fallback, so the normal Android 11 path still loads.
    private static final class Passive {
        private static final class Listener extends TelephonyCallback implements TelephonyCallback.CellInfoListener {
            final Results results;
            Listener(Results r) { results = r; }
            @Override public void onCellInfoChanged(List<CellInfo> list) {
                results.refresh(list, true);
            }
        }
        private final Listener listener;
        Passive(Results results) { listener = new Listener(results); }
        void listen(TelephonyManager phone, Executor executor) {
            phone.registerTelephonyCallback(TelephonyManager.INCLUDE_LOCATION_DATA_FINE, executor, listener);
        }
        void close(TelephonyManager phone) { phone.unregisterTelephonyCallback(listener); }
    }

    private static String access(Context context) throws Exception {
        UserManager users = context.getSystemService(UserManager.class);
        KeyguardManager keyguard = RadioPolicy.keyguardService(context);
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
        return null;
    }

    // Only the device owner on an unlocked phone. Recheck the active
    // subscription before dispatch, during the wait and before returning.
    private static final class Guard {
        final Context context;
        final int sub, slot;
        final int[] service;
        final SubscriptionManager subscriptions;
        TelephonyManager bound;

        Guard(Context c, boolean initialized) throws Exception {
            context = c;
            int active = SubscriptionManager.getActiveDataSubscriptionId();
            // A missing public subscription cache may have a service answer.
            // Never switch sources mid-measurement or on a permission error.
            boolean pair = RadioPolicy.requiresPair(initialized, active,
                    context.getSystemService(TelephonyManager.class));
            service = pair ? RadioPolicy.serviceIds() : RadioPolicy.activeServiceIds(active);
            subscriptions = service != null || Build.VERSION.SDK_INT >= 34 ? null
                    : context.getSystemService(SubscriptionManager.class);
            if (pair && (service == null || service[service[2]] != active)) {
                sub = slot = -1;
            } else if (service != null) {
                slot = service[2];
                sub = service[slot];
            } else {
                sub = active;
                slot = sub > 0 && sub < Integer.MAX_VALUE ? SubscriptionManager.getSlotIndex(sub) : -1;
            }
        }

        @SuppressWarnings("deprecation")
        String check() throws Exception {
            String problem = access(context);
            if (problem != null) return problem;
            if (sub < 0 || (sub == 0 && service == null) || sub == Integer.MAX_VALUE ||
                    slot < 0 || slot > 1 ||
                    (bound != null && bound.getSubscriptionId() != sub)) return "CHANGED";
            if (service != null) {
                if (!Arrays.equals(service, RadioPolicy.serviceIds())) return "CHANGED";
                return access(context);
            }
            // A same-slot replacement can leave both active-subscription
            // and reverse-lookup caches unchanged. Check the forward mapping
            // before dispatch and discard an in-flight result on conflict.
            if (Build.VERSION.SDK_INT >= 34) {
                if (SubscriptionManager.getSubscriptionId(slot) != sub) return "CHANGED";
            } else {
                if (subscriptions == null) return "UNSUPPORTED";
                int[] ids = subscriptions.getSubscriptionIds(slot);
                if (ids == null || ids.length != 1 || ids[0] != sub) return "CHANGED";
            }
            if (SubscriptionManager.getActiveDataSubscriptionId() != sub
                    || SubscriptionManager.getSlotIndex(sub) != slot) return "CHANGED";
            return null;
        }
    }

    private static final class Results {
        final CountDownLatch wake = new CountDownLatch(1);
        final CountDownLatch done = new CountDownLatch(1);
        final StringBuilder rows = new StringBuilder();
        volatile boolean terminal, cancelled;
        boolean stopping, listening;
        long start, until, finishedAt;
        String error;
        int count, ignored;

        synchronized void begin(boolean scan) {
            start = SystemClock.elapsedRealtime();
            until = start + (scan ? 15000 : 6000);
        }

        synchronized boolean switchToListener() {
            if (terminal || cancelled || SystemClock.elapsedRealtime() >= until) return false;
            listening = true;
            return true;
        }

        synchronized void refreshError() {
            if (!listening) finish("FAILED");
        }

        synchronized void refresh(List<CellInfo> list, boolean passive) {
            if (terminal || cancelled || passive != listening) return;
            if (passive && list != null) {
                // Registration may immediately replay stale cache. Keep the
                // original deadline and await an in-window LTE/NR observation.
                boolean fresh = false;
                long now = SystemClock.elapsedRealtime();
                try {
                    for (int i = 0; i < Math.min(64, list.size()); i++) {
                        CellInfo info = list.get(i);
                        if (!(info instanceof CellInfoNr || info instanceof CellInfoLte)) continue;
                        long stamp = info.getTimestampMillis();
                        if (stamp >= start && stamp <= now) { fresh = true; break; }
                    }
                } catch (RuntimeException | LinkageError malformed) {
                    finish("FAILED");
                    return;
                }
                if (!fresh) return;
            }
            add(list);
            finish(null);
        }

        void cancel() {
            cancelled = true;
            wake.countDown();
        }

        boolean stop(NetworkScan handle) throws InterruptedException {
            synchronized (this) {
                if (terminal) return true;
                if (stopping) return false;
                stopping = true;
            }
            // Freeze the input before calling Android. It can still deliver
            // batches until the stop is acknowledged. EOF isn't that ack.
            try {
                handle.stopScan();
            } catch (RuntimeException failedStop) {
                return false;
            }
            return done.await(1500, TimeUnit.MILLISECONDS);
        }

        synchronized void finish(String failure) {
            if (terminal) return;
            finishedAt = SystemClock.elapsedRealtime();
            // Completing a scan must not erase a malformed earlier batch.
            if (error == null) error = failure;
            terminal = true;
            done.countDown();
            wake.countDown();
        }

        synchronized void add(List<CellInfo> list) {
            if (terminal || cancelled || stopping || error != null) return;
            long receivedAt = SystemClock.elapsedRealtime();
            if (receivedAt > until) return;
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
                        row(info, receivedAt, "LTE", id.getBands(), id.getEarfcn(), id.getPci(),
                                signal.getRsrp(), signal.getRsrq());
                    } else if (info instanceof CellInfoNr) {
                        CellIdentityNr id = (CellIdentityNr) info.getCellIdentity();
                        CellSignalStrengthNr signal = (CellSignalStrengthNr) info.getCellSignalStrength();
                        row(info, receivedAt, "NR", id.getBands(), id.getNrarfcn(), id.getPci(),
                                signal.getSsRsrp(), signal.getSsRsrq());
                    }
                }
            } catch (RuntimeException | LinkageError malformed) {
                error = "FAILED";
            }
        }

        private void row(CellInfo info, long receivedAt, String rat, int[] bands,
                         int channel, int pci, int rsrp, int rsrq) {
            int band = bands != null && bands.length == 1 ? bands[0] : 0;
            // A future timestamp at batch receipt could look current by the
            // end of a long scan. Zero is outside every valid request window.
            long stamp = info.getTimestampMillis();
            rows.append('\n').append(rat).append(' ').append(band).append(' ').append(channel)
                    .append(' ').append(pci).append(' ').append(info.isRegistered() ? 1 : 0)
                    .append(' ').append(info.getCellConnectionStatus()).append(' ').append(rsrp)
                    .append(' ').append(rsrq).append(' ').append(stamp > receivedAt ? 0 : stamp);
            count++;
        }

        synchronized String report(String kind, int slot) {
            if (cancelled) return "CANCELLED";
            if (!terminal) return "UNCONFIRMED";
            if (error != null) return error;
            boolean partial = stopping || finishedAt > until;
            if (partial && "refresh".equals(kind)) return "TIMEOUT";
            return "HNC-CELL-1 " + kind + (partial ? " PARTIAL " : " COMPLETE ") + (slot + 1)
                    + " " + start + " " + finishedAt + " " + count + " " + ignored + rows;
        }
    }
}
