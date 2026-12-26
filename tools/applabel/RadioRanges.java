// SPDX-License-Identifier: GPL-3.0-only
package io.hnc.applabel;

import android.content.Context;
import android.telephony.RadioAccessSpecifier;
import android.telephony.TelephonyManager;

import java.lang.reflect.Method;
import java.lang.reflect.InvocationTargetException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.TreeMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

import io.hnc.applabel.RadioCards.Stop;

/**
 * One subscription's background scan policy. Never infer a serving channel,
 * PCI, or a cleared modem lock from this API. Only the private pipe carries
 * the policy. The caller owns band/channel validation, consent and recovery.
 */
final class RadioRanges {
    static final int LIMIT = 2048;
    // Android hardware radio/network/RadioAccessSpecifier.aidl limits.
    private static final int MAX_BANDS = 8, MAX_CHANNELS = 32;
    private final TreeMap<Integer, Row> rows = new TreeMap<>();
    private final List<RadioAccessSpecifier> original = new ArrayList<>();
    final String wire;

    private static final class Row {
        final int[] bands, channels;

        Row(RadioAccessSpecifier spec, String error) throws Stop {
            int[] reported = spec.getBands();
            // A wide service result cannot be replayed within HAL limits.
            // Keep caller-supplied oversize rows INVALID and never truncate.
            if ("UNSUPPORTED".equals(error) && reported != null && reported.length > MAX_BANDS)
                throw new Stop("RANGE_WIDE");
            bands = normalized(reported, MAX_BANDS, 1, error);
            int[] ch = spec.getChannels();
            channels = ch == null ? new int[0] : normalized(ch, MAX_CHANNELS, 0, error);
        }

        private static int[] normalized(int[] values, int max, int min, String error) throws Stop {
            if (values == null || values.length < min || values.length > max) throw new Stop(error);
            int[] sorted = values.clone();
            Arrays.sort(sorted);
            for (int i = 0; i < sorted.length; ++i) {
                if (sorted[i] < min || (i > 0 && sorted[i - 1] == sorted[i])) throw new Stop(error);
            }
            return sorted;
        }
    }

    private RadioRanges(List<?> source, String error) throws Stop {
        // Keep an empty service result only to detect an unstable GET.
        // parse() rejects it on input, and it can never form a valid SET.
        if (source.size() > 4) throw new Stop(error);
        for (Object item : source) {
            if (!(item instanceof RadioAccessSpecifier)) throw new Stop(error);
            RadioAccessSpecifier spec = (RadioAccessSpecifier)item;
            int ran = spec.getRadioAccessNetwork();
            if (ran != 1 && ran != 2 && ran != 3 && ran != 6) throw new Stop(error);
            if (rows.put(ran, new Row(spec, error)) != null) throw new Stop(error);
            original.add(spec);
        }
        StringBuilder line = new StringBuilder();
        for (int ran : rows.keySet()) {
            Row row = rows.get(ran);
            if (line.length() > 0) line.append(';');
            line.append(ran).append(':');
            append(line, row.bands);
            line.append(':');
            append(line, row.channels);
        }
        if (line.length() > LIMIT) throw new Stop(error);
        wire = line.toString();
    }

    private static void append(StringBuilder line, int[] values) {
        if (values.length == 0) line.append('-');
        for (int i = 0; i < values.length; i++) {
            if (i > 0) line.append(',');
            line.append(values[i]);
        }
    }

    private static int[] numbers(String text, int max) throws Stop {
        String[] parts = text.split(",", max + 1);
        if (parts.length > max) throw new Stop("INVALID");
        int[] values = new int[parts.length];
        for (int i = 0; i < parts.length; ++i) values[i] = Integer.parseInt(parts[i]);
        return values;
    }

    static RadioRanges parse(String wire) throws Stop {
        if (wire.isEmpty() || wire.length() > LIMIT) throw new Stop("INVALID");
        List<RadioAccessSpecifier> specs = new ArrayList<>();
        try {
            for (String row : wire.split(";", 5)) {
                String[] parts = row.split(":", 4);
                if (parts.length != 3) throw new Stop("INVALID");
                int ran = Integer.parseInt(parts[0]);
                int[] channels = "-".equals(parts[2]) ? new int[0] : numbers(parts[2], MAX_CHANNELS);
                specs.add(new RadioAccessSpecifier(ran, numbers(parts[1], MAX_BANDS), channels));
            }
        } catch (IllegalArgumentException malformed) {
            throw new Stop("INVALID");
        }
        RadioRanges result = new RadioRanges(specs, "INVALID");
        if (!wire.equals(result.wire)) throw new Stop("INVALID");
        return result;
    }

    // Check the inverse relation on restore, before any service call. The
    // protected record in hnc_httpd is the authority for the original table.
    int narrowedBy(RadioRanges trial) throws Stop {
        if (!rows.keySet().equals(trial.rows.keySet())) throw new Stop("INVALID");
        int changed = 0;
        for (int ran : rows.keySet()) {
            Row before = rows.get(ran), after = trial.rows.get(ran);
            if (Arrays.equals(before.bands, after.bands)
                    && Arrays.equals(before.channels, after.channels)) continue;
            if (changed != 0 || (ran != 3 && ran != 6) || before.channels.length != 0)
                throw new Stop("INVALID");
            if (after.channels.length != 0 && (after.bands.length != 1 || after.channels.length != 1))
                throw new Stop("INVALID");
            for (int band : after.bands) {
                if (Arrays.binarySearch(before.bands, band) < 0) throw new Stop("INVALID");
            }
            changed = ran;
        }
        if (changed == 0) throw new Stop("INVALID");
        return changed;
    }

    // TelephonyManager's wrapper can turn a transport failure into an
    // empty list. Prefer the actual ITelephony result. No default subscription.
    static RadioRanges read(Class<?> phoneType, Object phone, int sub) throws Exception {
        Method get = phoneType.getMethod("getSystemSelectionChannels", int.class);
        if (get.getReturnType() != List.class) throw new Stop("UNSUPPORTED");
        List<?> source;
        try {
            source = (List<?>)get.invoke(phone, sub);
        } catch (InvocationTargetException e) {
            // A failed modem GET is not the empty policy. Never offer a
            // setter or infer the prior state from framework fallback data.
            Throwable cause = e.getCause();
            if (cause instanceof IllegalStateException) throw new Stop("RANGE_STATE");
            if (cause instanceof NullPointerException) throw new Stop("RANGE_FRAMEWORK");
            throw e;
        }
        if (source == null) throw new Stop("UNAVAILABLE");
        return new RadioRanges(source, "UNSUPPORTED");
    }

    // Use the platform's typed IBooleanConsumer wrapper. app_process does
    // not run a UI loop here, so the binder thread only delivers the result.
    // Consumer<Object> avoids a synthetic bridge that breaks build-tools
    // 34 d8 with newer javac. Only a Boolean is an acceptable callback.
    private static final class Reply implements Executor, Consumer<Object> {
        final CountDownLatch ready = new CountDownLatch(1);
        Boolean accepted;
        Reply() {}

        @Override public void execute(Runnable task) { task.run(); }

        @Override public synchronized void accept(Object value) {
            if (ready.getCount() != 0) {
                accepted = value instanceof Boolean ? (Boolean)value : null;
                ready.countDown();
            }
        }
    }

    static final class Writer {
        private final TelephonyManager bound;
        private final Method set;

        Writer(Context context, int sub) throws Exception {
            TelephonyManager manager = context.getSystemService(TelephonyManager.class);
            if (manager == null) throw new Stop("UNAVAILABLE");
            bound = manager.createForSubscriptionId(sub);
            if (bound == null) throw new Stop("UNAVAILABLE");
            if (bound.getSubscriptionId() != sub) throw new Stop("CHANGED");
            set = TelephonyManager.class.getMethod("setSystemSelectionChannels",
                    List.class, Executor.class, Consumer.class);
            if (set.getReturnType() != void.class) throw new Stop("UNSUPPORTED");
        }

        String send(int sub, RadioRanges current, RadioCards.Request request) throws Exception {
            // HAL replaces the entire table. Retain the order and original
            // objects of all other rows, even if canonicalization sorted them.
            int changed = request.changedRan;
            Row row = request.targetRange.rows.get(changed);
            List<RadioAccessSpecifier> specs = new ArrayList<>();
            for (RadioAccessSpecifier spec : current.original) {
                specs.add(spec.getRadioAccessNetwork() == changed
                        ? new RadioAccessSpecifier(changed, row.bands, row.channels) : spec);
            }
            Reply reply = new Reply();
            if (bound.getSubscriptionId() != sub) throw new Stop("CHANGED");
            request.dispatched = true;
            set.invoke(bound, specs, reply, reply);
            // CTS uses a 2 second callback budget. Lost callbacks are
            // inconclusive: never dispatch a second SET here.
            if (!reply.ready.await(2, TimeUnit.SECONDS)) throw new Stop("TIMEOUT");
            if (reply.accepted == null) throw new Stop("UNAVAILABLE");
            return reply.accepted ? "ACK" : "REJECTED";
        }
    }
}
