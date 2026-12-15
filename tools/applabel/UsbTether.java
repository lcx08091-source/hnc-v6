package io.hnc.applabel;

import android.app.ActivityManager;
import android.app.KeyguardManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.hardware.usb.UsbManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Looper;
import android.os.UserManager;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * One-shot app_process helper, launched with a separate timeout by httpd.
 * Probe checks the API surface only. REQUESTED requires independent readback
 * of a tethered USB downstream. Never change USB functions or retry a request.
 */
public final class UsbTether {
    private static final String USB_STATE = "android.hardware.usb.action.USB_STATE";
    private static final String MANAGER = "android.net.TetheringManager";

    private UsbTether() {}

    public static void main(String[] args) {
        String result;
        try {
            result = run(args);
        } catch (Throwable t) {
            Throwable cause = t instanceof InvocationTargetException ? t.getCause() : t;
            if (cause instanceof SecurityException) {
                result = "DENIED";
            } else if (cause instanceof ReflectiveOperationException || cause instanceof LinkageError) {
                result = "UNSUPPORTED";
            } else {
                result = "FAILED";
            }
        }
        // Do not expose exceptions, USB details or user identifiers to httpd.
        System.out.println(result);
        System.out.flush();
        System.exit(("READY".equals(result) || "REQUESTED".equals(result)) ? 0 : 1);
    }

    @SuppressWarnings("deprecation")
    private static String run(String[] args) throws Exception {
        if (Build.VERSION.SDK_INT < 31 || args.length != 1 ||
                !("probe".equals(args[0]) || "start".equals(args[0]))) return "UNSUPPORTED";
        if (Looper.getMainLooper() == null) Looper.prepareMainLooper();
        Class<?> at = Class.forName("android.app.ActivityThread");
        Object thread = at.getMethod("systemMain").invoke(null);
        Context context = (Context) at.getMethod("getSystemContext").invoke(thread);

        // The request API exists on Android 12+, but is absent from older public
        // SDK stubs. Resolve the exact framework signature or fail closed.
        Class<?> managerClass = Class.forName(MANAGER);
        Class<?> requestClass = Class.forName(MANAGER + "$TetheringRequest");
        Class<?> builderClass = Class.forName(MANAGER + "$TetheringRequest$Builder");
        Class<?> callbackClass = Class.forName(MANAGER + "$StartTetheringCallback");
        Object manager = context.getSystemService(managerClass);
        UsbManager usb = context.getSystemService(UsbManager.class);
        if (manager == null || usb == null || !callbackClass.isInterface()) return "UNSUPPORTED";
        Method start = managerClass.getMethod("startTethering", requestClass, Executor.class, callbackClass);
        Method current = UsbManager.class.getMethod("getCurrentFunctions");
        Method user = ActivityManager.class.getMethod("getCurrentUser");
        int type = managerClass.getField("TETHERING_USB").getInt(null);
        if (type != 1) return "UNSUPPORTED";
        // Preserve the framework defaults, including entitlement checks and provisioning UI.
        Object builder = builderClass.getConstructor(int.class).newInstance(type);
        Object request = builderClass.getMethod("build").invoke(builder);
        if (!requestClass.isInstance(request)) return "UNSUPPORTED";
        Reply reply = new Reply();
        Object callback = Proxy.newProxyInstance(callbackClass.getClassLoader(),
                new Class<?>[] {callbackClass}, reply);
        if ("probe".equals(args[0])) return "READY";

        // Only the unlocked device owner may opt into this device-wide action.
        KeyguardManager keyguard = context.getSystemService(KeyguardManager.class);
        UserManager users = context.getSystemService(UserManager.class);
        if (users == null || keyguard == null || !Integer.valueOf(0).equals(user.invoke(null)) ||
                !users.isUserUnlocked() || keyguard.isDeviceLocked() || keyguard.isKeyguardLocked()) {
            return "LOCKED";
        }
        if (users.hasUserRestriction(UserManager.DISALLOW_CONFIG_TETHERING)) return "DENIED";

        Intent state = context.registerReceiver(null, new IntentFilter(USB_STATE));
        if (state == null || !state.getBooleanExtra("connected", false)) return "DISCONNECTED";
        if (state.getBooleanExtra("host_connected", true)) return "BUSY";
        Bundle extras = state.getExtras();
        if (extras == null) return "UNSUPPORTED";
        for (String name : extras.keySet()) {
            if ("connected".equals(name) || "configured".equals(name) || "adb".equals(name)
                    || "none".equals(name)) continue;
            if (state.getBooleanExtra(name, true)) return "BUSY";
        }
        // FUNCTION_NONE (0) and FUNCTION_ADB (1) are the only idle values.
        // Read the live bitmask as well as the sticky intent in case the user
        // changed the USB selection while the process was starting up.
        long functions = (Long) current.invoke(usb);
        if (functions != 0L && functions != 1L) return "BUSY";

        Executor direct = new Executor() {
            @Override public void execute(Runnable task) { task.run(); }
        };
        try {
            start.invoke(manager, request, direct, callback);
        } catch (InvocationTargetException failure) {
            // A binder failure after dispatch cannot establish whether it ran.
            return failure.getCause() instanceof SecurityException ? "DENIED" : "UNCONFIRMED";
        }
        return reply.done.await(4, TimeUnit.SECONDS) ? reply.result.get() : "UNCONFIRMED";
    }

    private static final class Reply implements InvocationHandler {
        final AtomicReference<String> result = new AtomicReference<>();
        final CountDownLatch done = new CountDownLatch(1);

        @Override public Object invoke(Object proxy, Method method, Object[] args) {
            String name = method.getName();
            if ("hashCode".equals(name)) return System.identityHashCode(proxy);
            if ("equals".equals(name)) return proxy == args[0];
            if ("toString".equals(name)) return "UsbTether.Callback";
            String code;
            if ("onTetheringStarted".equals(name) && (args == null || args.length == 0)) {
                code = "REQUESTED";
            } else if ("onTetheringFailed".equals(name) && args != null && args.length == 1
                    && args[0] instanceof Integer) {
                switch ((Integer) args[0]) {
                    case 3: case 16: code = "UNSUPPORTED"; break;
                    case 11: case 13: case 14: case 15: code = "DENIED"; break;
                    case 18: code = "BUSY"; break;
                    default: code = "FAILED";
                }
            } else {
                return null;
            }
            if (result.compareAndSet(null, code)) done.countDown();
            return null;
        }
    }
}
