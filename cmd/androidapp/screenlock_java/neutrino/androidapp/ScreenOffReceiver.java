package neutrino.androidapp;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;

// ScreenOffReceiver forwards ACTION_SCREEN_OFF to Go (nativeOnScreenOff,
// exported by cmd/androidapp/screenlock). ACTION_SCREEN_OFF is delivered
// only to receivers registered at runtime, never to one declared in the
// manifest: register() is called from Go via JNI once the app is running.
public class ScreenOffReceiver extends BroadcastReceiver {
    private static ScreenOffReceiver registered;

    static {
        System.loadLibrary("Neutrino");
    }

    public static synchronized void register(Context context) {
        if (registered != null) {
            return;
        }
        registered = new ScreenOffReceiver();
        context.getApplicationContext().registerReceiver(registered, new IntentFilter(Intent.ACTION_SCREEN_OFF));
    }

    @Override
    public void onReceive(Context context, Intent intent) {
        if (Intent.ACTION_SCREEN_OFF.equals(intent.getAction())) {
            nativeOnScreenOff();
        }
    }

    private static native void nativeOnScreenOff();
}
