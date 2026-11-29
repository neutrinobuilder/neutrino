package neutrino.androidapp;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Intent;
import android.os.IBinder;
import android.os.PowerManager;

// KeepAliveService is a minimal Foreground Service: its persistent
// notification keeps Android from suspending the PROCESS (and so Tor/I2P
// and the local WS server) while the app is in the background. Never
// started or stopped by Java code: the Go side (cmd/androidapp/keepalive)
// starts it through raw JNI (startForegroundService, the same pattern as
// internal/androidnative/nativelibdir_android.go), with no gomobile/gobind
// binding. Compiled and injected into the APK as a separate classes2.dex
// (inject_jnilibs.sh), never by the fyne-cross toolchain.
//
// wakeLock (PARTIAL_WAKE_LOCK): a Foreground Service stops Android from
// KILLING the process, not the CPU from entering deep sleep with the screen
// off. A network read stuck halfway (WebSocket.ReadMsg, an HTTP request of
// the periodic probe) can then stay suspended indefinitely and freeze the
// UI too (a fyne.Do whose callback never returns blocks the queue of ALL
// later events, taps included). PowerManager.PARTIAL_WAKE_LOCK is the
// native mechanism equivalent to termux-wake-lock (internal/termuxenv); it
// requires android.permission.WAKE_LOCK (AndroidManifest.extractlibs.xml).
public class KeepAliveService extends Service {
    private static final String CHANNEL_ID = "neutrino_keepalive";
    private static final int NOTIFICATION_ID = 1;
    private static final String WAKE_LOCK_TAG = "neutrino:keepalive";
    // EXTRA_TEXT: notification text, passed by Go already localized
    // (internal/i18n). The intent is null on a START_STICKY restart, so the
    // last text received is kept and an English default covers the rest.
    public static final String EXTRA_TEXT = "text";
    private static final String DEFAULT_TEXT = "Connection active in background";
    private String notificationText = DEFAULT_TEXT;

    private PowerManager.WakeLock wakeLock;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        // isHeld() guards against onStartCommand running more than once
        // (every keepalive.Start() call on the Go side, or a START_STICKY
        // restart after Android killed the process). A second acquire()
        // would be harmless anyway (PARTIAL_WAKE_LOCK is not
        // reference-counted by default), the check makes it explicit.
        if (wakeLock == null) {
            PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
            if (pm != null) {
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, WAKE_LOCK_TAG);
            }
        }
        if (wakeLock != null && !wakeLock.isHeld()) {
            wakeLock.acquire();
        }

        if (intent != null) {
            String text = intent.getStringExtra(EXTRA_TEXT);
            if (text != null) {
                notificationText = text;
            }
        }

        NotificationChannel channel = new NotificationChannel(
                CHANNEL_ID, "Neutrino", NotificationManager.IMPORTANCE_LOW);
        NotificationManager manager = getSystemService(NotificationManager.class);
        if (manager != null) {
            manager.createNotificationChannel(channel);
        }
        Notification notification = new Notification.Builder(this, CHANNEL_ID)
                .setContentTitle("Neutrino")
                .setContentText(notificationText)
                .setSmallIcon(android.R.drawable.stat_notify_sync)
                .build();
        startForeground(NOTIFICATION_ID, notification);
        return START_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    // onDestroy runs both on an explicit stopService() (keepalive.Stop(),
    // /quit) and when Android ends the service (critical memory): it ALWAYS
    // releases the wake lock, which a stopped service must never hold (it
    // would drain the battery with nothing left to keep awake).
    @Override
    public void onDestroy() {
        if (wakeLock != null && wakeLock.isHeld()) {
            wakeLock.release();
        }
        super.onDestroy();
    }
}
