package neutrino.androidapp;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbInterface;
import android.hardware.usb.UsbManager;

// UsbDataReceiver forwards to Go (nativeOnUsbData, exported by
// cmd/androidapp/usbnuke) every new USB data connection:
//   - the phone connected to a computer with a data function active
//     (USB_STATE: MTP, PTP, RNDIS, NCM, ADB, accessory), when it turns on;
//   - a device attached to the phone (USB_DEVICE_ATTACHED) with a mass
//     storage, still image, CDC data or vendor-specific interface.
// A charge-only cable and HID devices are never reported. register() is
// called from Go via JNI once the app is running.
public class UsbDataReceiver extends BroadcastReceiver {
    static final String ACTION_USB_STATE = "android.hardware.usb.action.USB_STATE";
    private static final String[] DATA_FUNCTIONS = {"mtp", "ptp", "rndis", "ncm", "adb", "accessory"};

    private static UsbDataReceiver registered;
    private static boolean dataConnected;

    static {
        System.loadLibrary("Neutrino");
    }

    public static synchronized void register(Context context) {
        if (registered != null) {
            return;
        }
        registered = new UsbDataReceiver();
        IntentFilter filter = new IntentFilter();
        filter.addAction(ACTION_USB_STATE);
        filter.addAction(UsbManager.ACTION_USB_DEVICE_ATTACHED);
        context.getApplicationContext().registerReceiver(registered, filter);
    }

    @Override
    public void onReceive(Context context, Intent intent) {
        String action = intent.getAction();
        if (ACTION_USB_STATE.equals(action)) {
            boolean data = intent.getBooleanExtra("connected", false) && hasDataFunction(intent);
            boolean rising;
            synchronized (UsbDataReceiver.class) {
                // The sticky state delivered at registration only sets the
                // baseline: a connection already present is not new.
                rising = data && !dataConnected && !isInitialStickyBroadcast();
                dataConnected = data;
            }
            if (rising) {
                nativeOnUsbData();
            }
        } else if (UsbManager.ACTION_USB_DEVICE_ATTACHED.equals(action)) {
            UsbDevice device = (UsbDevice) intent.getParcelableExtra(UsbManager.EXTRA_DEVICE);
            if (device != null && isDataDevice(device)) {
                nativeOnUsbData();
            }
        }
    }

    private static boolean hasDataFunction(Intent intent) {
        for (String f : DATA_FUNCTIONS) {
            if (intent.getBooleanExtra(f, false)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isDataDevice(UsbDevice device) {
        for (int i = 0; i < device.getInterfaceCount(); i++) {
            UsbInterface iface = device.getInterface(i);
            switch (iface.getInterfaceClass()) {
                case 0x08: // mass storage
                case 0x06: // still image, PTP/MTP
                case 0x0a: // CDC data
                case 0xff: // vendor-specific
                    return true;
                default:
                    break;
            }
        }
        return false;
    }

    private static native void nativeOnUsbData();
}
