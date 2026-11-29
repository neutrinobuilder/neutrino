package neutrino.androidapp;

import android.Manifest;
import android.app.Activity;
import android.content.pm.PackageManager;
import android.graphics.ImageFormat;
import android.hardware.camera2.CameraAccessException;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.hardware.camera2.params.StreamConfigurationMap;
import android.media.Image;
import android.media.ImageReader;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.Size;
import android.view.Surface;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.TextView;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.MultiFormatReader;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.ReaderException;
import com.google.zxing.Result;
import com.google.zxing.common.HybridBinarizer;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

// CameraQrActivity reads QR codes from the back camera and hands every
// decoded frame to Go, with Camera2 + zxing-core (a pure Java library, no
// Android/Google Play Services dependency: no ML Kit, no
// zxing-android-embedded, which ships as an AAR the build pipeline (javac+d8
// on plain .java files, no Gradle/Maven) cannot resolve).
//
// No XML resources (res/layout/...): inject_jnilibs.sh only compiles .java
// files with javac, with no resource compilation, so the UI (a SurfaceView
// for the preview plus an instruction TextView on top) is built by hand in
// Java, without setContentView(int) on a layout.
//
// Started from Go with an explicit Intent (cmd/androidapp/camera/
// launch_android.go, the same raw JNI as keepalive/service_android.go).
// Frames and the final outcome go back to Go through native methods
// (nativeOnQrFrame, nativeOnQrDone), plain JNI with no gomobile/gobind:
// libNeutrino.so (loaded by GoNativeActivity at startup, meta-data
// android.app.lib_name="Neutrino" in the manifest) exports the symbols by
// their JNI names (Java_neutrino_androidapp_CameraQrActivity_<method>),
// resolved by the JVM without RegisterNatives.
//
// The Activity stays open and hands Go EVERY successfully decoded frame
// (nativeOnQrFrame), repeats included: the Go caller decides when it has
// what it needs (a single QR, all the parts of a multi-QR, enough fountain
// code blocks) and closes it through requestFinish(). The user closes it
// with the "Done" button or the system Back key.
//
// All callbacks (SurfaceHolder/CameraDevice/CameraCaptureSession/
// ImageReader/Runnable) are named STATIC classes holding an explicit
// reference to this Activity, never anonymous classes: older d8 versions
// (build-tools 33.0.2, R8 "3.3.20-dev+aosp5") crash with a
// NullPointerException on the synthetic "mandated" constructor parameter
// javac generates for every non-static inner/anonymous class.
public class CameraQrActivity extends Activity {
    private static final int PERMISSION_REQUEST_CODE = 4201;

    // EXTRA_LABEL, optional: text shown above the preview, passed by Go
    // already localized (internal/i18n). When missing, a default English
    // text is shown.
    public static final String EXTRA_LABEL = "label";
    // EXTRA_DONE_LABEL, optional: text of the "Done" button, passed by Go
    // already localized. When missing, an English default is shown.
    public static final String EXTRA_DONE_LABEL = "done_label";

    // currentInstance exists only for requestFinish() below: it lets Go
    // close the Activity as soon as qroptical.Receiver has rebuilt the whole
    // payload, without waiting for the user to tap "Done". volatile:
    // onCreate/onDestroy run on the UI thread, requestFinish() is called by
    // nativeOnQrFrame on the camera bgHandler.
    private static volatile CameraQrActivity currentInstance;

    private CameraDevice cameraDevice;
    private CameraCaptureSession captureSession;
    private ImageReader imageReader;
    private HandlerThread bgThread;
    private Handler bgHandler;
    private final AtomicBoolean resultSent = new AtomicBoolean(false);
    private final MultiFormatReader qrReader = new MultiFormatReader();
    private boolean userStopped;
    // labelView is an instance field so that updateLabel() below can change
    // the text while the scan runs (fountain code frame progress).
    private TextView labelView;

    static {
        System.loadLibrary("Neutrino");
    }

    // requestFinish() is called by Go (launch_android.go,
    // requestCameraFinish) when the ScanContinuous caller reports that the
    // frames collected so far are enough: it closes the Activity as if the
    // user had tapped "Done". A static method with no Context/Intent,
    // reachable through JNI with GetStaticMethodID+CallStaticVoidMethod on
    // the JNIEnv available inside nativeOnQrFrame. No-op when no Activity is
    // active.
    public static void requestFinish() {
        CameraQrActivity activity = currentInstance;
        if (activity != null) {
            activity.userStopped = true;
            activity.runOnUiThread(new FinishRunnable(activity));
        }
    }

    // updateLabel() is called by Go (launch_android.go, UpdateLabel) to
    // change the text above the preview while the scan runs,
    // typically with the fountain code progress ("N/M blocks"). Same scheme
    // as requestFinish() above (static, no-op when no Activity is active).
    // The initial text (EXTRA_LABEL, onCreate) stays until the first call.
    public static void updateLabel(String text) {
        CameraQrActivity activity = currentInstance;
        if (activity != null) {
            activity.runOnUiThread(new UpdateLabelRunnable(activity, text));
        }
    }

    // nativeOnQrDone: exactly one call per Activity, when it closes. error
    // is null for a requested close ("Done" button, requestFinish()),
    // "cancelled" for the Back key, otherwise the camera error.
    private static native void nativeOnQrDone(String error);
    // nativeOnQrFrame: one call for EVERY successfully decoded frame.
    // Duplicates (the same animated QR read several times while on screen)
    // arrive as they are: the Go caller deduplicates them
    // (qroptical.Receiver).
    private static native void nativeOnQrFrame(String text);

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        currentInstance = this;

        String labelText = getIntent().getStringExtra(EXTRA_LABEL);
        if (labelText == null) {
            labelText = "Frame the QR code...";
        }

        Map<DecodeHintType, Object> hints = new EnumMap<>(DecodeHintType.class);
        hints.put(DecodeHintType.POSSIBLE_FORMATS, Collections.singletonList(BarcodeFormat.QR_CODE));
        qrReader.setHints(hints);

        labelView = new TextView(this);
        labelView.setText(labelText);
        labelView.setTextColor(0xFFFFFFFF);
        labelView.setBackgroundColor(0x80000000);
        labelView.setPadding(24, 24, 24, 24);

        SurfaceView surfaceView = new SurfaceView(this);
        FrameLayout root = new FrameLayout(this);
        root.addView(surfaceView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        root.addView(labelView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        Button doneButton = new Button(this);
        String doneText = getIntent().getStringExtra(EXTRA_DONE_LABEL);
        doneButton.setText(doneText != null ? doneText : "Done");
        doneButton.setOnClickListener(new DoneClickListener(this));
        FrameLayout.LayoutParams doneParams = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        doneParams.gravity = android.view.Gravity.BOTTOM | android.view.Gravity.CENTER_HORIZONTAL;
        doneParams.bottomMargin = 48;
        root.addView(doneButton, doneParams);

        setContentView(root);

        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.CAMERA}, PERMISSION_REQUEST_CODE);
            return;
        }

        surfaceView.getHolder().addCallback(new PreviewSurfaceCallback(this));
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode != PERMISSION_REQUEST_CODE) {
            return;
        }
        if (grantResults.length == 0 || grantResults[0] != PackageManager.PERMISSION_GRANTED) {
            finishWithError("camera permission denied");
            return;
        }
        // Runs onCreate again, now with the permission granted, instead of
        // duplicating the UI construction and camera opening here.
        recreate();
    }

    private void openCamera(Surface previewSurface) {
        bgThread = new HandlerThread("qr-camera");
        bgThread.start();
        bgHandler = new Handler(bgThread.getLooper());

        CameraManager manager = (CameraManager) getSystemService(CAMERA_SERVICE);
        try {
            String cameraId = pickBackCamera(manager);
            if (cameraId == null) {
                finishWithError("no camera available");
                return;
            }

            StreamConfigurationMap map = manager.getCameraCharacteristics(cameraId)
                    .get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
            if (map == null) {
                finishWithError("camera configuration not available");
                return;
            }
            Size target = pickPreviewSize(map);

            imageReader = ImageReader.newInstance(target.getWidth(), target.getHeight(), ImageFormat.YUV_420_888, 2);
            imageReader.setOnImageAvailableListener(new ImageAvailableListener(this), bgHandler);

            if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
                finishWithError("camera permission denied");
                return;
            }
            manager.openCamera(cameraId, new CameraStateCallback(this, previewSurface), bgHandler);
        } catch (CameraAccessException e) {
            finishWithError("camera access failed: " + e.getMessage());
        }
    }

    private String pickBackCamera(CameraManager manager) throws CameraAccessException {
        for (String id : manager.getCameraIdList()) {
            CameraCharacteristics chars = manager.getCameraCharacteristics(id);
            Integer facing = chars.get(CameraCharacteristics.LENS_FACING);
            if (facing != null && facing == CameraCharacteristics.LENS_FACING_BACK) {
                return id;
            }
        }
        String[] ids = manager.getCameraIdList();
        return ids.length > 0 ? ids[0] : null;
    }

    private Size pickPreviewSize(StreamConfigurationMap map) {
        Size[] sizes = map.getOutputSizes(ImageFormat.YUV_420_888);
        Size best = null;
        for (Size s : sizes) {
            if (s.getWidth() <= 1280 && s.getHeight() <= 720) {
                if (best == null || (s.getWidth() * s.getHeight()) > (best.getWidth() * best.getHeight())) {
                    best = s;
                }
            }
        }
        return best != null ? best : sizes[0];
    }

    private void startSession(Surface previewSurface) {
        try {
            CaptureRequest.Builder builder = cameraDevice.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
            builder.addTarget(previewSurface);
            builder.addTarget(imageReader.getSurface());

            cameraDevice.createCaptureSession(
                    Arrays.asList(previewSurface, imageReader.getSurface()),
                    new SessionStateCallback(this, builder), bgHandler);
        } catch (CameraAccessException e) {
            finishWithError("session start failed: " + e.getMessage());
        }
    }

    // handleImageAvailable runs on the bgHandler thread, NEVER on the UI
    // thread. A frame with no readable QR throws ReaderException
    // (NotFoundException/ChecksumException/FormatException), caught and
    // ignored: the next frame tries again.
    private void handleImageAvailable(ImageReader ir) {
        Image image = ir.acquireLatestImage();
        if (image == null) {
            return;
        }
        try {
            if (resultSent.get()) {
                return;
            }
            Image.Plane yPlane = image.getPlanes()[0];
            ByteBuffer buf = yPlane.getBuffer();
            int rowStride = yPlane.getRowStride();
            int width = image.getWidth();
            int height = image.getHeight();

            // The Y row may carry padding past width (rowStride > width):
            // PlanarYUVLuminanceSource expects a packed width*height array,
            // so with padding the rows are copied one by one.
            byte[] data;
            if (rowStride == width) {
                data = new byte[buf.remaining()];
                buf.get(data);
            } else {
                data = new byte[width * height];
                byte[] row = new byte[rowStride];
                int outPos = 0;
                for (int y = 0; y < height; y++) {
                    buf.position(y * rowStride);
                    buf.get(row, 0, Math.min(rowStride, buf.remaining()));
                    System.arraycopy(row, 0, data, outPos, width);
                    outPos += width;
                }
            }

            PlanarYUVLuminanceSource source = new PlanarYUVLuminanceSource(
                    data, width, height, 0, 0, width, height, false);
            BinaryBitmap bitmap = new BinaryBitmap(new HybridBinarizer(source));
            try {
                Result result = qrReader.decode(bitmap);
                // The Activity stays open: Go decides when it has collected
                // enough frames.
                nativeOnQrFrame(result.getText());
            } catch (ReaderException notFound) {
                // no readable QR in this frame, the next one arrives shortly
            } finally {
                qrReader.reset();
            }
        } finally {
            image.close();
        }
    }

    // finishWithError closes the Activity reporting a camera error.
    // resultSent.compareAndSet makes nativeOnQrDone fire once even when
    // called concurrently (an error while the user presses Back, a camera
    // error during close...).
    private void finishWithError(String error) {
        if (resultSent.compareAndSet(false, true)) {
            nativeOnQrDone(error);
        }
        runOnUiThread(new FinishRunnable(this));
    }

    @Override
    protected void onDestroy() {
        if (currentInstance == this) {
            currentInstance = null;
        }
        try {
            if (captureSession != null) {
                captureSession.close();
            }
            if (cameraDevice != null) {
                cameraDevice.close();
            }
            if (imageReader != null) {
                imageReader.close();
            }
            if (bgThread != null) {
                bgThread.quitSafely();
            }
        } catch (Exception ignored) {
        }
        // Every close that did not go through finishWithError still
        // notifies Go, otherwise camera.ScanContinuous would wait forever.
        // userStopped tells a requested close ("Done" button,
        // requestFinish()) from an interruption (Back key): only the latter
        // is "cancelled" for Go.
        if (resultSent.compareAndSet(false, true)) {
            nativeOnQrDone(userStopped ? null : "cancelled");
        }
        super.onDestroy();
    }

    // --- named static callbacks, see the comment at the top of the file ---

    private static class PreviewSurfaceCallback implements SurfaceHolder.Callback {
        private final CameraQrActivity activity;

        PreviewSurfaceCallback(CameraQrActivity activity) {
            this.activity = activity;
        }

        @Override
        public void surfaceCreated(SurfaceHolder holder) {
            activity.openCamera(holder.getSurface());
        }

        @Override
        public void surfaceChanged(SurfaceHolder holder, int format, int width, int height) {
        }

        @Override
        public void surfaceDestroyed(SurfaceHolder holder) {
        }
    }

    private static class ImageAvailableListener implements ImageReader.OnImageAvailableListener {
        private final CameraQrActivity activity;

        ImageAvailableListener(CameraQrActivity activity) {
            this.activity = activity;
        }

        @Override
        public void onImageAvailable(ImageReader ir) {
            activity.handleImageAvailable(ir);
        }
    }

    private static class CameraStateCallback extends CameraDevice.StateCallback {
        private final CameraQrActivity activity;
        private final Surface previewSurface;

        CameraStateCallback(CameraQrActivity activity, Surface previewSurface) {
            this.activity = activity;
            this.previewSurface = previewSurface;
        }

        @Override
        public void onOpened(CameraDevice device) {
            activity.cameraDevice = device;
            activity.startSession(previewSurface);
        }

        @Override
        public void onDisconnected(CameraDevice device) {
            device.close();
            activity.cameraDevice = null;
        }

        @Override
        public void onError(CameraDevice device, int error) {
            device.close();
            activity.cameraDevice = null;
            activity.finishWithError("camera open error: " + error);
        }
    }

    private static class SessionStateCallback extends CameraCaptureSession.StateCallback {
        private final CameraQrActivity activity;
        private final CaptureRequest.Builder builder;

        SessionStateCallback(CameraQrActivity activity, CaptureRequest.Builder builder) {
            this.activity = activity;
            this.builder = builder;
        }

        @Override
        public void onConfigured(CameraCaptureSession session) {
            activity.captureSession = session;
            try {
                session.setRepeatingRequest(builder.build(), null, activity.bgHandler);
            } catch (CameraAccessException e) {
                activity.finishWithError("preview start failed: " + e.getMessage());
            }
        }

        @Override
        public void onConfigureFailed(CameraCaptureSession session) {
            activity.finishWithError("camera configuration failed");
        }
    }

    private static class DoneClickListener implements android.view.View.OnClickListener {
        private final CameraQrActivity activity;

        DoneClickListener(CameraQrActivity activity) {
            this.activity = activity;
        }

        @Override
        public void onClick(android.view.View v) {
            activity.userStopped = true;
            activity.finish();
        }
    }

    private static class FinishRunnable implements Runnable {
        private final CameraQrActivity activity;

        FinishRunnable(CameraQrActivity activity) {
            this.activity = activity;
        }

        @Override
        public void run() {
            activity.finish();
        }
    }

    private static class UpdateLabelRunnable implements Runnable {
        private final CameraQrActivity activity;
        private final String text;

        UpdateLabelRunnable(CameraQrActivity activity, String text) {
            this.activity = activity;
            this.text = text;
        }

        @Override
        public void run() {
            if (activity.labelView != null) {
                activity.labelView.setText(text);
            }
        }
    }
}
