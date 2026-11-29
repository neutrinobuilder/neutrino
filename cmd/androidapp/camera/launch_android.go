//go:build android

// Starts CameraQrActivity (cmd/androidapp/camera_java/): raw JNI, the same
// scheme as keepalive/service_android.go (Go→Java, launching the Activity)
// plus the opposite direction (Java→Go): frames and the outcome come back
// through native methods exported from Go with cgo (nativeOnQrFrame,
// nativeOnQrDone below), not fire-and-forget like keepalive. No gomobile/gobind:
// libNeutrino.so is already loaded by GoNativeActivity at app startup
// (meta-data android.app.lib_name="Neutrino" in the manifest); the JVM
// resolves the symbols by name following the standard JNI convention
// (Java_<package>_<class>_<method>), no RegisterNatives needed.
package camera

/*
#include <jni.h>
#include <stdlib.h>
#include <string.h>

// startCameraActivity(env, ctx, className, label, doneLabel) builds an
// explicit Intent toward className with two extras (EXTRA_LABEL=label,
// EXTRA_DONE_LABEL=doneLabel) and calls Context.startActivity: the same
// scheme as startKeepAliveService in keepalive/service_android.go, with
// startActivity in place of startForegroundService/startService. Returns
// NULL on success, otherwise an error string allocated with strdup (the Go
// caller must C.free it).
static char *startCameraActivity(uintptr_t jniEnv, uintptr_t ctxObj, const char *className, const char *label, const char *doneLabel) {
    JNIEnv *env = (JNIEnv *)jniEnv;
    jobject context = (jobject)ctxObj;

    jclass intentClass = (*env)->FindClass(env, "android/content/Intent");
    if (intentClass == NULL) { (*env)->ExceptionClear(env); return strdup("FindClass(Intent) failed"); }

    jmethodID intentCtor = (*env)->GetMethodID(env, intentClass, "<init>", "()V");
    if (intentCtor == NULL) { (*env)->ExceptionClear(env); return strdup("GetMethodID(Intent.<init>) failed"); }
    jobject intent = (*env)->NewObject(env, intentClass, intentCtor);
    if (intent == NULL) { return strdup("NewObject(Intent) failed"); }

    jclass contextClass = (*env)->GetObjectClass(env, context);
    jmethodID getPackageName = (*env)->GetMethodID(env, contextClass, "getPackageName", "()Ljava/lang/String;");
    if (getPackageName == NULL) { (*env)->ExceptionClear(env); return strdup("GetMethodID(getPackageName) failed"); }
    jstring pkgName = (jstring)(*env)->CallObjectMethod(env, context, getPackageName);
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return strdup("getPackageName() threw"); }

    jmethodID setClassName = (*env)->GetMethodID(env, intentClass, "setClassName",
        "(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;");
    if (setClassName == NULL) { (*env)->ExceptionClear(env); return strdup("GetMethodID(setClassName) failed"); }
    jstring jClassName = (*env)->NewStringUTF(env, className);
    (*env)->CallObjectMethod(env, intent, setClassName, pkgName, jClassName);
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return strdup("setClassName() threw"); }

    if (label != NULL) {
        jmethodID putExtraStr = (*env)->GetMethodID(env, intentClass, "putExtra", "(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;");
        if (putExtraStr == NULL) { (*env)->ExceptionClear(env); return strdup("GetMethodID(putExtra string) failed"); }
        jstring labelKey = (*env)->NewStringUTF(env, "label");
        jstring jLabel = (*env)->NewStringUTF(env, label);
        (*env)->CallObjectMethod(env, intent, putExtraStr, labelKey, jLabel);
        if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return strdup("putExtra(label) threw"); }
    }

    if (doneLabel != NULL) {
        jmethodID putExtraStr = (*env)->GetMethodID(env, intentClass, "putExtra", "(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;");
        if (putExtraStr == NULL) { (*env)->ExceptionClear(env); return strdup("GetMethodID(putExtra string) failed"); }
        jstring doneKey = (*env)->NewStringUTF(env, "done_label");
        jstring jDone = (*env)->NewStringUTF(env, doneLabel);
        (*env)->CallObjectMethod(env, intent, putExtraStr, doneKey, jDone);
        if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return strdup("putExtra(done_label) threw"); }
    }

    jmethodID startActivity = (*env)->GetMethodID(env, contextClass, "startActivity",
        "(Landroid/content/Intent;)V");
    if (startActivity == NULL) { (*env)->ExceptionClear(env); return strdup("GetMethodID(startActivity) failed"); }
    (*env)->CallVoidMethod(env, context, startActivity, intent);
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return strdup("startActivity() threw"); }
    return NULL;
}

// cachedActivityClass: global ref to CameraQrActivity, set once by
// cacheActivityClass below. Needed because FindClass(), when called from a
// thread attached to the JVM via AttachCurrentThread (driver.RunNative:
// the case of requestCameraFinishFromEnv/updateCameraLabelFromEnv below),
// resolves against the bootstrap classloader: it sees system classes
// (android/content/Intent, used by startCameraActivity) but NEVER an app
// class like this one: FindClass always returns NULL there, silently. A
// jclass received as a parameter from a native method invoked BY the JVM
// (nativeOnQrFrame below) instead already has the app's classloader
// active, but it's valid only as a local reference for the duration of
// that single call, and must be promoted to a global ref with
// NewGlobalRef to survive and remain usable from any other thread
// afterward.
static jclass cachedActivityClass = NULL;

// cacheActivityClass must be called ONLY from inside a native method
// invoked by the JVM (nativeOnQrFrame), never from a thread attached via
// driver.RunNative, see cachedActivityClass above.
static void cacheActivityClass(JNIEnv *env, jclass clazz) {
    if (cachedActivityClass == NULL) {
        cachedActivityClass = (*env)->NewGlobalRef(env, clazz);
    }
}

// requestCameraFinish calls the static method
// CameraQrActivity.requestFinish(), used by nativeOnQrFrame to request
// the Activity's automatic closure as soon as the Go caller
// (qroptical.Receiver) signals it has collected enough frames, without
// waiting for the user to tap "Done" manually. No Context needed (static
// method): reuses the same JNIEnv* already available in the current
// native method, on the same thread (the camera's bgHandler): a
// reentrant but safe JNI call, because requestFinish() on the Java side
// just does a non-blocking runOnUiThread(...).
static void requestCameraFinish(JNIEnv *env) {
    jclass cls = cachedActivityClass;
    if (cls == NULL) {
        cls = (*env)->FindClass(env, "neutrino/androidapp/CameraQrActivity");
        if (cls == NULL) { (*env)->ExceptionClear(env); return; }
    }
    jmethodID m = (*env)->GetStaticMethodID(env, cls, "requestFinish", "()V");
    if (m == NULL) { (*env)->ExceptionClear(env); return; }
    (*env)->CallStaticVoidMethod(env, cls, m);
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); }
}

// requestCameraFinishFromEnv is requestCameraFinish above, callable from a
// context that only has a uintptr_t (driver.RunNative, see RequestFinish in
// Go below) instead of an already-in-hand JNIEnv*, used by the scan
// timeout (screens/qroptical.go), which runs on an ordinary Go timer, not
// on a native method invoked by the JVM like nativeOnQrFrame.
static void requestCameraFinishFromEnv(uintptr_t jniEnv) {
    requestCameraFinish((JNIEnv *)jniEnv);
}

// updateCameraLabelFromEnv calls the static method
// CameraQrActivity.updateLabel(String): the same scheme as
// requestCameraFinishFromEnv above (uintptr_t, not an already-in-hand
// JNIEnv*): the Go caller (screens/qroptical.go, screens/qrread.go)
// updates the text shown above the preview every time the fountain-code
// receiver's progress changes, not from a native method invoked by the
// JVM but from the same goroutine that processes each frame: gives the
// same progress feedback the desktop already provides ("blocks N/M" in
// the terminal), not just a static label.
static void updateCameraLabelFromEnv(uintptr_t jniEnv, const char *text) {
    JNIEnv *env = (JNIEnv *)jniEnv;
    jclass cls = cachedActivityClass;
    if (cls == NULL) {
        cls = (*env)->FindClass(env, "neutrino/androidapp/CameraQrActivity");
        if (cls == NULL) { (*env)->ExceptionClear(env); return; }
    }
    jmethodID m = (*env)->GetStaticMethodID(env, cls, "updateLabel", "(Ljava/lang/String;)V");
    if (m == NULL) { (*env)->ExceptionClear(env); return; }
    jstring jText = (*env)->NewStringUTF(env, text);
    (*env)->CallStaticVoidMethod(env, cls, m, jText);
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); }
}

// jstringToChars copies a jstring's UTF-8 content (NULL allowed, returning
// NULL in that case) into a C string allocated with strdup: the Go
// caller frees it with C.free. Unlike startCameraActivity above (which
// receives a uintptr_t from the driver.AndroidContext boundary), env here
// already arrives as a real JNIEnv*, a direct parameter of the native
// method called by the JVM, no cast needed.
static char *jstringToChars(JNIEnv *env, jstring s) {
    if (s == NULL) {
        return NULL;
    }
    const char *chars = (*env)->GetStringUTFChars(env, s, NULL);
    if (chars == NULL) {
        return NULL;
    }
    char *copy = strdup(chars);
    (*env)->ReleaseStringUTFChars(env, s, chars);
    return copy;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"unsafe"

	"fyne.io/fyne/v2/driver"
)

// activityClassName must stay manually synchronized with the Java package
// in camera_java/neutrino/androidapp/CameraQrActivity.java and with the
// <activity android:name="..."> in AndroidManifest.extractlibs.xml: the
// same kind of manual synchronization already documented for
// KeepAliveService (keepalive/service_android.go).
const activityClassName = "neutrino.androidapp.CameraQrActivity"

// ScanContinuous starts CameraQrActivity (see CameraQrActivity.java and
// internal/qroptical), calling onFrame for EVERY frame decoded (even
// repeatedly, if the same animated QR code stays on screen). If onFrame
// returns true (the caller, typically qroptical.Receiver, has collected
// enough frames), the Activity closes on its own, no need for the user to tap
// "Done" manually. Otherwise the user closes it themselves (the "Done" button
// or the Back key), or a camera error closes it. Either way, exactly ONE call
// to onDone arrives when the Activity closes. label and doneLabel, already
// localized by the caller, are the text shown above the preview and the text
// of the "Done" button.
//
// Both callbacks arrive on an arbitrary thread/goroutine (the JNI native
// methods below are called by the JVM on CameraQrActivity's threads, never on
// Fyne's event loop): the caller must wrap any UI-touching code in
// fyne.Do(...).
func ScanContinuous(label, doneLabel string, onFrame func(text string) bool, onDone func(err error)) {
	if onFrame == nil || onDone == nil {
		return
	}
	setPendingFrame(onFrame)
	setPending(onDone)
	err := driver.RunNative(func(ctxIface any) error {
		ctx, ok := ctxIface.(*driver.AndroidContext)
		if !ok {
			return fmt.Errorf("camera: unexpected native context type %T", ctxIface)
		}
		cClassName := C.CString(activityClassName)
		defer C.free(unsafe.Pointer(cClassName))
		cLabel := C.CString(label)
		defer C.free(unsafe.Pointer(cLabel))
		cDone := C.CString(doneLabel)
		defer C.free(unsafe.Pointer(cDone))
		cerr := C.startCameraActivity(C.uintptr_t(ctx.Env), C.uintptr_t(ctx.Ctx), cClassName, cLabel, cDone)
		if cerr != nil {
			msg := C.GoString(cerr)
			C.free(unsafe.Pointer(cerr))
			return errors.New("camera: " + msg)
		}
		return nil
	})
	if err != nil {
		deliver(err)
	}
}

// RequestFinish forces CameraQrActivity to close, if still open: uses
// driver.RunNative to get a valid JNIEnv (the same scheme
// ScanContinuous uses to START the Activity), unlike the "I've collected
// enough frames" automatic closure (inside nativeOnQrFrame, which already
// has a JNIEnv* on hand since it's called by the JVM). Backs the scan
// timeout (screens/qroptical.go): the desktop's counterpart expires after
// qrOpticalScanTimeout, so a scan must not stay open indefinitely here if
// the user never taps "Done" manually. Safe no-op if the Activity is no
// longer open: requestFinish() on the Java side is already a no-op in
// that case (CameraQrActivity.currentInstance null).
func RequestFinish() {
	_ = driver.RunNative(func(ctxIface any) error {
		ctx, ok := ctxIface.(*driver.AndroidContext)
		if !ok {
			return fmt.Errorf("camera: unexpected native context type %T", ctxIface)
		}
		C.requestCameraFinishFromEnv(C.uintptr_t(ctx.Env))
		return nil
	})
}

// UpdateLabel updates the text shown above CameraQrActivity's preview, if
// still open, safe no-op otherwise (the same no-op behavior as
// RequestFinish when the Activity is no longer open). Meant for a
// scan's progress (ScanContinuous): the caller
// (screens/qroptical.go, screens/qrread.go) calls it every time a new
// distinct frame is read (qroptical.Receiver.Frames), giving the same
// progress feedback the desktop prints to the terminal (frames read,
// blocks reconstructed N/M).
func UpdateLabel(text string) {
	_ = driver.RunNative(func(ctxIface any) error {
		ctx, ok := ctxIface.(*driver.AndroidContext)
		if !ok {
			return fmt.Errorf("camera: unexpected native context type %T", ctxIface)
		}
		cText := C.CString(text)
		defer C.free(unsafe.Pointer(cText))
		C.updateCameraLabelFromEnv(C.uintptr_t(ctx.Env), cText)
		return nil
	})
}

// Java_neutrino_androidapp_CameraQrActivity_nativeOnQrFrame is the native
// method private static native void nativeOnQrFrame(String text), called
// once per frame decoded. Caches cachedActivityClass BEFORE deliverFrame:
// deliverFrame synchronously calls the Go caller's onFrame callback
// (screens/qrread.go, screens/qroptical.go), which can already invoke
// camera.UpdateLabel on the very first frame (qroptical.Receiver.Started()
// becomes true immediately): the cache must be ready BEFORE that, not
// after. If the onFrame callback registered by ScanContinuous returns
// true, immediately requests the Activity's automatic closure
// (requestCameraFinish, the same env, same thread, as this call, no
// need for driver.RunNative).
//
//export Java_neutrino_androidapp_CameraQrActivity_nativeOnQrFrame
func Java_neutrino_androidapp_CameraQrActivity_nativeOnQrFrame(env *C.JNIEnv, clazz C.jclass, jText C.jstring) {
	C.cacheActivityClass(env, clazz)
	if deliverFrame(jstringToGo(env, jText)) {
		C.requestCameraFinish(env)
	}
}

// Java_neutrino_androidapp_CameraQrActivity_nativeOnQrDone is the native
// method declared in CameraQrActivity.java (private static native void
// nativeOnQrDone(String error)), called exactly once when the Activity
// closes: resolved by the JVM by name following the standard JNI
// convention (Java_<package>_<class>_<method>, package with "." replaced
// by "_"), no RegisterNatives needed. error is empty for a requested
// close, "cancelled" for the Back key, otherwise the camera error.
//
//export Java_neutrino_androidapp_CameraQrActivity_nativeOnQrDone
func Java_neutrino_androidapp_CameraQrActivity_nativeOnQrDone(env *C.JNIEnv, clazz C.jclass, jErr C.jstring) {
	errText := jstringToGo(env, jErr)
	var err error
	switch {
	case errText == "cancelled":
		err = ErrCancelled
	case errText != "":
		err = errors.New(errText)
	}
	deliver(err)
}

func jstringToGo(env *C.JNIEnv, s C.jstring) string {
	cChars := C.jstringToChars(env, s)
	if cChars == nil {
		return ""
	}
	defer C.free(unsafe.Pointer(cChars))
	return C.GoString(cChars)
}
