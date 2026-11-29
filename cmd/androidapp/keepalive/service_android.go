//go:build android

// Package keepalive starts the Android Foreground Service (KeepAliveService,
// see cmd/androidapp/keepalive_java/), never through a gomobile/gobind
// bind, raw JNI via driver.RunNative, the same scheme already used in
// internal/androidnative/nativelibdir_android.go (root module). Lives in
// cmd/androidapp (not the root module): unlike nativeLibraryDir, no other
// root-module package needs it, so there's no reason to cross the module
// boundary.
package keepalive

/*
#include <jni.h>
#include <stdlib.h>
#include <string.h>

// startKeepAliveService(env, ctx, className, text) builds an explicit
// Intent toward className (neutrino/androidapp/KeepAliveService, must stay
// manually synchronized with the Java package in keepalive_java/ and with
// the <service> in AndroidManifest.extractlibs.xml), with the notification
// text as EXTRA_TEXT, and starts it with Context.startForegroundService (the
// service calls startForeground within 5s). Returns NULL on success,
// otherwise an error string allocated with strdup (the caller must C.free
// it).
static char *startKeepAliveService(uintptr_t jniEnv, uintptr_t ctxObj, const char *className, const char *text) {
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

    jmethodID putExtraStr = (*env)->GetMethodID(env, intentClass, "putExtra", "(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;");
    if (putExtraStr == NULL) { (*env)->ExceptionClear(env); return strdup("GetMethodID(putExtra string) failed"); }
    jstring textKey = (*env)->NewStringUTF(env, "text");
    jstring jText = (*env)->NewStringUTF(env, text);
    (*env)->CallObjectMethod(env, intent, putExtraStr, textKey, jText);
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return strdup("putExtra(text) threw"); }

    jmethodID startFg = (*env)->GetMethodID(env, contextClass, "startForegroundService",
        "(Landroid/content/Intent;)Landroid/content/ComponentName;");
    if (startFg == NULL) { (*env)->ExceptionClear(env); return strdup("GetMethodID(startForegroundService) failed"); }
    (*env)->CallObjectMethod(env, context, startFg, intent);
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return strdup("startForegroundService() threw"); }
    return NULL;
}

// stopKeepAliveService(env, ctx, className) builds the same explicit
// Intent as startKeepAliveService and calls Context.stopService, used by
// /quit (Android equivalent, screens/quit.go) to release the persistent
// notification before returning to the unlock screen: without this, the
// process would stay "pinned" in the foreground even with every
// connection already closed (KeepAliveService.java: START_STICKY only
// restarts if the OS kills the service for memory, never on an explicit
// stopService() call like this one: the notification disappears with
// the service, no onDestroy to write by hand). Same error scheme (NULL =
// success, otherwise a strdup string the caller frees).
static char *stopKeepAliveService(uintptr_t jniEnv, uintptr_t ctxObj, const char *className) {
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

    jmethodID stopSvc = (*env)->GetMethodID(env, contextClass, "stopService",
        "(Landroid/content/Intent;)Z");
    if (stopSvc == NULL) { (*env)->ExceptionClear(env); return strdup("GetMethodID(stopService) failed"); }
    (*env)->CallBooleanMethod(env, context, stopSvc, intent);
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return strdup("stopService() threw"); }
    return NULL;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"unsafe"

	"fyne.io/fyne/v2/driver"
)

// serviceClassName must stay manually synchronized with the Java package
// in keepalive_java/neutrino/androidapp/KeepAliveService.java and with
// the <service android:name="..."> in AndroidManifest.extractlibs.xml.
const serviceClassName = "neutrino.androidapp.KeepAliveService"

// Start starts KeepAliveService in the foreground, best-effort: a
// failure (e.g. an APK built without the class/dex injected, or a device
// denying the FOREGROUND_SERVICE permission) must never fail the app's
// startup, only give up the anti-suspension protection: the error should
// only be logged by the caller, never shown as a blocker. text is the
// notification text, already localized by the caller.
func Start(text string) error {
	var outerErr error
	err := driver.RunNative(func(ctxIface any) error {
		ctx, ok := ctxIface.(*driver.AndroidContext)
		if !ok {
			return fmt.Errorf("keepalive: unexpected native context type %T", ctxIface)
		}
		cClassName := C.CString(serviceClassName)
		defer C.free(unsafe.Pointer(cClassName))
		cText := C.CString(text)
		defer C.free(unsafe.Pointer(cText))
		cerr := C.startKeepAliveService(C.uintptr_t(ctx.Env), C.uintptr_t(ctx.Ctx), cClassName, cText)
		if cerr != nil {
			msg := C.GoString(cerr)
			C.free(unsafe.Pointer(cerr))
			outerErr = errors.New("keepalive: " + msg)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return outerErr
}

// Stop stops KeepAliveService (releases the persistent notification),
// best-effort like Start, a failure must never block /quit: in the worst
// case the notification stays until Android decides on its own to
// terminate the process, which isn't a security problem (no connection
// remains open at that point, only the service itself).
func Stop() error {
	var outerErr error
	err := driver.RunNative(func(ctxIface any) error {
		ctx, ok := ctxIface.(*driver.AndroidContext)
		if !ok {
			return fmt.Errorf("keepalive: unexpected native context type %T", ctxIface)
		}
		cClassName := C.CString(serviceClassName)
		defer C.free(unsafe.Pointer(cClassName))
		cerr := C.stopKeepAliveService(C.uintptr_t(ctx.Env), C.uintptr_t(ctx.Ctx), cClassName)
		if cerr != nil {
			msg := C.GoString(cerr)
			C.free(unsafe.Pointer(cerr))
			outerErr = errors.New("keepalive: " + msg)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return outerErr
}
