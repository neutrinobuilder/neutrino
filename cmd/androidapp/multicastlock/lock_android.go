//go:build android

// Package multicastlock holds the Wi-Fi multicast lock
// (WifiManager.MulticastLock) while an indoor sync runs: without it many
// phones drop the multicast packets arriving over Wi-Fi, so the phone
// never hears the other device's announcements. Raw JNI via
// driver.RunNative, the same scheme as the keepalive package.
package multicastlock

/*
#include <jni.h>
#include <stdlib.h>
#include <string.h>

// lockRef is the global reference to the MulticastLock, created on the
// first acquire and kept for the life of the process.
static jobject lockRef = NULL;

// acquireMulticastLock creates the lock (not reference counted) on the
// first call, then acquires it. Returns NULL on success, otherwise an
// error string allocated with strdup (the caller must C.free it).
static char *acquireMulticastLock(uintptr_t jniEnv, uintptr_t ctxObj, const char *tag) {
    JNIEnv *env = (JNIEnv *)jniEnv;
    jobject context = (jobject)ctxObj;

    if (lockRef == NULL) {
        jclass contextClass = (*env)->GetObjectClass(env, context);
        jmethodID getApp = (*env)->GetMethodID(env, contextClass, "getApplicationContext", "()Landroid/content/Context;");
        if (getApp == NULL) { (*env)->ExceptionClear(env); return strdup("GetMethodID(getApplicationContext) failed"); }
        jobject app = (*env)->CallObjectMethod(env, context, getApp);
        if ((*env)->ExceptionCheck(env) || app == NULL) { (*env)->ExceptionClear(env); return strdup("getApplicationContext() failed"); }

        jclass appClass = (*env)->GetObjectClass(env, app);
        jmethodID getSys = (*env)->GetMethodID(env, appClass, "getSystemService", "(Ljava/lang/String;)Ljava/lang/Object;");
        if (getSys == NULL) { (*env)->ExceptionClear(env); return strdup("GetMethodID(getSystemService) failed"); }
        jstring wifiName = (*env)->NewStringUTF(env, "wifi");
        jobject wifi = (*env)->CallObjectMethod(env, app, getSys, wifiName);
        if ((*env)->ExceptionCheck(env) || wifi == NULL) { (*env)->ExceptionClear(env); return strdup("getSystemService(wifi) failed"); }

        jclass wifiClass = (*env)->GetObjectClass(env, wifi);
        jmethodID create = (*env)->GetMethodID(env, wifiClass, "createMulticastLock",
            "(Ljava/lang/String;)Landroid/net/wifi/WifiManager$MulticastLock;");
        if (create == NULL) { (*env)->ExceptionClear(env); return strdup("GetMethodID(createMulticastLock) failed"); }
        jstring jTag = (*env)->NewStringUTF(env, tag);
        jobject lock = (*env)->CallObjectMethod(env, wifi, create, jTag);
        if ((*env)->ExceptionCheck(env) || lock == NULL) { (*env)->ExceptionClear(env); return strdup("createMulticastLock() failed"); }

        jclass lockClass = (*env)->GetObjectClass(env, lock);
        jmethodID setRef = (*env)->GetMethodID(env, lockClass, "setReferenceCounted", "(Z)V");
        if (setRef == NULL) { (*env)->ExceptionClear(env); return strdup("GetMethodID(setReferenceCounted) failed"); }
        (*env)->CallVoidMethod(env, lock, setRef, JNI_FALSE);
        if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return strdup("setReferenceCounted() threw"); }
        lockRef = (*env)->NewGlobalRef(env, lock);
    }

    jclass lockClass = (*env)->GetObjectClass(env, lockRef);
    jmethodID acquire = (*env)->GetMethodID(env, lockClass, "acquire", "()V");
    if (acquire == NULL) { (*env)->ExceptionClear(env); return strdup("GetMethodID(acquire) failed"); }
    (*env)->CallVoidMethod(env, lockRef, acquire);
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return strdup("acquire() threw"); }
    return NULL;
}

// releaseMulticastLock releases the lock if it is held. Same error
// scheme as acquireMulticastLock.
static char *releaseMulticastLock(uintptr_t jniEnv) {
    JNIEnv *env = (JNIEnv *)jniEnv;
    if (lockRef == NULL) { return NULL; }
    jclass lockClass = (*env)->GetObjectClass(env, lockRef);
    jmethodID isHeld = (*env)->GetMethodID(env, lockClass, "isHeld", "()Z");
    if (isHeld == NULL) { (*env)->ExceptionClear(env); return strdup("GetMethodID(isHeld) failed"); }
    jboolean held = (*env)->CallBooleanMethod(env, lockRef, isHeld);
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return strdup("isHeld() threw"); }
    if (!held) { return NULL; }
    jmethodID release = (*env)->GetMethodID(env, lockClass, "release", "()V");
    if (release == NULL) { (*env)->ExceptionClear(env); return strdup("GetMethodID(release) failed"); }
    (*env)->CallVoidMethod(env, lockRef, release);
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return strdup("release() threw"); }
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

// lockTag names the lock in the system's diagnostics.
const lockTag = "neutrino-indoor"

// Acquire takes the Wi-Fi multicast lock. Needs the
// CHANGE_WIFI_MULTICAST_STATE permission in the manifest.
func Acquire() error {
	var outerErr error
	err := driver.RunNative(func(ctxIface any) error {
		ctx, ok := ctxIface.(*driver.AndroidContext)
		if !ok {
			return fmt.Errorf("multicastlock: unexpected native context type %T", ctxIface)
		}
		cTag := C.CString(lockTag)
		defer C.free(unsafe.Pointer(cTag))
		if cerr := C.acquireMulticastLock(C.uintptr_t(ctx.Env), C.uintptr_t(ctx.Ctx), cTag); cerr != nil {
			outerErr = errors.New("multicastlock: " + C.GoString(cerr))
			C.free(unsafe.Pointer(cerr))
		}
		return nil
	})
	if err != nil {
		return err
	}
	return outerErr
}

// Release releases the lock taken by Acquire, if held.
func Release() error {
	var outerErr error
	err := driver.RunNative(func(ctxIface any) error {
		ctx, ok := ctxIface.(*driver.AndroidContext)
		if !ok {
			return fmt.Errorf("multicastlock: unexpected native context type %T", ctxIface)
		}
		if cerr := C.releaseMulticastLock(C.uintptr_t(ctx.Env)); cerr != nil {
			outerErr = errors.New("multicastlock: " + C.GoString(cerr))
			C.free(unsafe.Pointer(cerr))
		}
		return nil
	})
	if err != nil {
		return err
	}
	return outerErr
}
