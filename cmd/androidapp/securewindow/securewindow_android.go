//go:build android

// Package securewindow turns FLAG_SECURE on the app's window on or off
// (GoNativeActivity.setSecureWindow, the local copy of fyne), through raw
// JNI via driver.RunNative as keepalive does.
package securewindow

/*
#include <jni.h>
#include <stdlib.h>
#include <string.h>

// setSecureWindow calls activity.setSecureWindow(secure). Returns NULL on
// success, otherwise an error string allocated with strdup (the caller
// must C.free it).
static char *setSecureWindow(uintptr_t jniEnv, uintptr_t ctxObj, int secure) {
    JNIEnv *env = (JNIEnv *)jniEnv;
    jobject activity = (jobject)ctxObj;
    jclass cls = (*env)->GetObjectClass(env, activity);
    jmethodID m = (*env)->GetMethodID(env, cls, "setSecureWindow", "(Z)V");
    if (m == NULL) { (*env)->ExceptionClear(env); return strdup("GetMethodID(setSecureWindow) failed"); }
    (*env)->CallVoidMethod(env, activity, m, (jboolean)(secure != 0));
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return strdup("setSecureWindow() threw"); }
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

// Set turns FLAG_SECURE on (secure) or off. The window starts with it on
// (GoNativeActivity.onCreate).
func Set(secure bool) error {
	var outerErr error
	err := driver.RunNative(func(ctxIface any) error {
		ctx, ok := ctxIface.(*driver.AndroidContext)
		if !ok {
			return fmt.Errorf("securewindow: unexpected native context type %T", ctxIface)
		}
		flag := C.int(0)
		if secure {
			flag = 1
		}
		if cerr := C.setSecureWindow(C.uintptr_t(ctx.Env), C.uintptr_t(ctx.Ctx), flag); cerr != nil {
			outerErr = errors.New("securewindow: " + C.GoString(cerr))
			C.free(unsafe.Pointer(cerr))
		}
		return nil
	})
	if err != nil {
		return err
	}
	return outerErr
}
