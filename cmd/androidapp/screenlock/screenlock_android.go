//go:build android

package screenlock

/*
#include <jni.h>
#include <stdlib.h>
#include <string.h>

// registerScreenOff loads className through the app's class loader (a
// class of the injected classes2.dex, not reachable with FindClass from
// a native thread) and calls its static register(Context). Returns NULL
// on success, otherwise a strdup error string the caller frees.
static char *registerScreenOff(uintptr_t jniEnv, uintptr_t ctxObj, const char *className) {
    JNIEnv *env = (JNIEnv *)jniEnv;
    jobject context = (jobject)ctxObj;

    jclass contextClass = (*env)->GetObjectClass(env, context);
    jmethodID getClassLoader = (*env)->GetMethodID(env, contextClass, "getClassLoader", "()Ljava/lang/ClassLoader;");
    if (getClassLoader == NULL) { (*env)->ExceptionClear(env); return strdup("GetMethodID(getClassLoader) failed"); }
    jobject loader = (*env)->CallObjectMethod(env, context, getClassLoader);
    if ((*env)->ExceptionCheck(env) || loader == NULL) { (*env)->ExceptionClear(env); return strdup("getClassLoader() failed"); }

    jclass loaderClass = (*env)->FindClass(env, "java/lang/ClassLoader");
    if (loaderClass == NULL) { (*env)->ExceptionClear(env); return strdup("FindClass(ClassLoader) failed"); }
    jmethodID loadClass = (*env)->GetMethodID(env, loaderClass, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;");
    if (loadClass == NULL) { (*env)->ExceptionClear(env); return strdup("GetMethodID(loadClass) failed"); }
    jstring jName = (*env)->NewStringUTF(env, className);
    jclass receiverClass = (jclass)(*env)->CallObjectMethod(env, loader, loadClass, jName);
    if ((*env)->ExceptionCheck(env) || receiverClass == NULL) { (*env)->ExceptionClear(env); return strdup("loadClass(ScreenOffReceiver) failed"); }

    jmethodID reg = (*env)->GetStaticMethodID(env, receiverClass, "register", "(Landroid/content/Context;)V");
    if (reg == NULL) { (*env)->ExceptionClear(env); return strdup("GetStaticMethodID(register) failed"); }
    (*env)->CallStaticVoidMethod(env, receiverClass, reg, context);
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return strdup("register() threw"); }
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

// receiverClassName must match
// screenlock_java/neutrino/androidapp/ScreenOffReceiver.java.
const receiverClassName = "neutrino.androidapp.ScreenOffReceiver"

// Watch registers the screen-off receiver (once, whatever the number of
// calls) and returns a channel signalled each time the screen turns off.
// Call it only once the app's main loop runs.
func Watch() (<-chan struct{}, error) {
	ch := subscribe()
	var regErr error
	err := driver.RunNative(func(ctxIface any) error {
		ctx, ok := ctxIface.(*driver.AndroidContext)
		if !ok {
			return fmt.Errorf("screenlock: unexpected native context %T", ctxIface)
		}
		cName := C.CString(receiverClassName)
		defer C.free(unsafe.Pointer(cName))
		if cerr := C.registerScreenOff(C.uintptr_t(ctx.Env), C.uintptr_t(ctx.Ctx), cName); cerr != nil {
			regErr = errors.New("screenlock: " + C.GoString(cerr))
			C.free(unsafe.Pointer(cerr))
		}
		return nil
	})
	if err != nil {
		return ch, err
	}
	return ch, regErr
}

//export Java_neutrino_androidapp_ScreenOffReceiver_nativeOnScreenOff
func Java_neutrino_androidapp_ScreenOffReceiver_nativeOnScreenOff(env *C.JNIEnv, clazz C.jclass) {
	notify()
}
