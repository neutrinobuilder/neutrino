#!/usr/bin/env bash
# inject_jnilibs.sh: post-processing of the APK produced by fyne-cross.
#
# 1. Replaces AndroidManifest.xml with one compiled here that includes
#    android:extractNativeLibs="true" and the KeepAliveService <service>.
#    fyne's internal manifest compiler (binres) does not support these
#    attributes (its Android attribute table stops at API 15,
#    extractNativeLibs is API 23), so no hand-written AndroidManifest.xml in
#    cmd/androidapp/ can produce it through the normal fyne-cross build.
#    Compiled here with "aapt2 link -I android-29.jar" (see
#    build_fynecross_image.sh), outside the fyne pipeline, together with
#    the launcher icon the manifest uses as android:icon/roundIcon: only
#    the adaptive icon of cmd/androidapp/icon_res/ (no plain PNG fallback:
#    minSdkVersion 26 always supports adaptive icons). AndroidManifest.xml,
#    resources.arsc and the res/ files of that link replace fyne's (its
#    resources.arsc holds only its own copy of the icon), so the manifest
#    and the resource table come from one link and the IDs always match.
# 2. Adds one or more lib/<abi>/<name>.so files to the APK
#    (libtor.so, libi2pd.so).
# 3. Compiles KeepAliveService.java (cmd/androidapp/keepalive_java/),
#    CameraQrActivity.java (QR reading from the camera,
#    cmd/androidapp/camera_java/, classpath zxing-core.jar vendored by
#    build_fynecross_image.sh), ScreenOffReceiver.java (lock on screen off,
#    cmd/androidapp/screenlock_java/) and UsbDataReceiver.java (usbNuke,
#    cmd/androidapp/usbnuke_java/) into a single classes2.dex, injected at
#    the root of the APK (and replaces classes.dex, see step 4 in the
#    container script). Android/ART loads extra classesN.dex files
#    natively (no MultiDex.install() or dedicated Application: the
#    declared android:minSdkVersion is 26, the minimum for a Foreground
#    Service). javac is in the Docker image (OpenJDK 17). Dexing does NOT
#    use the d8 of build-tools 33.0.2 in the base image: that R8 build
#    ("3.3.20-dev+aosp5") throws a NullPointerException on any anonymous or
#    non-static inner class (javac always generates an unnamed synthetic
#    "mandated" constructor parameter to capture the outer instance, which
#    that d8 does not handle). r8.jar is used instead (vendored by
#    build_fynecross_image.sh, pinned sha256), invoked as
#    "java -cp r8.jar com.android.tools.r8.D8": the same tool (d8 is R8 in
#    dex-only mode), a newer version without the problem.
#
# Then signs again from scratch: fyne already signs the APK with a fixed
# "debug" key built into fyne (build_androidapp.go), and any change to the
# zip invalidates it.
#
# Usage: bash inject_jnilibs.sh <host-apk> <abi:arm64-v8a|x86_64> <image-tag> <version-name> <version-code> <name1.so>=<host-path1> [<name2.so>=<host-path2> ...]

set -euo pipefail

APK="$1"; ABI="$2"; IMAGE="$3"; VERSION_NAME="$4"; VERSION_CODE="$5"; shift 5
case "${VERSION_CODE}" in
    ''|*[!0-9]*) echo "Error: version code '${VERSION_CODE}' is not a number." >&2; exit 1 ;;
esac
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BUILD_TOOLS=/usr/local/android_sdk/build-tools/33.0.2

apk_rel="${APK#"${ROOT}"/}"
manifest_rel="cmd/androidapp/AndroidManifest.extractlibs.xml"
icon_res_rel="cmd/androidapp/icon_res"
keystore_rel="cmd/androidapp/debug.keystore"
keepalive_java_rel="cmd/androidapp/keepalive_java/neutrino/androidapp/KeepAliveService.java"
camera_java_rel="cmd/androidapp/camera_java/neutrino/androidapp/CameraQrActivity.java"
screenlock_java_rel="cmd/androidapp/screenlock_java/neutrino/androidapp/ScreenOffReceiver.java"
usbnuke_java_rel="cmd/androidapp/usbnuke_java/neutrino/androidapp/UsbDataReceiver.java"
fyne_java_rel="cmd/androidapp/third_party/fyne-v2.8.0-patched/internal/driver/mobile/app"

# Builds, for every name.so=host-path pair given as argument, the
# "cp+chmod+zip" commands to run inside the container: each file ends up in
# lib/<abi>/<name.so> inside the APK.
inject_cmds=""
for pair in "$@"; do
    name="${pair%%=*}"
    host_path="${pair#*=}"
    rel_path="${host_path#"${ROOT}"/}"
    inject_cmds+="cp '${rel_path}' \"\${work}/lib/${ABI}/${name}\"
    chmod 755 \"\${work}/lib/${ABI}/${name}\"
    touch -t 198001010000 \"\${work}/lib/${ABI}/${name}\"
    ( cd \"\${work}\" && zip -q -X -0 app.apk 'lib/${ABI}/${name}' )
"
done

docker run --rm -v "${ROOT}:/work" -w /work "${IMAGE}" sh -euc "
    # Every entry added to the zip gets the fixed date 1980-01-01 00:00 (the
    # DOS format minimum, the same as the entries fyne writes): the APK does
    # not depend on the build time, and apksigner derives the date of the
    # META-INF entries from these. TZ=UTC because zip stores local time.
    export TZ=UTC
    # Signing key of local builds, generated once on the building machine with
    # the well-known fixed password 'android' (the same scheme as the
    # ~/.android/debug.keystore Android Studio generates): an APK built from
    # source installs, but cannot update the published one. The published APKs
    # are signed again at release time with the project's Android key, and
    # listed in the GPG-signed release manifest.
    if [ ! -f '${keystore_rel}' ]; then
        keytool -genkeypair -v -keystore '${keystore_rel}' \
            -storepass android -alias androiddebugkey -keypass android \
            -keyalg RSA -keysize 2048 -validity 10000 \
            -dname 'CN=Neutrino Debug,O=Neutrino,C=IT'
    fi

    work=\$(mktemp -d)

    # 1. Compiles the custom manifest (with extractNativeLibs) and the app
    #    icon (adaptive icon, PNG kept as it is) in one link outside the
    #    fyne pipeline, then extracts the manifest, the resource table and
    #    the res/ files from it.
    mkdir -p \"\${work}/res\"
    cp -r '${icon_res_rel}'/. \"\${work}/res/\"
    ${BUILD_TOOLS}/aapt2 compile --no-crunch --dir \"\${work}/res\" -o \"\${work}/compiled.zip\"
    ${BUILD_TOOLS}/aapt2 link -I /opt/android-29.jar --manifest '${manifest_rel}' \
        --version-name '${VERSION_NAME}' --version-code '${VERSION_CODE}' --replace-version \
        -o \"\${work}/linked.apk\" \"\${work}/compiled.zip\"
    mkdir -p \"\${work}/manifest\"
    ( cd \"\${work}/manifest\" && unzip -q \"\${work}/linked.apk\" AndroidManifest.xml resources.arsc 'res/*' )
    find \"\${work}/manifest\" -exec touch -t 198001010000 {} +

    # 2. Replaces manifest, resource table and icon in the fyne APK. The
    #    resource table is stored uncompressed, as Android expects.
    cp '${apk_rel}' \"\${work}/app.apk\"
    ( cd \"\${work}\" && zip -q -d app.apk AndroidManifest.xml resources.arsc 'res/*' )
    ( cd \"\${work}/manifest\" && zip -q -X \"\${work}/app.apk\" AndroidManifest.xml && zip -q -X -0 \"\${work}/app.apk\" resources.arsc && zip -q -X -r \"\${work}/app.apk\" res )

    mkdir -p \"\${work}/lib/${ABI}\"
    ${inject_cmds}

    # 3. Compiles KeepAliveService.java, CameraQrActivity.java,
    #    ScreenOffReceiver.java and UsbDataReceiver.java to classes2.dex
    #    (together with all the classes of zxing-core.jar CameraQrActivity
    #    needs), injected at the root of the APK (never inside lib/: it is JVM
    #    bytecode, not a native library).
    mkdir -p \"\${work}/kaclasses\" \"\${work}/kadex\"
    # CameraQrActivity.java uses only named static classes, never anonymous
    # ones, so it also dexes with the old d8 of the base image (see the
    # comment at the top of the file). -source/-target 8 for compatibility;
    # -Xlint:-options only silences javac 17's \"obsolete and will be
    # removed\" warning about that choice.
    javac -encoding UTF-8 -source 8 -target 8 -Xlint:-options -bootclasspath /opt/android-29.jar \
        -classpath /opt/zxing-core.jar \
        -d \"\${work}/kaclasses\" '${keepalive_java_rel}' '${camera_java_rel}' '${screenlock_java_rel}' '${usbnuke_java_rel}'
    # Glob on *.class (not a hand-written list): CameraQrActivity has several
    # inner classes (CameraQrActivity\$ClassName) for the Camera2 callbacks,
    # and a hand-written list would silently break whenever their number or
    # names change. r8.jar (not ${BUILD_TOOLS}/d8, see the comment at the
    # top of the file) through \"java -cp\": r8.jar is a plain .jar, with no
    # need for build-tools/ or a shell wrapper.
    java -cp /opt/r8.jar com.android.tools.r8.D8 --lib /opt/android-29.jar --output \"\${work}/kadex\" \
        \"\${work}\"/kaclasses/neutrino/androidapp/*.class \
        /opt/zxing-core.jar
    cp \"\${work}/kadex/classes.dex\" \"\${work}/classes2.dex\"
    touch -t 198001010000 \"\${work}/classes2.dex\"
    ( cd \"\${work}\" && zip -q -X app.apk classes2.dex )

    # 4. Replaces classes.dex (fyne's GoNativeActivity, compiled into the
    #    fyne command of the image, never from the local copy of fyne) with
    #    GoNativeActivity.java and FyneNotificationReceiver.java of
    #    ${fyne_java_rel}, the copy the app is built against with its
    #    changes. android-31.jar: that Java uses API 31 constants.
    mkdir -p \"\${work}/fyneclasses\" \"\${work}/fynedex\"
    javac -encoding UTF-8 -source 8 -target 8 -Xlint:-options -bootclasspath /opt/android-31.jar \
        -d \"\${work}/fyneclasses\" '${fyne_java_rel}/GoNativeActivity.java' '${fyne_java_rel}/FyneNotificationReceiver.java'
    java -cp /opt/r8.jar com.android.tools.r8.D8 --lib /opt/android-31.jar --min-api 26 --output \"\${work}/fynedex\" \
        \"\${work}\"/fyneclasses/org/golang/app/*.class
    cp \"\${work}/fynedex/classes.dex\" \"\${work}/classes.dex\"
    touch -t 198001010000 \"\${work}/classes.dex\"
    ( cd \"\${work}\" && zip -q -d app.apk classes.dex && zip -q -X app.apk classes.dex )

    ${BUILD_TOOLS}/zipalign -f -p 4 \"\${work}/app.apk\" \"\${work}/app.aligned.apk\"
    ${BUILD_TOOLS}/apksigner sign \
        --ks '${keystore_rel}' --ks-pass pass:android --key-pass pass:android \
        --ks-key-alias androiddebugkey \
        --out \"\${work}/app.signed.apk\" \"\${work}/app.aligned.apk\"
    ${BUILD_TOOLS}/apksigner verify \"\${work}/app.signed.apk\"

    cp \"\${work}/app.signed.apk\" '${apk_rel}'
    rm -rf \"\${work}\"
"
echo "==> $(basename "${APK}"): manifest and icon patched (extractNativeLibs=true + KeepAliveService + adaptive icon), $# files injected into lib/${ABI}/, classes2.dex added, classes.dex replaced with the local fyne copy, signed again."
