#!/usr/bin/env bash
# build_fynecross_image.sh: builds the Docker image "bash build_neutrino.sh
# apk" uses to compile the Android APK with fyne-cross.
#
# Why: the official fyneio/fyne-cross-images:android image ships a Go version
# older than the one this repo's go.mod requires, and sets GOTOOLCHAIN=local
# (no automatic download of the right toolchain). This script downloads the
# official Go tarball, checks its sha256 against the go.dev API and puts it
# inside a derived image, with no network access DURING the Docker build
# itself (downloads happen here on the host, never inside the container).
#
# The same image also lacks libc++.so (the host-side C++ runtime, not the
# per-ABI Android one in the NDK bundle): zipalign (build-tools 33.0.2) needs
# it and otherwise fails with "error while loading shared libraries:
# libc++.so: cannot open shared object file". The Debian (bookworm) .debs of
# libc++1-14 and its direct dependencies (libc++abi1-14, libunwind-14) are
# downloaded here and checked against the SHA256 hashes of the official
# ftp.debian.org Packages index (same principle as the Go tarball: network
# only on the host, never inside the container).
#
# The same image also lacks android.jar (SDK platform), which "aapt2 link"
# needs to compile an AndroidManifest.xml with
# android:extractNativeLibs="true": fyne's internal manifest compiler (binres)
# does not support it (its Android attribute table stops at API 15,
# extractNativeLibs arrived with API 23). Without extractNativeLibs=true
# Android never extracts the native executables named as .so in jniLibs/ as
# real files (it only maps them for dlopen): inject_jnilibs.sh uses this
# android.jar to compile a separate manifest and put it into the fyne APK
# after the build. Downloaded from the official Android SDK repository (the
# same source as sdkmanager) and checked against the sha1 published in
# Google's repository XML.
#
# Usage:
#   bash build_fynecross_image.sh              # reads the version from ../../go.mod
#   bash build_fynecross_image.sh 1.26.2       # explicit version
#
# Image tag: neutrino-fynecross-android:go<version>

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "${ROOT}/requirements.sh"
require ${REQ_FYNECROSS_IMAGE}
SCRATCH="$(mktemp -d)"
trap 'rm -rf "${SCRATCH}"' EXIT

GO_VERSION="${1:-}"
if [ -z "${GO_VERSION}" ]; then
    GO_VERSION="$(grep -E '^go [0-9]+\.[0-9]+' "${ROOT}/go.mod" | awk '{print $2}')"
fi
if [ -z "${GO_VERSION}" ]; then
    echo "Error: cannot read the Go version from ${ROOT}/go.mod, pass it explicitly." >&2
    exit 1
fi

TARBALL="go${GO_VERSION}.linux-amd64.tar.gz"
URL="https://go.dev/dl/${TARBALL}"
IMAGE_TAG="neutrino-fynecross-android:go${GO_VERSION}"
# The image carries the sha256 of this script: build.sh and build_neutrino.sh
# rebuild it whenever the label differs from the script in the tree, so any
# change here reaches every machine at its next build, with no manual step.
SCRIPT_SHA256="$(sha256sum "${BASH_SOURCE[0]}" | awk '{print $1}')"
# Base image pinned by digest (the "android" tag of fyneio/fyne-cross-images
# when pinned): the tag alone moves, and with it the JDK, aapt2 and the
# fyne command that builds the APK. Listed in dist/neutrino-build-recipe.txt.
BASE_IMAGE="fyneio/fyne-cross-images@sha256:2c3691e599f7b318490c684c23af430fe18e3fe9cec3236f6203753ef4014f75"

echo "==> Downloading ${TARBALL}..."
curl -sL -o "${SCRATCH}/${TARBALL}" "${URL}"

echo "==> Checking sha256 against go.dev..."
# Reads the go.dev JSON catalog with a minimal Go program (go is already a
# requirement of this script): finds the file by name, unique in the
# catalog, and prints its sha256.
cat > "${SCRATCH}/gosha.go" <<'GOEOF'
package main

import (
	"encoding/json"
	"fmt"
	"os"
)

func main() {
	var rels []struct {
		Files []struct {
			Filename string `json:"filename"`
			Sha256   string `json:"sha256"`
		} `json:"files"`
	}
	if err := json.NewDecoder(os.Stdin).Decode(&rels); err != nil {
		os.Exit(1)
	}
	for _, r := range rels {
		for _, f := range r.Files {
			if f.Filename == os.Args[1] {
				fmt.Println(f.Sha256)
				return
			}
		}
	}
}
GOEOF
EXPECTED_SHA="$(curl -s "https://go.dev/dl/?mode=json&include=all" \
    | (cd "${SCRATCH}" && go run gosha.go "${TARBALL}"))"
if [ -z "${EXPECTED_SHA}" ]; then
    echo "Error: version go${GO_VERSION} not found in the go.dev catalog (linux/amd64)." >&2
    exit 1
fi
ACTUAL_SHA="$(sha256sum "${SCRATCH}/${TARBALL}" | awk '{print $1}')"
if [ "${EXPECTED_SHA}" != "${ACTUAL_SHA}" ]; then
    echo "Error: sha256 mismatch (want ${EXPECTED_SHA}, got ${ACTUAL_SHA})." >&2
    exit 1
fi
echo "    sha256 verified: ${ACTUAL_SHA}"

echo "==> Downloading libc++1-14 + dependencies (needed by zipalign, missing in the base image)..."
DEBIAN_POOL="http://ftp.debian.org/debian/pool/main/l/llvm-toolchain-14"
declare -A LIBCXX_DEBS=(
    ["libc++1-14_14.0.6-12_amd64.deb"]="e25732a2aeb5ea0a3b0e069dfefac201659a9b96ad572693c1e22fd85c90abbf"
    ["libc++abi1-14_14.0.6-12_amd64.deb"]="36f947832ba07ae944543dcab6f5a6c1cc1b02741aad2a2165834f35121b88fb"
    ["libunwind-14_14.0.6-12_amd64.deb"]="a3d11439ce2560c0e3314a8f08daeaa901513b560fb4c2fd5a908d04dc3a7657"
)
for deb in "${!LIBCXX_DEBS[@]}"; do
    curl -sL -o "${SCRATCH}/${deb}" "${DEBIAN_POOL}/${deb}"
    actual="$(sha256sum "${SCRATCH}/${deb}" | awk '{print $1}')"
    expected="${LIBCXX_DEBS[${deb}]}"
    if [ "${actual}" != "${expected}" ]; then
        echo "Error: sha256 mismatch for ${deb} (want ${expected}, got ${actual})." >&2
        exit 1
    fi
done
echo "    sha256 verified for all three packages."

echo "==> Downloading android.jar (platform android-29, for aapt2 link)..."
PLATFORM_ZIP="platform-29_r05.zip"
PLATFORM_SHA1="9d8a7e0ffa5168dbca6c60355b9129c6c7572aff"
curl -sL -o "${SCRATCH}/${PLATFORM_ZIP}" "https://dl.google.com/android/repository/${PLATFORM_ZIP}"
ACTUAL_PLATFORM_SHA1="$(sha1sum "${SCRATCH}/${PLATFORM_ZIP}" | awk '{print $1}')"
if [ "${ACTUAL_PLATFORM_SHA1}" != "${PLATFORM_SHA1}" ]; then
    echo "Error: sha1 mismatch for ${PLATFORM_ZIP} (want ${PLATFORM_SHA1}, got ${ACTUAL_PLATFORM_SHA1})." >&2
    exit 1
fi
unzip -p "${SCRATCH}/${PLATFORM_ZIP}" "android-10/android.jar" > "${SCRATCH}/android-29.jar"
echo "    sha1 verified, android.jar extracted."

echo "==> Downloading android.jar (platform android-31, to compile fyne's GoNativeActivity.java)..."
PLATFORM31_ZIP="platform-31_r01.zip"
PLATFORM31_SHA1="ca5bcaa565cb37e9d287051d6dd0e49a5426ec29"
curl -sL -o "${SCRATCH}/${PLATFORM31_ZIP}" "https://dl.google.com/android/repository/${PLATFORM31_ZIP}"
ACTUAL_PLATFORM31_SHA1="$(sha1sum "${SCRATCH}/${PLATFORM31_ZIP}" | awk '{print $1}')"
if [ "${ACTUAL_PLATFORM31_SHA1}" != "${PLATFORM31_SHA1}" ]; then
    echo "Error: sha1 mismatch for ${PLATFORM31_ZIP} (want ${PLATFORM31_SHA1}, got ${ACTUAL_PLATFORM31_SHA1})." >&2
    exit 1
fi
unzip -p "${SCRATCH}/${PLATFORM31_ZIP}" "android-12/android.jar" > "${SCRATCH}/android-31.jar"
echo "    sha1 verified, android.jar extracted."

echo "==> Downloading zxing-core.jar (QR reading from the camera, CameraQrActivity in camera_java/)..."
ZXING_VERSION="3.5.3"
ZXING_SHA256="8d8064c1636fdaef7189dd9055c7d59950a8940a12f2293956446ec3c109fd82"
curl -sL -o "${SCRATCH}/zxing-core.jar" "https://repo1.maven.org/maven2/com/google/zxing/core/${ZXING_VERSION}/core-${ZXING_VERSION}.jar"
ACTUAL_ZXING_SHA256="$(sha256sum "${SCRATCH}/zxing-core.jar" | awk '{print $1}')"
if [ "${ACTUAL_ZXING_SHA256}" != "${ZXING_SHA256}" ]; then
    echo "Error: sha256 mismatch for zxing-core.jar (want ${ZXING_SHA256}, got ${ACTUAL_ZXING_SHA256})." >&2
    exit 1
fi
echo "    sha256 verified."

echo "==> Downloading r8.jar (newer dexer, replaces the old d8 of build-tools 33.0.2 in the base image, which throws a NullPointerException on any anonymous or non-static inner class)..."
R8_VERSION="9.1.31"
R8_SHA256="3b4de3053885da105e39c15212261d22653d6d1b5eb92323dd04ae913cc8286f"
curl -sL -o "${SCRATCH}/r8.jar" "https://dl.google.com/dl/android/maven2/com/android/tools/r8/${R8_VERSION}/r8-${R8_VERSION}.jar"
ACTUAL_R8_SHA256="$(sha256sum "${SCRATCH}/r8.jar" | awk '{print $1}')"
if [ "${ACTUAL_R8_SHA256}" != "${R8_SHA256}" ]; then
    echo "Error: sha256 mismatch for r8.jar (want ${R8_SHA256}, got ${ACTUAL_R8_SHA256})." >&2
    exit 1
fi
echo "    sha256 verified."

echo "==> Checking/pulling the base image ${BASE_IMAGE} (nothing is downloaded again if already local)..."
if ! docker pull "${BASE_IMAGE}"; then
    echo "Error: cannot pull ${BASE_IMAGE}, check the network connection of the Docker daemon." >&2
    exit 1
fi

cat > "${SCRATCH}/Dockerfile" <<EOF
FROM ${BASE_IMAGE}
COPY ${TARBALL} /tmp/${TARBALL}
RUN rm -rf /usr/local/go \\
    && tar -C /usr/local -xzf /tmp/${TARBALL} \\
    && rm /tmp/${TARBALL}
COPY libc++1-14_14.0.6-12_amd64.deb libc++abi1-14_14.0.6-12_amd64.deb libunwind-14_14.0.6-12_amd64.deb /tmp/
RUN dpkg -i /tmp/libunwind-14_14.0.6-12_amd64.deb /tmp/libc++abi1-14_14.0.6-12_amd64.deb /tmp/libc++1-14_14.0.6-12_amd64.deb \\
    && rm /tmp/*.deb \\
    && ln -sf /usr/lib/x86_64-linux-gnu/libc++.so.1 /usr/lib/x86_64-linux-gnu/libc++.so
COPY android-29.jar /opt/android-29.jar
COPY android-31.jar /opt/android-31.jar
COPY zxing-core.jar /opt/zxing-core.jar
COPY r8.jar /opt/r8.jar
LABEL neutrino.image-script-sha256="${SCRIPT_SHA256}"
EOF

echo "==> Building ${IMAGE_TAG}..."
docker build -t "${IMAGE_TAG}" "${SCRATCH}"

echo "==> Done: ${IMAGE_TAG}"
docker run --rm "${IMAGE_TAG}" go version
