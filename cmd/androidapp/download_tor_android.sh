#!/usr/bin/env bash
# download_tor_android.sh: downloads libtor.so (arm64-v8a + x86_64) from
# guardianproject/tor-android (Guardian Project, the maintainer of Orbot),
# for injection into jniLibs/ by inject_jnilibs.sh.
#
# No build from source: the project publishes an AAR (a zip) through a Maven
# repository hosted on GitHub, downloadable with curl without
# Gradle/Maven. The AAR already holds jni/<abi>/libtor.so under this exact
# name (no rename, the same layout Orbot uses in jniLibs/<abi>/libtor.so).
# Static: no external libssl/libevent/zstd needed (each ABI folder of the
# AAR holds only libtor.so).
#
# Integrity check: Guardian Project publishes no official SHA256/SHA1 next
# to the AAR, only a detached GPG signature (.asc). It is verified here
# against the fingerprint of Nathan Freitas ("Nathan of Guardian", founder
# of Guardian Project), downloaded from keys.openpgp.org (a keyserver with
# email verification) and pinned explicitly below: the Key ID in the
# signature alone is spoofable.
#
# Usage:
#   bash download_tor_android.sh                     # pinned version (TOR_ANDROID_VERSION below)
#   bash download_tor_android.sh --version=X         # another version (trial, ./build.sh upgrade)
#
# Output: TOR_ANDROID_ARM64_SO / TOR_ANDROID_AMD64_SO (printed) and the
# files themselves in $TOR_ANDROID_CACHE (default:
# cmd/androidapp/.cache-tor-android/).

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "${ROOT}/requirements.sh"
require ${REQ_TOR_ANDROID}
SCRATCH="$(mktemp -d)"
trap 'rm -rf "${SCRATCH}"' EXIT

TOR_ANDROID_VERSION="0.4.9.17.1"
for arg in "$@"; do
    case "${arg}" in
        --version=*) TOR_ANDROID_VERSION="${arg#--version=}" ;;
        *) echo "Error: unknown argument: ${arg}" >&2; exit 1 ;;
    esac
done
CACHE_DIR="${TOR_ANDROID_CACHE:-${ROOT}/cmd/androidapp/.cache-tor-android}"
mkdir -p "${CACHE_DIR}"

ARM64_SO="${CACHE_DIR}/libtor-arm64-v8a.so"
AMD64_SO="${CACHE_DIR}/libtor-x86_64.so"

# Valid cache? Skip everything (download + GPG check) when both files are
# present and .version holds this exact version. The marker is removed
# before the files are replaced and written back only after both are in
# place, so an interrupted download never leaves files labelled with a
# version they do not hold.
VERSION_MARKER="${CACHE_DIR}/.version"
if [ "$(cat "${VERSION_MARKER}" 2>/dev/null)" = "${TOR_ANDROID_VERSION}" ] && [ -s "${ARM64_SO}" ] && [ -s "${AMD64_SO}" ]; then
    echo "==> libtor.so ${TOR_ANDROID_VERSION} already cached (${CACHE_DIR}), skipping the download."
    echo "TOR_ANDROID_ARM64_SO=${ARM64_SO}"
    echo "TOR_ANDROID_AMD64_SO=${AMD64_SO}"
    exit 0
fi

BASE_URL="https://raw.githubusercontent.com/guardianproject/gpmaven/master/info/guardianproject/tor-android/${TOR_ANDROID_VERSION}"
AAR="tor-android-${TOR_ANDROID_VERSION}.aar"

# AAR, signature and key: local copy, upstream, Neutrino mirror
# (internal/upstream_fetch.sh), verified below whatever their source.
. "${ROOT}/internal/upstream_fetch.sh"
UP_TAG="upstream-tor-android-${TOR_ANDROID_VERSION}"

echo "==> Downloading ${AAR} + GPG signature..."
cp "$(upstream_fetch "${UP_TAG}" "${AAR}" "${BASE_URL}/${AAR}")" "${SCRATCH}/${AAR}"
cp "$(upstream_fetch "${UP_TAG}" "${AAR}.asc" "${BASE_URL}/${AAR}.asc")" "${SCRATCH}/${AAR}.asc"

echo "==> Downloading the public key of Nathan Freitas (Guardian Project) from keys.openpgp.org..."
GP_KEY_FINGERPRINT="BBE20FD6DA48A3DD4CC7DF41A801183E69B37AA9"
cp "$(upstream_key "${UP_TAG}" "${GP_KEY_FINGERPRINT}")" "${SCRATCH}/gp-key.asc"

GNUPGHOME="${SCRATCH}/gnupg"
mkdir -m 700 -p "${GNUPGHOME}"
export GNUPGHOME
gpg --quiet --import "${SCRATCH}/gp-key.asc" 2>&1

IMPORTED_FPR="$(gpg --quiet --with-colons --fingerprint "${GP_KEY_FINGERPRINT}" 2>/dev/null | awk -F: '/^fpr:/{print $10; exit}')"
if [ "${IMPORTED_FPR}" != "${GP_KEY_FINGERPRINT}" ]; then
    echo "Error: the downloaded key fingerprint (${IMPORTED_FPR}) does not match the pinned one (${GP_KEY_FINGERPRINT})." >&2
    upstream_discard "${UP_TAG}"
    exit 1
fi

echo "==> Verifying the GPG signature (pinned fingerprint: ${GP_KEY_FINGERPRINT})..."
if ! gpg --quiet --verify "${SCRATCH}/${AAR}.asc" "${SCRATCH}/${AAR}" 2>&1; then
    echo "Error: invalid GPG signature for ${AAR}." >&2
    upstream_discard "${UP_TAG}"
    exit 1
fi
echo "    signature verified: Nathan of Guardian <nathan@guardianproject.info>"
# The AAR carries no license file: the mirror keeps the project's LICENSE
# next to it (text only, not part of the build).
upstream_fetch "${UP_TAG}" LICENSE https://raw.githubusercontent.com/guardianproject/tor-android/master/LICENSE >/dev/null || true

echo "==> Extracting jni/<abi>/libtor.so..."
rm -f "${VERSION_MARKER}"
unzip -p "${SCRATCH}/${AAR}" "jni/arm64-v8a/libtor.so" > "${ARM64_SO}"
unzip -p "${SCRATCH}/${AAR}" "jni/x86_64/libtor.so" > "${AMD64_SO}"
chmod 644 "${ARM64_SO}" "${AMD64_SO}"
rm -f "${CACHE_DIR}"/.version-*
printf '%s\n' "${TOR_ANDROID_VERSION}" > "${VERSION_MARKER}"

echo "==> Done: libtor.so ${TOR_ANDROID_VERSION} (Tor, BSD-3-Clause) in ${CACHE_DIR}"
echo "TOR_ANDROID_ARM64_SO=${ARM64_SO}"
echo "TOR_ANDROID_AMD64_SO=${AMD64_SO}"
