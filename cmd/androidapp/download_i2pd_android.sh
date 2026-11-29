#!/usr/bin/env bash
# download_i2pd_android.sh: downloads libi2pd.so (arm64-v8a + x86_64) from
# PurpleI2P/i2pd-android, for injection into jniLibs/ by inject_jnilibs.sh.
#
# No build from source: every GitHub release publishes an asset
# i2pd_<version>_android_binary.zip with ready-to-run ELF executables per
# ABI (i2pd-aarch64, i2pd-x86_64, ...). Unlike libtor.so they are not named
# as .so: they are renamed lib*.so at injection time, since
# extractNativeLibs applies only to lib*.so files.
#
# Integrity check: the release publishes SHA512SUMS + SHA512SUMS.asc (a GPG
# signature over the whole checksum file, not one .asc per asset as for
# tor-android), verified here against the fingerprint of R4SAS (long-time
# i2pd team member), downloaded from keys.openpgp.org (a keyserver with
# email verification) and pinned explicitly below.
#
# Usage:
#   bash download_i2pd_android.sh                     # pinned version (I2PD_ANDROID_VERSION below)
#   bash download_i2pd_android.sh --version=X         # another version (trial, ./build.sh upgrade)
#
# Output: I2PD_ANDROID_ARM64_SO / I2PD_ANDROID_AMD64_SO (printed) and the
# files themselves in $I2PD_ANDROID_CACHE (default:
# cmd/androidapp/.cache-i2pd-android/).

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "${ROOT}/requirements.sh"
require ${REQ_I2PD_ANDROID}
SCRATCH="$(mktemp -d)"
trap 'rm -rf "${SCRATCH}"' EXIT

I2PD_ANDROID_VERSION="2.61.0"
for arg in "$@"; do
    case "${arg}" in
        --version=*) I2PD_ANDROID_VERSION="${arg#--version=}" ;;
        *) echo "Error: unknown argument: ${arg}" >&2; exit 1 ;;
    esac
done
CACHE_DIR="${I2PD_ANDROID_CACHE:-${ROOT}/cmd/androidapp/.cache-i2pd-android}"
mkdir -p "${CACHE_DIR}"

ARM64_SO="${CACHE_DIR}/libi2pd-arm64-v8a.so"
AMD64_SO="${CACHE_DIR}/libi2pd-x86_64.so"

# Valid cache? Skip everything (download + GPG check) when both files are
# present and .version holds this exact version. The marker is removed
# before the files are replaced and written back only after both are in
# place, so an interrupted download never leaves files labelled with a
# version they do not hold.
VERSION_MARKER="${CACHE_DIR}/.version"
if [ "$(cat "${VERSION_MARKER}" 2>/dev/null)" = "${I2PD_ANDROID_VERSION}" ] && [ -s "${ARM64_SO}" ] && [ -s "${AMD64_SO}" ]; then
    echo "==> libi2pd.so ${I2PD_ANDROID_VERSION} already cached (${CACHE_DIR}), skipping the download."
    echo "I2PD_ANDROID_ARM64_SO=${ARM64_SO}"
    echo "I2PD_ANDROID_AMD64_SO=${AMD64_SO}"
    exit 0
fi

BASE_URL="https://github.com/PurpleI2P/i2pd-android/releases/download/${I2PD_ANDROID_VERSION}"
ZIP="i2pd_${I2PD_ANDROID_VERSION}_android_binary.zip"
# Zip, checksums, signature and key: local copy, upstream, Neutrino mirror
# (internal/upstream_fetch.sh), verified below whatever their source.
. "${ROOT}/internal/upstream_fetch.sh"
UP_TAG="upstream-i2pd-android-${I2PD_ANDROID_VERSION}"

echo "==> Downloading ${ZIP} + signed SHA512SUMS..."
cp "$(upstream_fetch "${UP_TAG}" "${ZIP}" "${BASE_URL}/${ZIP}")" "${SCRATCH}/${ZIP}"
cp "$(upstream_fetch "${UP_TAG}" SHA512SUMS "${BASE_URL}/SHA512SUMS")" "${SCRATCH}/SHA512SUMS"
cp "$(upstream_fetch "${UP_TAG}" SHA512SUMS.asc "${BASE_URL}/SHA512SUMS.asc")" "${SCRATCH}/SHA512SUMS.asc"

echo "==> Downloading the public key of R4SAS (i2pd) from keys.openpgp.org..."
I2PD_KEY_FINGERPRINT="951928BB317024EFD053D73C66F6C87B98EBCFE2"
cp "$(upstream_key "${UP_TAG}" "${I2PD_KEY_FINGERPRINT}")" "${SCRATCH}/i2pd-key.asc"

GNUPGHOME="${SCRATCH}/gnupg"
mkdir -m 700 -p "${GNUPGHOME}"
export GNUPGHOME
gpg --quiet --import "${SCRATCH}/i2pd-key.asc" 2>&1

IMPORTED_FPR="$(gpg --quiet --with-colons --fingerprint "${I2PD_KEY_FINGERPRINT}" 2>/dev/null | awk -F: '/^fpr:/{print $10; exit}')"
if [ "${IMPORTED_FPR}" != "${I2PD_KEY_FINGERPRINT}" ]; then
    echo "Error: the downloaded key fingerprint (${IMPORTED_FPR}) does not match the pinned one (${I2PD_KEY_FINGERPRINT})." >&2
    upstream_discard "${UP_TAG}"
    exit 1
fi

echo "==> Verifying the GPG signature of SHA512SUMS (pinned fingerprint: ${I2PD_KEY_FINGERPRINT})..."
if ! gpg --quiet --verify "${SCRATCH}/SHA512SUMS.asc" "${SCRATCH}/SHA512SUMS" 2>&1; then
    echo "Error: invalid GPG signature for SHA512SUMS." >&2
    upstream_discard "${UP_TAG}"
    exit 1
fi
echo "    signature verified: R4SAS <r4sas@i2pmail.org>"

echo "==> Verifying the SHA512 hash of ${ZIP}..."
EXPECTED_SHA="$(awk -v f="${ZIP}" '$2 == "*"f {print $1}' "${SCRATCH}/SHA512SUMS")"
if [ -z "${EXPECTED_SHA}" ]; then
    echo "Error: no hash found for ${ZIP} in SHA512SUMS." >&2
    upstream_discard "${UP_TAG}"
    exit 1
fi
ACTUAL_SHA="$(sha512sum "${SCRATCH}/${ZIP}" | awk '{print $1}')"
if [ "${EXPECTED_SHA}" != "${ACTUAL_SHA}" ]; then
    echo "Error: sha512 mismatch for ${ZIP} (want ${EXPECTED_SHA}, got ${ACTUAL_SHA})." >&2
    upstream_discard "${UP_TAG}"
    exit 1
fi
echo "    sha512 verified."
# The zip carries no license file: the mirror keeps the project's LICENSE
# next to it (text only, not part of the build).
upstream_fetch "${UP_TAG}" LICENSE https://raw.githubusercontent.com/PurpleI2P/i2pd-android/master/LICENSE >/dev/null || true

echo "==> Extracting the per-ABI binaries..."
rm -f "${VERSION_MARKER}"
unzip -p "${SCRATCH}/${ZIP}" "i2pd-aarch64" > "${ARM64_SO}"
unzip -p "${SCRATCH}/${ZIP}" "i2pd-x86_64" > "${AMD64_SO}"
chmod 644 "${ARM64_SO}" "${AMD64_SO}"
rm -f "${CACHE_DIR}"/.version-*
printf '%s\n' "${I2PD_ANDROID_VERSION}" > "${VERSION_MARKER}"

echo "==> Done: libi2pd.so ${I2PD_ANDROID_VERSION} (i2pd, BSD-3-Clause) in ${CACHE_DIR}"
echo "I2PD_ANDROID_ARM64_SO=${ARM64_SO}"
echo "I2PD_ANDROID_AMD64_SO=${AMD64_SO}"
