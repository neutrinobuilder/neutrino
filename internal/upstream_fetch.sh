#!/usr/bin/env bash
# Copyright (C) 2026 Neutrino
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published
# by the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

# upstream_fetch.sh, sourced by the download and build scripts of Tor, i2pd
# and the Android/macOS libraries.
#
# Every upstream file a Neutrino build starts from (source tarballs, signed
# git tags, prebuilt libraries, checksum files, signatures, signing keys) is
# kept under upstream/<tag>/ at the root of the source tree, and the same
# files are mirrored unchanged as the GitHub pre-release <tag> of the Neutrino
# repository, one per component and version:
#   upstream-tor-<version>            Tor source (Linux builds)
#   upstream-i2pd-<version>           i2pd signed tag as a git bundle (Linux builds)
#   upstream-i2pd-macos-<version>     i2pd macOS bundle
#   upstream-tor-browser-<version>    Tor Browser expert bundles (macOS)
#   upstream-tor-android-<version>    tor-android AAR
#   upstream-i2pd-android-<version>   i2pd-android binaries
# A file is taken from the local copy, else from its upstream location, else
# from the mirror, so a pinned version can still be rebuilt after upstream
# removes it. The mirror is never trusted more than upstream: the caller
# verifies every file against the upstream signing keys, whatever its source.

UPSTREAM_ROOT="${UPSTREAM_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/upstream}"
UPSTREAM_MIRROR_URL="https://github.com/neutrinobuilder/neutrino/releases/download"

# upstream_dir <tag>, local directory of the files of <tag>.
upstream_dir() {
    printf '%s\n' "${UPSTREAM_ROOT}/$1"
}

# upstream_fetch <tag> <file> <upstream-url>, makes <file> available in
# upstream/<tag>/ (local copy, upstream, mirror, in this order) and prints
# its path.
upstream_fetch() {
    local tag="$1" file="$2" url="$3" dir dest
    dir="$(upstream_dir "${tag}")"
    dest="${dir}/${file}"
    mkdir -p "${dir}"
    if [ ! -s "${dest}" ]; then
        if ! curl -fsSL -o "${dest}.tmp" "${url}"; then
            echo "==> ${file}: not available upstream, trying the Neutrino mirror (${tag})..." >&2
            if ! curl -fsSL -o "${dest}.tmp" "${UPSTREAM_MIRROR_URL}/${tag}/${file}"; then
                rm -f "${dest}.tmp"
                echo "Error: ${file} found neither upstream (${url}) nor in the Neutrino mirror (${tag})." >&2
                return 1
            fi
        fi
        mv "${dest}.tmp" "${dest}"
    fi
    printf '%s\n' "${dest}"
}

# upstream_key <tag> <fingerprint>, makes the public key <fingerprint>.asc
# available in upstream/<tag>/ (local copy, keys.openpgp.org, mirror) and
# prints its path. The caller checks the fingerprint after importing it.
upstream_key() {
    upstream_fetch "$1" "$2.asc" "https://keys.openpgp.org/vks/v1/by-fingerprint/$2"
}

# upstream_git_bundle <tag> <file> <repo-url> <git-tag>, makes a git bundle of
# the signed tag <git-tag> (tag object and full history, so "git tag -v" works
# on a clone of it) available in upstream/<tag>/ and prints its path: built
# from the upstream repository, else downloaded from the mirror.
upstream_git_bundle() {
    local tag="$1" file="$2" repo="$3" ref="$4" dir dest work
    dir="$(upstream_dir "${tag}")"
    dest="${dir}/${file}"
    mkdir -p "${dir}"
    if [ ! -s "${dest}" ]; then
        work="$(mktemp -d)"
        if git clone --quiet --bare --single-branch --branch "${ref}" "${repo}" "${work}/repo.git" 2>/dev/null \
            && git -C "${work}/repo.git" bundle create "${dest}.tmp" "refs/tags/${ref}" 2>/dev/null; then
            mv "${dest}.tmp" "${dest}"
        else
            rm -f "${dest}.tmp"
            echo "==> ${file}: not available upstream, trying the Neutrino mirror (${tag})..." >&2
            if ! curl -fsSL -o "${dest}.tmp" "${UPSTREAM_MIRROR_URL}/${tag}/${file}"; then
                rm -rf "${dest}.tmp" "${work}"
                echo "Error: ${file} found neither upstream (${repo}) nor in the Neutrino mirror (${tag})." >&2
                return 1
            fi
            mv "${dest}.tmp" "${dest}"
        fi
        rm -rf "${work}"
    fi
    printf '%s\n' "${dest}"
}

# upstream_discard <tag>, removes the local copy of <tag> after a failed
# verification, so the next run downloads it again.
upstream_discard() {
    rm -rf "$(upstream_dir "$1")"
    echo "Removed the local copy $(upstream_dir "$1")/ (it did not verify)." >&2
}
