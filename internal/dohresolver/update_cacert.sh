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

# Regenerates internal/dohresolver/cacert.pem from the Debian
# ca-certificates bundle of this host, the only TLS trust store Neutrino
# embeds (DNS-over-HTTPS resolvers and the bridges download).
#
#   bash internal/dohresolver/update_cacert.sh          regenerate
#   bash internal/dohresolver/update_cacert.sh --check  only compare, exit 1 if different
#
# Before writing, the new bundle must verify the TLS chain of every host
# Neutrino reaches through it; a bundle that fails one is never written.

set -euo pipefail

. "$(cd "$(dirname "$0")/../.." && pwd)/requirements.sh"
require ${REQ_CACERT}

SRC="/etc/ssl/certs/ca-certificates.crt"
DEST="$(cd "$(dirname "$0")" && pwd)/cacert.pem"
HOSTS="cloudflare-dns.com dns.quad9.net dns.google bridges.torproject.org"

if [ ! -s "${SRC}" ]; then
    echo "Error: ${SRC} not found (Debian/Ubuntu: apt install ca-certificates)." >&2
    exit 1
fi

if cmp -s "${SRC}" "${DEST}"; then
    echo "cacert.pem matches ${SRC}."
    exit 0
fi
if [ "${1:-}" = "--check" ]; then
    echo "cacert.pem differs from ${SRC}."
    exit 1
fi

for h in ${HOSTS}; do
    code="$(echo | timeout 20 openssl s_client -connect "${h}:443" -servername "${h}" \
        -CAfile "${SRC}" -verify_return_error 2>/dev/null | grep -m1 "Verify return code" || true)"
    case "${code}" in
        *"return code: 0 "*) echo "  ${h}: chain verified" ;;
        *) echo "Error: ${h}: chain not verified with ${SRC} (${code:-no answer}), cacert.pem unchanged." >&2; exit 1 ;;
    esac
done

cp "${SRC}" "${DEST}"
chmod 644 "${DEST}"
echo "cacert.pem regenerated from ${SRC} ($(grep -c 'BEGIN CERTIFICATE' "${DEST}") roots)."
echo "Rebuild Neutrino to embed it."
