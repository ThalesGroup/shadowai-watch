#!/usr/bin/env bash
# Copyright 2026 Thales
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#  https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Fetch the libbpf.so.1 that ships in shadowai_watch/libbpf_bundle/.
#
# We bundle a known-good libbpf >= 1.0 so eBPF works even on distros whose
# system libbpf is too old to parse a modern kernel's BTF (notably Ubuntu 22.04,
# which ships only libbpf 0.5.0 and has no libbpf1 in any apt pocket).
#
# Source: Ubuntu 23.04 (lunar) libbpf1 1.1.0. Chosen because it is built against
# glibc 2.28 — old enough to run on Ubuntu 22.04 (glibc 2.35) and newer — and
# needs only libelf/libz/libc, all base packages on any Ubuntu.
#
# libbpf is dual-licensed LGPL-2.1 / BSD-2-Clause; redistribution is fine with
# attribution (see shadowai_watch/libbpf_bundle/LICENSE.libbpf).
#
# Re-run this to refresh the bundled binary:
#   ./tools/fetch_libbpf_bundle.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEST="$HERE/../shadowai_watch/libbpf_bundle"
mkdir -p "$DEST"

DEB_URL="http://old-releases.ubuntu.com/ubuntu/pool/main/libb/libbpf/libbpf1_1.1.0-1_amd64.deb"
# sha256 of the .deb, pinned so a compromised mirror can't swap the binary.
DEB_SHA256="87079dc4efeb3c719ee91017665f2735d03a0e694b73a7104c265eadecef09b9"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "fetching $DEB_URL"
if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$DEB_URL" -o "$tmp/libbpf1.deb"
else
    wget -q "$DEB_URL" -O "$tmp/libbpf1.deb"
fi

# Verify the download against the pinned hash.
actual="$(sha256sum "$tmp/libbpf1.deb" | awk '{print $1}')"
if [ "$actual" != "$DEB_SHA256" ]; then
    echo "ERROR: sha256 mismatch (got $actual, expected $DEB_SHA256)" >&2
    exit 1
fi

dpkg-deb -x "$tmp/libbpf1.deb" "$tmp/x"
so="$(find "$tmp/x" -name 'libbpf.so.1*' -type f | head -1)"
[ -n "$so" ] || { echo "ERROR: no libbpf.so.1 in the .deb" >&2; exit 1; }
cp "$so" "$DEST/libbpf.so.1"
chmod 0644 "$DEST/libbpf.so.1"

echo "bundled: $DEST/libbpf.so.1"
echo "  version symbols: $(objdump -T "$DEST/libbpf.so.1" 2>/dev/null | grep -c LIBBPF_1) LIBBPF_1.x exports"
echo "  max glibc: $(objdump -T "$DEST/libbpf.so.1" 2>/dev/null | grep -oE 'GLIBC_[0-9.]+' | sort -V | tail -1)"
