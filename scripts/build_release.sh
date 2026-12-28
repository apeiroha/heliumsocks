#!/usr/bin/env bash
# 构建 release 产物: tar.zst + deb (linux-amd64)
set -euo pipefail
K=/data/workspace/github/WJQSERVER/kleinsocks
VER=${1:-0.0.1}
OUT=/tmp/opencode/release
mkdir -p "$OUT"

cd "$K/heliumsocks"
make clean >/dev/null
make CC=clang-23 STD=c11 BUILD=release -j"$(nproc)" 2>&1 | grep Built

STAGE="$OUT/stage"
rm -rf "$STAGE"
mkdir -p "$STAGE/heliumsocks-$VER-linux-amd64"
cp build/heliumsocks "$STAGE/heliumsocks-$VER-linux-amd64/heliumsocks"
cp README.md "$STAGE/heliumsocks-$VER-linux-amd64/"
cp $K/heliumsocks/third_party/ui/LICENSE "$STAGE/heliumsocks-$VER-linux-amd64/LICENSE"

# tar.zst
tar --zstd -cf "$OUT/heliumsocks-$VER-linux-amd64.tar.zst" -C "$STAGE" "heliumsocks-$VER-linux-amd64"

# deb
DEB="$OUT/heliumsocks_${VER}_amd64"
mkdir -p "$DEB/DEBIAN" "$DEB/usr/bin" "$DEB/usr/share/doc/heliumsocks"
cp build/heliumsocks "$DEB/usr/bin/heliumsocks"
{   echo "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/"
    echo "Upstream-Name: heliumsocks"
    echo "Source: https://github.com/apeiroha/heliumsocks"
    echo
    echo "Files: *"
    echo "Copyright: WJQSERVER"
    echo "License: AGPL-3.0-or-later"
    echo
    cat third_party/ui/LICENSE
} > "$DEB/usr/share/doc/heliumsocks/copyright"
cat > "$DEB/DEBIAN/control" <<CTRL
Package: heliumsocks
Version: $VER
Architecture: amd64
Maintainer: apeiroha <apeiroha@users.noreply.github.com>
Depends: libc6 (>= 2.39)
Section: net
Priority: optional
Homepage: https://github.com/apeiroha/heliumsocks
Description: Low-memory high-performance SOCKS5 server (io_uring M:N goroutines)
 Full SOCKS5 (RFC 1928/1929): CONNECT, BIND, UDP ASSOCIATE, user/pass auth.
 Built on the apeiroha/ui io_uring coroutine runtime.
CTRL
dpkg-deb --build --root-owner-group "$DEB" "$OUT/heliumsocks_${VER}_amd64.deb"

echo "--- 产物 ---"
ls -la "$OUT" | grep -vE 'stage|^total|^d'
