#!/bin/sh
# Builds OpenSSL 1.0.2u as static mingw libraries for bbhr.exe (the Makefile runs this when
# $OUT/lib/libcrypto.a is missing). The game was built against OpenSSL 1.0.1f; 1.0.2u is the
# last public release with the same interface and fixes its bugs (Heartbleed among them).
#
#   sh openssl.sh OUT        installs OUT/lib/{libssl,libcrypto}.a and OUT/include/openssl
#
# The source comes from openssl.org and is checked against its SHA-256 before it is used.
set -e
OUT=${1:?usage: openssl.sh OUT}
VER=1.0.2u
SHA=ecd0c6ffb493dd06707d38b14bb4d8c2288bb7033735606569d8f90f89669d16
URL=https://www.openssl.org/source/old/1.0.2/openssl-$VER.tar.gz
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
WORK=$OUT/src
mkdir -p "$WORK"
TAR=$WORK/openssl-$VER.tar.gz
if [ ! -f "$TAR" ]; then
    echo "  downloading $URL"
    curl -fsSL -o "$TAR.part" "$URL"
    mv "$TAR.part" "$TAR"
fi
echo "$SHA  $TAR" | sha256sum -c --quiet - || { echo "openssl-$VER.tar.gz: checksum mismatch"; rm -f "$TAR"; exit 1; }
rm -rf "$WORK/openssl-$VER"
tar xzf "$TAR" -C "$WORK"
cd "$WORK/openssl-$VER"
echo "  building OpenSSL $VER (a few minutes)"
# MSYS2's MINGW32 tools have no target prefix (ar, ranlib); a Linux cross toolchain does
PREFIX=
command -v i686-w64-mingw32-ar > /dev/null && PREFIX=--cross-compile-prefix=i686-w64-mingw32-
./Configure mingw no-shared no-asm no-zlib no-dso no-hw no-capieng $PREFIX > ../configure.log 2>&1
make depend > ../depend.log 2>&1 || true
make build_libs > ../build.log 2>&1 || { tail -20 ../build.log; exit 1; }
mkdir -p "$OUT/lib" "$OUT/include"
cp libssl.a libcrypto.a "$OUT/lib/"
rm -rf "$OUT/include/openssl"
cp -rL include/openssl "$OUT/include/"
rm -rf "$WORK/openssl-$VER"
echo "  OpenSSL $VER: $OUT/lib"
