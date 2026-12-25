#!/usr/bin/env python3
"""Fetch the i386 libstdc++ and libgcc_s that are recompiled with the game.

    python fetch_libs.py OUTDIR

The cabinet's OS supplied these two libraries; the build uses Ubuntu 24.04's (GCC 14), pinned to one
package version and checked by SHA-256, so every build recompiles the same files. The packages come
from Launchpad's archive, which keeps every published version. Writes OUTDIR/libstdc++.so.6 and
OUTDIR/libgcc_s.so.1. Needs Python 3.14+ (zstd in the standard library).
"""
import hashlib
import io
import os
import sys
import tarfile
import urllib.request

VERSION = "14.2.0-4ubuntu2~24.04.2"
URL = "https://launchpad.net/ubuntu/+archive/primary/+files/{pkg}_" + VERSION + "_amd64.deb"
LIBS = [
    # package, its sha256, file in the package, its sha256, output name
    ("lib32stdc++6", "65f126f0fd791fb4a40ae132d2046fc3d9d3e2b26adbaf0a95e6f9d54e24b744",
     "./usr/lib32/libstdc++.so.6.0.33", "93796c01a2e3108420c2a251657510e69a34e65f122c385c0febe9529389879c",
     "libstdc++.so.6"),
    ("lib32gcc-s1", "53ddcfa970765484521d9e7b80c50c2e7b72d28e912bc845389ab904032d874a",
     "./usr/lib32/libgcc_s.so.1", "81f59bda364ebd263f26167bca0940a08fdeaec8f5b0ac4d66a9c03c26174e2e",
     "libgcc_s.so.1"),
]


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def ar_members(data):
    """the members of an ar archive (a .deb): name -> bytes"""
    if data[:8] != b"!<arch>\n":
        raise ValueError("not an ar archive")
    out, p = {}, 8
    while p + 60 <= len(data):
        name = data[p:p + 16].decode().strip().rstrip("/")
        size = int(data[p + 48:p + 58].decode().strip())
        out[name] = data[p + 60:p + 60 + size]
        p += 60 + size + (size & 1)
    return out


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    for pkg, deb_hash, member, lib_hash, name in LIBS:
        dst = os.path.join(out, name)
        if os.path.exists(dst) and sha256(open(dst, "rb").read()) == lib_hash:
            continue
        url = URL.format(pkg=pkg)
        print(f"  fetching {pkg} {VERSION}", flush=True)
        deb = urllib.request.urlopen(url, timeout=120).read()
        if sha256(deb) != deb_hash:
            sys.exit(f"{url}: SHA-256 mismatch")
        data = next(v for k, v in ar_members(deb).items() if k.startswith("data.tar"))
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            lib = t.extractfile(member).read()
        if sha256(lib) != lib_hash:
            sys.exit(f"{pkg}: {member} SHA-256 mismatch")
        with open(dst, "wb") as f:
            f.write(lib)


if __name__ == "__main__":
    main()
