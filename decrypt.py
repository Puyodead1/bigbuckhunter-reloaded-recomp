#!/usr/bin/env python3
"""Decrypt Big Buck Hunter Reloaded's game data, so the Windows port (which has no decryption) can
read it.

    python3 decrypt.py <game folder> [--out DIR] [--hasp DIR]

<game folder> is the cabinet's /pm folder: the one holding g6/ and hasp/. Every encrypted file under
g6/<game>/ is replaced by its plain contents (in place); plain files, including the big asset packs,
videos and sounds, are left alone. Running it again does nothing more. With --out, the plain files
are written under DIR instead (at their paths relative to g6/<game>/) and the game folder is not
changed.

The keys come from the cabinet's dongle answer cache, hasp/ (four files named by 32 hex digits);
--hasp points somewhere else. Nothing secret is in this script.

Needs Python 3.8+ and the `cryptography` package (pip install cryptography). Works on Windows and
Linux.

Format: AES-256-CBC, then zlib, then a little-endian u32 length and the plaintext. Each file's key
is mix(answer 0x200, path, 32) and its IV mix(answer 0x100, path, 16), where path is the file's
absolute cabinet path (/pm/g6/bbh2019/...).
"""
import argparse
import os
import re
import struct
import sys
import zlib

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
except ImportError:
    sys.exit("needs the 'cryptography' package: pip install cryptography")


def mix(blob, path, outlen):
    """The engine's key/IV derivation from a dongle answer and a file path."""
    n, p = len(blob), path.encode()
    a = len(p)
    out = bytearray(outlen)
    i8, i9 = (a + outlen) % n, (n + outlen) % a
    b = blob[i8]
    for i in range(outlen):
        c = p[i9]
        out[i] = c ^ b
        i8 = (i8 + outlen + i + c) % n
        b = blob[i8]
        i9 = (outlen + i + b + i9) % a
    return bytes(out)


def aes_cbc(key, iv, data):
    d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return d.update(data[:len(data) // 16 * 16]) + d.finalize()


def zlib_header(b):
    return len(b) >= 2 and b[0] == 0x78 and not ((b[0] << 8) | b[1]) % 31


def unwrap(plain):
    """CBC output -> zlib -> u32 length + contents; None if it is not that."""
    if not zlib_header(plain):
        return None
    try:
        raw = zlib.decompressobj().decompress(plain)
    except zlib.error:
        return None
    if len(raw) < 4:
        return None
    n, = struct.unpack_from("<I", raw)
    return raw[4:4 + n] if n <= len(raw) - 4 else None


def load_answers(d):
    """The answers to the data-file queries: 0x200 and 0x100 bytes, from the answer cache."""
    ans = {}
    for f in os.listdir(d):
        fp = os.path.join(d, f)
        if os.path.isfile(fp) and (re.fullmatch(r"[0-9a-fA-F]{32}", f) or re.fullmatch(r"[0-9a-f]+a", f)):
            b = open(fp, "rb").read()
            ans.setdefault(len(b), b)
    missing = [hex(n) for n in (0x200, 0x100) if n not in ans]
    if missing:
        sys.exit(f"{d}: no dongle answer of {' and '.join(missing)} bytes (is this the cabinet's hasp folder?)")
    return ans[0x200], ans[0x100]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 epilog="See the top of this file for details.")
    ap.add_argument("game", help="the cabinet's /pm folder (holds g6/ and hasp/)")
    ap.add_argument("--out", help="write the decrypted files here instead of replacing them in place")
    ap.add_argument("--hasp", help="the dongle answer cache (default: <game>/hasp)")
    args = ap.parse_args()

    g6 = os.path.join(args.game, "g6")
    if not os.path.isdir(g6):
        sys.exit(f"{args.game} has no g6 folder: pass the folder that holds g6/ and hasp/")
    k200, k100 = load_answers(args.hasp or os.path.join(args.game, "hasp"))
    games = sorted(n for n in os.listdir(g6) if os.path.isdir(os.path.join(g6, n)))
    if not games:
        sys.exit(f"{g6} is empty")

    done = plain = 0
    for game in games:
        root = os.path.join(g6, game)
        print(f"g6/{game}: scanning...", flush=True)
        for dp, dns, fns in os.walk(root):
            dns.sort()
            for fn in sorted(fns):
                lp = os.path.join(dp, fn)
                rel = os.path.relpath(lp, root).replace(os.sep, "/")
                path = f"/pm/g6/{game}/{rel}"
                key, iv = mix(k200, path, 32), mix(k100, path, 16)
                with open(lp, "rb") as fh:
                    head = fh.read(16)
                    if len(head) < 16 or not zlib_header(aes_cbc(key, iv, head)):
                        plain += 1              # not encrypted
                        continue
                    data = head + fh.read()
                dec = unwrap(aes_cbc(key, iv, data))
                if dec is None:                 # a plain file that only looked encrypted
                    plain += 1
                    continue
                if args.out:
                    op = os.path.join(args.out, *rel.split("/"))
                    os.makedirs(os.path.dirname(op), exist_ok=True)
                else:
                    op = lp
                tmp = op + ".decrypting"
                with open(tmp, "wb") as fh:
                    fh.write(dec)
                os.replace(tmp, op)
                done += 1
                if done % 500 == 0:
                    print(f"  {done} decrypted", flush=True)
    print(f"done: {done} files decrypted, {plain} were not encrypted"
          + (f", written to {args.out}" if args.out else ""))
    if not done:
        print("nothing was encrypted (already decrypted, or not this game's data)")


if __name__ == "__main__":
    main()
