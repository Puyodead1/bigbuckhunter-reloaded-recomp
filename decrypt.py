#!/usr/bin/env python3
"""Decrypt Big Buck Hunter Reloaded's game data, so the Windows port (which has no decryption) can
read it, and check every file against the game's file lists (eFileMaps).

    python3 decrypt.py <game folder> [--out DIR] [--hasp DIR] [--check]

<game folder> is the cabinet's /pm folder: the one holding g6/ and hasp/. Every encrypted file under
g6/<game>/ is replaced by its plain contents (in place); plain files, including the big asset packs,
videos and sounds, are left alone. With --out, the plain files are written under DIR instead (at
their paths relative to g6/<game>/) and the game folder is not changed. With --check, nothing is
written: every file is only checked.

Checking: g6/<game>/efilemaps lists every file with its size and a hash. The script first checks
every file against the lists and reports damaged, empty and missing ones; if there are any, it stops
there and changes nothing. Decrypting checks itself too: the zlib stream inside each file must be
complete (its Adler-32 checksum is checked), the length in front of the contents must match and the
rest must be the padding. Only when every file has passed are the encrypted ones decrypted, and the
lists rewritten as plain text with every file's size and plain SHA-1, so running the script again
(or with --check) checks the decrypted folder against them, and so does the port's own file test.
Lists an older version of this script rewrote (with the hashes in the encrypted form) are converted.
A file that was decrypted before its list was rewritten can no longer be checked: its shipped bytes
are gone. It is reported as unverifiable.

The keys come from the cabinet's dongle answer cache, hasp/ (four files named by 32 hex digits);
--hasp points somewhere else. Nothing secret is in this script.

Needs Python 3.8+ and the `cryptography` package (pip install cryptography). Works on Windows and
Linux.

Formats:
- A data file is AES-256-CBC around a zlib stream of a little-endian u32 length and the contents,
  with PKCS#7 padding after the stream. Its key is mix(answer 0x200, path, 32) and its IV
  mix(answer 0x100, path, 16), where path is the file's absolute cabinet path (/pm/g6/bbh2019/...).
- An eFileMap is the same, keyed with answer 0x20 as the key and answer 0x10 as the IV. It holds
  lines of "path,size,hash,,". The hash is the file's SHA-1, encrypted with AES-256-OFB under that
  file's own key and IV. efilemap00 lists the other maps and is listed by none. In the lists this
  script rewrites, the hash is the plain SHA-1 of the file as installed.
"""
import argparse
import hashlib
import os
import re
import struct
import sys
import time
import zlib

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
except ImportError:
    sys.exit("needs the 'cryptography' package: pip install cryptography")
try:
    from cryptography.hazmat.decrepit.ciphers.modes import OFB
except ImportError:
    OFB = modes.OFB

MAPS = "efilemaps"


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
    return d.update(data) + d.finalize()


def zlib_header(b):
    return len(b) >= 2 and b[0] == 0x78 and not ((b[0] << 8) | b[1]) % 31


def unwrap(plain):
    """CBC output -> zlib -> u32 length + contents; None if it is not that, or is damaged."""
    if not zlib_header(plain):
        return None
    d = zlib.decompressobj()
    try:
        raw = d.decompress(plain)
    except zlib.error:
        return None
    pad = d.unused_data
    if not d.eof or len(raw) < 4 or not 1 <= len(pad) <= 16 or pad != bytes([len(pad)]) * len(pad):
        return None
    n, = struct.unpack_from("<I", raw)
    return raw[4:] if n == len(raw) - 4 else None


def decrypt(key, iv, data):
    """The contents of an encrypted file, or None if data is not one (or is damaged)."""
    if len(data) < 16 or len(data) % 16:
        return None
    return unwrap(aes_cbc(key, iv, data))


def list_hash(keys, path, sha1):
    """A file's hash as the eFileMaps hold it."""
    key, iv = keys(path)
    e = Cipher(algorithms.AES(key), OFB(iv)).encryptor()
    return (e.update(sha1) + e.finalize()).hex()


def sha1_file(fp):
    h = hashlib.sha1()
    with open(fp, "rb") as fh:
        while True:
            b = fh.read(1 << 20)
            if not b:
                return h.digest()
            h.update(b)


def load_answers(d):
    """The answers to the data-file and file-list queries, from the answer cache, by size."""
    ans = {}
    for f in os.listdir(d):
        fp = os.path.join(d, f)
        if os.path.isfile(fp) and (re.fullmatch(r"[0-9a-fA-F]{32}", f) or re.fullmatch(r"[0-9a-f]+a", f)):
            b = open(fp, "rb").read()
            ans.setdefault(len(b), b)
    missing = [hex(n) for n in (0x200, 0x100, 0x20, 0x10) if n not in ans]
    if missing:
        sys.exit(f"{d}: no dongle answer of {', '.join(missing)} bytes (is this the cabinet's hasp folder?)")
    return ans[0x200], ans[0x100], ans[0x20], ans[0x10]


class FileLists:
    """g6/<game>/efilemaps: the lines of every map, and where each listed file's line is."""

    def __init__(self, folder, map_key, map_iv):
        self.folder, self.lines, self.entries, self.changed = folder, {}, {}, False
        names = sorted(os.listdir(folder)) if os.path.isdir(folder) else []
        if not names:
            sys.exit(f"{folder}: no eFileMaps")
        for name in names:
            raw = open(os.path.join(folder, name), "rb").read()
            text = decrypt(map_key, map_iv, raw)
            if text is None:
                if raw and not raw.startswith(b"/pm/"):
                    sys.exit(f"{folder}/{name}: not an eFileMap (damaged, or encrypted with other keys)")
                text = raw
            self.lines[name] = text.decode("latin-1").split("\n")
            plain = text is raw                 # rewritten by this script: plain SHA-1s
            for i, line in enumerate(self.lines[name]):
                f = line.split(",")
                if len(f) >= 3 and f[0].startswith("/pm/"):
                    self.entries[f[0]] = [name, i, int(f[1]), f[2].lower(), plain]

    def matches(self, keys, path, size, sha1):
        """'ok' if size and SHA-1 are the listed ones, 'old' if they are but in the encrypted form an
        older version of this script wrote into plain lists, else None."""
        e = self.entries[path]
        if size != e[2]:
            return None
        if e[4] and sha1.hex() == e[3]:
            return "ok"
        if list_hash(keys, path, sha1) == e[3]:
            return "old" if e[4] else "ok"
        return None

    def set(self, path, size, h):
        e = self.entries[path]
        f = self.lines[e[0]][e[1]].split(",")
        f[1], f[2] = str(size), h
        self.lines[e[0]][e[1]] = ",".join(f)
        e[2], e[3], e[4] = size, h, True
        self.changed = True

    def save(self, folder, cab):
        """Write every map as plain text into folder; then the lines of the maps that list maps."""
        os.makedirs(folder, exist_ok=True)
        lists_maps = {e[0] for p, e in self.entries.items() if p.startswith(cab + MAPS + "/")}
        for group in ([n for n in self.lines if n not in lists_maps], sorted(lists_maps)):
            for name in group:
                data = "\n".join(self.lines[name]).encode("latin-1")
                write(os.path.join(folder, name), data)
                p = cab + MAPS + "/" + name
                if p in self.entries:
                    self.set(p, len(data), hashlib.sha1(data).hexdigest())


class Progress:
    """One status line on stderr: files and bytes done, rate and time left. It rewrites itself in a
    terminal, and prints a line every 30 seconds when stderr is a file or a pipe."""

    def __init__(self, what, files, size):
        self.what, self.files, self.size = what, files, max(size, 1)
        self.n = self.done = 0
        self.start = self.last = time.monotonic()
        self.tty = sys.stderr.isatty()

    def tick(self, size):
        self.n += 1
        self.done += size
        now = time.monotonic()
        if now - self.last >= (0.5 if self.tty else 30):
            self.last = now
            self.show(now)

    def show(self, now, end=False):
        t = now - self.start
        rate = self.done / t if t > 0 else 0
        left = (self.size - self.done) / rate if rate and not end else 0
        line = (f"  {self.what}: {self.n}/{self.files} files, {self.done / 2**30:.2f}/{self.size / 2**30:.2f} GiB "
                f"({100 * self.done / self.size:.0f}%), {rate / 2**20:.0f} MiB/s, "
                + (f"{t:.0f} s" if end else f"{left // 60:.0f}:{left % 60:02.0f} left"))
        if self.tty:
            sys.stderr.write("\r" + line.ljust(getattr(self, "width", 0)) + ("\n" if end else ""))
            self.width = len(line)
        else:
            sys.stderr.write(line + "\n")
        sys.stderr.flush()

    def end(self):
        self.show(time.monotonic(), end=True)


def write(op, data):
    tmp = op + ".decrypting"
    with open(tmp, "wb") as fh:
        fh.write(data)
    os.replace(tmp, op)


def run(root, game, keys, map_keys, out, check):
    """Pass 1 checks every file against the eFileMaps. Only if all of them pass does pass 2 decrypt
    the encrypted ones and rewrite the eFileMaps with the decrypted files' sizes and hashes."""
    cab = f"/pm/g6/{game}/"
    lists = FileLists(os.path.join(root, MAPS), *map_keys)
    seen = set()
    todo, old, bad, unverifiable, unlisted = [], [], [], [], []
    listed = [e[2] for p, e in lists.entries.items() if p.startswith(cab)]
    print(f"g6/{game}: {len(listed)} files listed; checking...", flush=True)
    progress = Progress("checked", len(listed), sum(listed))
    for dp, dns, fns in os.walk(root):
        dns.sort()
        for fn in sorted(fns):
            lp = os.path.join(dp, fn)
            rel = os.path.relpath(lp, root).replace(os.sep, "/")
            path = cab + rel
            in_maps = rel.startswith(MAPS + "/")
            if fn.endswith(".decrypting"):
                continue
            seen.add(path)
            e = lists.entries.get(path)
            if e is None:
                if not in_maps and not rel.startswith("pmuser/"):    # pmuser: the game's saved state
                    unlisted.append(rel)
                continue
            size = os.path.getsize(lp)
            progress.tick(size)
            sha1 = sha1_file(lp)
            ok = lists.matches(keys, path, size, sha1)
            if ok == "old":
                old.append((path, size, sha1))
            with open(lp, "rb") as fh:
                head = fh.read(16)
            key, iv = keys(path)
            encrypted = not in_maps and len(head) == 16 and size % 16 == 0 and zlib_header(aes_cbc(key, iv, head))
            dec = None
            if encrypted:
                dec = decrypt(key, iv, open(lp, "rb").read())
                encrypted = dec is not None or ok
                if dec is None and not ok:
                    bad.append((rel, "damaged (encrypted, does not decrypt)"))
                    continue
            if not ok:
                if encrypted:
                    bad.append((rel, "differs from the eFileMaps (decrypts, but is not the listed file)"))
                elif e[4]:                      # a list this script rewrote: plain SHA-1s
                    bad.append((rel, "damaged (contents differ from the eFileMaps)" if size == e[2]
                                     else f"damaged ({size} bytes, listed as {e[2]})"))
                elif size == 0 and e[2]:
                    (unverifiable if e[2] == 16 else bad).append((rel, f"empty, listed as {e[2]} bytes"))
                elif e[2] % 16 == 0:            # listed at an encrypted file's size
                    unverifiable.append((rel, "plain, listed encrypted: decrypted before its list was rewritten, "
                                              "or damaged (damaged, in a folder as shipped)"))
                elif size == e[2]:
                    bad.append((rel, "damaged (contents differ from the eFileMaps)"))
                else:
                    bad.append((rel, f"damaged ({size} bytes, listed as {e[2]})"))
                continue
            if dec is not None:
                todo.append((lp, rel, path, e[2], e[3]))
    progress.end()
    missing = sorted(p[len(cab):] for p in lists.entries if p.startswith(cab) and p not in seen)

    listed = len(listed)
    print(f"g6/{game}: {listed} listed files: {listed - len(bad) - len(unverifiable) - len(missing)} match, "
          f"{len(bad)} damaged, {len(missing)} missing, {len(unverifiable)} unverifiable; "
          f"{len(todo)} encrypted" + (f"; {len(old)} listed in the old form" if old else ""))
    for rel, why in bad[:50]:
        print(f"  damaged: {rel}: {why}")
    for rel in missing[:50]:
        print(f"  missing: {rel}")
    if len(bad) > 50 or len(missing) > 50:
        print(f"  (only the first 50 of each shown)")
    if unverifiable:
        print(f"  unverifiable: {len(unverifiable)} files, e.g.")
        for rel, why in unverifiable[:5]:
            print(f"    {rel}: {why}")
    if unlisted:
        print(f"  not in the eFileMaps (not the game's): {len(unlisted)} files, e.g.")
        for rel in unlisted[:5]:
            print(f"    {rel}")
    good = not bad and not missing
    if check or not (todo or old):
        return good
    if not good:
        print(f"g6/{game}: nothing changed: replace the damaged and missing files first")
        return False

    # pass 2: every file checked out; decrypt (re-checking each as it is read) and rewrite the lists
    progress = Progress("decrypted", len(todo), sum(t[3] for t in todo)) if todo else None
    for lp, rel, path, size, h in todo:
        data = open(lp, "rb").read()
        key, iv = keys(path)
        dec = decrypt(key, iv, data)
        if lists.matches(keys, path, len(data), hashlib.sha1(data).digest()) != "ok" or dec is None:
            sys.exit(f"{rel} changed while this script ran: run it again")
        op = os.path.join(out, *rel.split("/")) if out else lp
        if out:
            os.makedirs(os.path.dirname(op), exist_ok=True)
        write(op, dec)
        lists.set(path, len(dec), hashlib.sha1(dec).hexdigest())
        progress.tick(size)
    if progress:
        progress.end()
    for path, size, sha1 in old:              # lists an older version of this script rewrote
        lists.set(path, size, sha1.hex())
    lists.save(os.path.join(out, MAPS) if out else os.path.join(root, MAPS), cab)
    print(f"g6/{game}: {len(todo)} decrypted" + (f" into {out}" if out else "")
          + "; eFileMaps rewritten with the files' sizes and plain SHA-1s (plain text)")
    return True


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 epilog="See the top of this file for details.")
    ap.add_argument("game", help="the cabinet's /pm folder (holds g6/ and hasp/)")
    ap.add_argument("--out", help="write the decrypted files here instead of replacing them in place")
    ap.add_argument("--hasp", help="the dongle answer cache (default: <game>/hasp)")
    ap.add_argument("--check", action="store_true", help="only check the files; write nothing")
    args = ap.parse_args()

    g6 = os.path.join(args.game, "g6")
    if not os.path.isdir(g6):
        sys.exit(f"{args.game} has no g6 folder: pass the folder that holds g6/ and hasp/")
    k200, k100, k20, k10 = load_answers(args.hasp or os.path.join(args.game, "hasp"))
    games = sorted(n for n in os.listdir(g6) if os.path.isdir(os.path.join(g6, n)))
    if not games:
        sys.exit(f"{g6} is empty")

    def keys(path):
        return mix(k200, path, 32), mix(k100, path, 16)

    good = True
    for game in games:
        good &= run(os.path.join(g6, game), game, keys, (k20, k10), args.out, args.check)
    sys.exit(0 if good else 1)


if __name__ == "__main__":
    main()
