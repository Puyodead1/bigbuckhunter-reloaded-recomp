#!/usr/bin/env python3
"""Package a game folder for the Windows port as a .7z: bbhr.exe next to the game data (g6/), laid
out as /pm was on the cabinet.

    python3 package.py <game folder> <archive.7z> [--exe bbhr.exe] [--level 0-9]

<game folder> is the cabinet's /pm folder (the one holding g6/), decrypted by decrypt.py: its file
lists (g6/bbh2019/efilemaps) are plain text. The folder itself is not changed. The archive holds one
folder, named after the archive, with:

- every file the lists name under g6/bbh2019, and nothing else from there (not the developers'
  .ods spreadsheets in bbhd_data/info, for one);
- pmuser/adj/save, the operator settings (prices, free play, the upgrades and buyouts), and none of
  the rest of pmuser: the audits, gun calibration, connection details and logs belong to the
  cabinet they came from, and the game makes new ones;
- bbhr.exe (default: build/bbhr.exe next to this script).

The lists in the archive are changed to match: the cabinet's files outside g6/bbh2019 that the port
does not have (the Linux game's AppImage, the patcher, /pm/utils) are taken off them, and bbhr.exe
is put on efilemap00 (the list of lists, which no list names) as /pm/bbhr.exe, so the game's file
test checks exactly what is installed. efilemap00's lines for the lists are updated with the
lists' new sizes and SHA-1s.

Needs Python 3.8+ and 7-Zip on the PATH (7zz, 7z or 7za; on Windows also its usual install
folder). The files are hard-linked into a staging folder next to the game folder while 7-Zip runs
(copied where links are not possible), and the staging folder is removed afterwards. Both steps
show their progress: staging on stderr, then 7-Zip's own.
"""
import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import time

GAME = "bbh2019"
CAB = f"/pm/g6/{GAME}/"
MAPS = "efilemaps"
ROOT_MAP = "efilemap00.txt"
EXE = "/pm/bbhr.exe"


def sha1_file(fp):
    h = hashlib.sha1()
    with open(fp, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def find_7z():
    for n in ("7zz", "7z", "7za"):
        p = shutil.which(n)
        if p:
            return p
    for d in (os.environ.get("ProgramFiles", ""), os.environ.get("ProgramFiles(x86)", "")):
        p = os.path.join(d, "7-Zip", "7z.exe")
        if d and os.path.isfile(p):
            return p
    sys.exit("7-Zip not found: install it (7zz, 7z or 7za on the PATH)")


def read_maps(folder):
    """{map name: its lines}; every map must be plain text."""
    maps = {}
    for name in sorted(os.listdir(folder)):
        raw = open(os.path.join(folder, name), "rb").read()
        if not raw.startswith(b"/pm/"):
            sys.exit(f"{folder}/{name} is not plain text: run decrypt.py on the game folder first")
        maps[name] = raw.decode("latin-1").split("\n")
    if ROOT_MAP not in maps:
        sys.exit(f"{folder}: no {ROOT_MAP}")
    return maps


def fields(line):
    f = line.split(",")
    return f if len(f) >= 3 and f[0].startswith("/pm/") else None


def put(src, dst):
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    try:
        os.link(src, dst)
    except OSError:
        shutil.copyfile(src, dst)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 epilog="See the top of this file for details.")
    ap.add_argument("game", help="the decrypted game folder (holds g6/)")
    ap.add_argument("archive", help="the .7z to write")
    ap.add_argument("--exe", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "build", "bbhr.exe"))
    ap.add_argument("--level", type=int, default=9, choices=range(10), help="7-Zip compression level (default 9)")
    args = ap.parse_args()

    src = os.path.join(args.game, "g6", GAME)
    if not os.path.isdir(os.path.join(src, MAPS)):
        sys.exit(f"{args.game} has no g6/{GAME}/{MAPS}: pass the folder that holds g6/")
    if not os.path.isfile(args.exe):
        sys.exit(f"{args.exe} not found: build bbhr.exe first (build.ps1), or pass --exe")
    archive = os.path.abspath(args.archive)
    if os.path.exists(archive):
        sys.exit(f"{archive} already exists")
    seven = find_7z()

    # the lists: take off what the port does not install, note the files to package
    maps = read_maps(os.path.join(src, MAPS))
    files, dropped = [], []
    for name, lines in maps.items():
        keep = []
        for line in lines:
            f = fields(line)
            if f and f[0] == EXE:
                continue
            if f and not f[0].startswith(CAB):
                dropped.append(f[0])
                continue
            if f and not f[0].startswith(CAB + MAPS + "/"):
                files.append((f[0][len(CAB):], int(f[1])))
            keep.append(line)
        maps[name] = keep
    settings = os.path.join(src, "pmuser", "adj", "save")
    extra = []
    for dp, dns, fns in os.walk(settings):
        for fn in fns:
            extra.append(os.path.relpath(os.path.join(dp, fn), src).replace(os.sep, "/"))

    missing = [r for r, size in files if not os.path.isfile(os.path.join(src, r))]
    wrong = [r for r, size in files if r not in missing and os.path.getsize(os.path.join(src, r)) != size]
    if missing or wrong:
        for r in missing[:20]:
            print(f"  missing: {r}")
        for r in wrong[:20]:
            print(f"  wrong size: {r}")
        sys.exit(f"{len(missing)} listed files missing, {len(wrong)} the wrong size: run decrypt.py --check")

    # bbhr.exe on efilemap00, then efilemap00's lines for the other lists
    exe_line = f"{EXE},{os.path.getsize(args.exe)},{sha1_file(args.exe)},,"
    root = maps[ROOT_MAP]
    end = len(root)
    while end and root[end - 1] == "":
        end -= 1
    root.insert(end, exe_line)
    data = {n: "\n".join(l).encode("latin-1") for n, l in maps.items() if n != ROOT_MAP}
    for i, line in enumerate(root):
        f = fields(line)
        if f and f[0].startswith(CAB + MAPS + "/"):
            n = f[0][len(CAB + MAPS + "/"):]
            if n in data:
                f[1], f[2] = str(len(data[n])), hashlib.sha1(data[n]).hexdigest()
                root[i] = ",".join(f)
    data[ROOT_MAP] = "\n".join(root).encode("latin-1")

    # stage: hard links next to the game folder, then 7-Zip
    top = os.path.splitext(os.path.basename(archive))[0]
    stage = os.path.join(os.path.dirname(os.path.abspath(args.game)), f".package-{top}")
    if os.path.exists(stage):
        sys.exit(f"{stage} exists (left by an earlier run?): remove it first")
    out = os.path.join(stage, top)
    dst = os.path.join(out, "g6", GAME)
    try:
        todo = [r for r, size in files] + extra
        print(f"staging {len(todo)} files in {stage}", flush=True)
        tty, last = sys.stderr.isatty(), 0.0
        for n, r in enumerate(todo, 1):
            put(os.path.join(src, r), os.path.join(dst, r))
            now = time.monotonic()
            if n == len(todo) or now - last >= (0.5 if tty else 30):
                last = now
                line = f"  staged: {n}/{len(todo)} files ({100 * n // len(todo)}%)"
                sys.stderr.write(("\r" + line + ("\n" if n == len(todo) else "")) if tty else line + "\n")
                sys.stderr.flush()
        os.makedirs(os.path.join(dst, MAPS))
        for n, b in data.items():
            with open(os.path.join(dst, MAPS, n), "wb") as fh:
                fh.write(b)
        shutil.copyfile(args.exe, os.path.join(out, "bbhr.exe"))
        print(f"writing {archive}", flush=True)
        os.makedirs(os.path.dirname(archive), exist_ok=True)
        r = subprocess.run([seven, "a", "-t7z", f"-mx={args.level}", "-mmt=on", "-bso0", "-bsp1",
                            archive, top], cwd=stage)
        if r.returncode:
            if os.path.exists(archive):
                os.remove(archive)
            sys.exit(f"7-Zip failed ({r.returncode})")
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    print(f"{archive}: bbhr.exe, {len(files)} listed files, {len(extra)} settings files, the lists"
          + (f" ({len(dropped)} entries outside g6/{GAME} taken off)" if dropped else ""))


if __name__ == "__main__":
    main()
