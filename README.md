# Big Buck Hunter Reloaded: native Windows port

A static recompilation of the arcade game **Big Buck Hunter Reloaded** (Raw Thrills / Play
Mechanix, i386 Linux) to a native 32-bit Windows executable. Supported versions: 10.22 and 10.33;
the exe is built for the version of the `game` it is built from.

The recompiler in `recomp/` translates every function of the game and of the libraries it links
(libstdc++, libgcc_s) to C. That C is compiled with a runtime in `src/` that implements the Linux,
SDL 1.2, OpenGL/GLX and hardware interfaces the game uses on top of Win32.

The recompiled code addresses the game's constants and globals at their original addresses.
`recomp/image.py` extracts each binary's data sections (`.rodata`, `.data`, exception tables, GOT)
at build time, applies base relocations, and builds them into the exe with tables of their symbols
and imports. At startup the runtime copies the data to those addresses and binds the imports.

Changes from the cabinet build (`src/override.c`, by name; `recomp/recomp.py` has each version's
addresses):

- The HASP dongle is replaced by a software dongle (its memory image is kept in `pmuser`).
- The game data must be installed decrypted, so the encrypted-file reader reads plain files and
  the eFileMaps are not loaded.
- The ptrace "guardian" that forks a watcher process answers as its child, the side the game
  runs in.
- OpenSSL is a native build of 1.0.2u (`src/ssl.c`) instead of the cabinet's recompiled 1.0.1f,
  and 10.22's one libcsv call is implemented in the runtime.

## What this repository does not contain

No game files, generated C, built exe or keys. Building needs the cabinet's `game` executable (for
10.33, `usr/bin/game` inside its AppImage); `decrypt.py` needs the cabinet's dongle answer cache
(`hasp`).

## Layout

| Path | What |
|---|---|
| `recomp/analyze.py` | Function discovery, jump tables, PLT/GOT imports |
| `recomp/recomp.py` | i386 to C code generator; `BUILDS` lists the per-build overrides |
| `recomp/image.py` | The binaries' data sections and link tables, built into the exe |
| `recomp/rt/` | Recompiled-code runtime: CPU state, dispatch, host/guest calls, setjmp/longjmp |
| `src/` | The Win32 runtime: libc/pthread/sockets, SDL, GL, devices, overrides, `main.c` |
| `recomp/fetch_libs.py` | Fetches the pinned i386 libstdc++ and libgcc_s |
| `Makefile` | Recompile, compile and link (MSYS2) |
| `build.ps1` | Runs the Makefile with MSYS2's tools |
| `stage.ps1` | Builds a playable game folder next to the exe |
| `decrypt.py` | Decrypts the cabinet's game data for the port (Windows or Linux) |
| `package.py` | Packages a decrypted game folder and the exe as a .7z (Windows or Linux) |
| `openssl.sh` | Downloads, checks and builds OpenSSL 1.0.2u for the exe (run by the Makefile) |

## Building

Needs [MSYS2](https://www.msys2.org) with these packages (from its shell):

```
pacman -S make perl curl mingw-w64-i686-gcc mingw-w64-x86_64-python-capstone mingw-w64-x86_64-python-pyelftools
```

plus the cabinet's `/pm` folder (its `game`). The first build downloads Ubuntu 24.04's i386
libstdc++ and libgcc_s packages (`recomp/fetch_libs.py`) and the OpenSSL 1.0.2u source
(`openssl.sh`), each checked against a fixed SHA-256.

```powershell
.\build.ps1 -Dump <cabinet pm folder>
```

`build.ps1` finds MSYS2 in `C:\msys64` or `D:\msys64` (or `-Msys`, `MSYS2_ROOT`). The first build
recompiles everything and compiles it; later builds only redo what changed. The generated C and
objects go to `build\work`, the exe to `build\bbhr.exe`.

## Running

The game folder is `bbhr.exe` next to the game data (`g6\`), laid out as `/pm` on the cabinet.

The cabinet's data files are encrypted. Decrypt them once with `decrypt.py` (Python 3 and
`pip install cryptography`), giving it the cabinet's `/pm` folder (with `g6` and `hasp`):

```powershell
python decrypt.py <cabinet pm folder>
```

It decrypts the ~9,000 encrypted files under `g6` in place; `--out DIR` writes them to `DIR`
instead. Then put `bbhr.exe` next to `g6`. Nothing else in the cabinet folder is used.

It first checks every file against the game's own file lists (`g6\<game>\efilemaps`, each file's
size and hash) and lists damaged, empty and missing files; if there are any, it stops and changes
nothing. Only when every file passes does it decrypt, then rewrite the lists as plain text with
every file's size and plain SHA-1. The game's own file test checks against those lists, and
`python decrypt.py <folder> --check` checks a decrypted folder at any time later. Lists an older
`decrypt.py` rewrote are converted when you run it again. Run it on the data as shipped: a file
decrypted before its list was rewritten can no longer be checked and is reported as unverifiable.

`stage.ps1` builds a test game folder (`build\BBHR`) from a decrypted dump with the new exe,
hard-linking the big files and leaving out the dump's saved state. For a dump decrypted with
`--out`, add `-Decrypted <decrypted data folder>`:

```powershell
.\stage.ps1 -Dump <cabinet pm folder>
build\BBHR\bbhr.exe
```

`/pm/...` maps to the exe's folder. The game keeps its log and saved state in
`g6\bbh2019\pmuser`; the port adds `pmuser\dongle.bin` (the software dongle's memory). Staging
leaves out the dump's `pmuser`, so the game starts as a new install.

Needs OpenGL 3, so it won't run over Remote Desktop (software OpenGL 1.1).

To make a release from a decrypted game folder (needs 7-Zip):

```
python package.py <cabinet pm folder> dist\BBHR.7z
```

The archive holds `bbhr.exe`, the files the game's lists name and the operator settings
(`pmuser\adj\save`), and none of the rest of the saved state. In the archive's lists, the cabinet's
files the port does not have (the Linux AppImage, the patcher, `/pm/utils`) are taken off and
`bbhr.exe` is added, so the game's file test, which checks every listed file in the background from
startup, checks exactly what is installed.

## Controls

The IR guns and I/O board are replaced by the game's development input mode (mouse) plus extra
key mappings. The development free camera is disabled.

| Input | Action |
|---|---|
| Mouse | Aim (both players share it) |
| Left button | Fire (either player) |
| Right button | Pump (reload, either player) |
| `Q` / `W` | Player 2 fire / pump |
| `5` / `6` | Coin 1 / coin 2 |
| `1` / `2` | Player 1 / player 2 start |
| `F2` | Test (operator menu) |
| Up / Down | Volume, menu up/down |

The software dongle starts with factory setup done, and the setup wizard (gun calibration,
monitor latency, colour) is skipped. The dongle reports a home (offline) cabinet, where the game
runs free play and hides coin pricing; the coin keys only play the coin-drop sound.

Environment variables for testing:

| Variable | Effect |
|---|---|
| `BBHR_WINDOWED=1` | Run in a window instead of fullscreen |
| `BBHR_WINDOW=WxH` | Window size |
| `BBHR_MUTE=1` | No sound output (timing unchanged) |
| `BBHR_VSYNC=n` | Swap interval: -1 adaptive (default), 1 always synced, 0 uncapped |
| `BBHR_CURSOR=1` | Show the mouse cursor |
| `BBHR_SHOT_EVERY=n` | Dump the back buffer every n frames as BMP |
| `BBHR_SHOT_DIR=dir` | Where the dumps go (default `shots`); while set, a `shot_now.txt` in the game folder dumps one frame named after its first line |
| `BBHR_LOG=1` | Write `bbhr.log` (the port's log) and `game_output.log` (the game's stdout) next to the exe |
| `BBHR_VERBOSE=1` | Log every file path and more to `bbhr.log` (turns on `BBHR_LOG`) |
| `BBHR_LOGINPUT=1` | Log key and mouse-button events (2: mouse motion too); with `BBHR_LOG` |
| `BBHR_LOGMSG=1` | Log the window messages the game receives |
| `BBHR_WATCH=page,...` | Debugging: log which recompiled functions touch these memory pages (hex), from frame 1200 on |
| `BBHR_FPS=n` | Frame cap, default 60 like the cabinet (the hunt camera goes wrong faster); 0 = none. Vsync is used only when the monitor runs at a multiple of it |
| `BBHR_GLPRESENT=1` | Present with OpenGL on the window instead of a Direct3D swap chain (screenshot tools may then capture old frames) |
| `BBHR_EXCLUSIVE=1` | With `BBHR_GLPRESENT`: keep the window exactly screen-sized, letting the driver scan it out directly |
| `BBHR_LOGAUDIO=1` | Log the loudest audio sample every 10 s (works muted) |

## License

GPL-3.0 (`LICENSE`), covering the code in this repository.

Additional permission under GPL section 7: you may link this program with OpenSSL and distribute
the result without OpenSSL's code being covered by the GPL.

Big Buck Hunter Reloaded and its data belong to Raw Thrills / Play Mechanix.