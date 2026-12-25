# Big Buck Hunter Reloaded: static recompilation to a native Windows exe.
#
# Runs with MSYS2 (build.ps1 sets it up): mingw-w64-i686-gcc, make, perl, curl, and a Python 3.14+
# with capstone and pyelftools (mingw-w64-x86_64-python-capstone, -pyelftools).
#
#   make PM=<cabinet /pm folder>        recompile (when needed), compile, link build/bbhr.exe
#   make PM=<...> recomp                only regenerate the C
#   make clean                          drop the objects (keeps the generated C)
#   make distclean                      drop the generated C as well
#
# PM is the cabinet's /pm folder (it holds `game`). The game, libstdc++ and libgcc_s become part of
# the exe: their code recompiled to C, their data sections built in (recomp/image.py). libstdc++ and
# libgcc_s were part of the cabinet's OS; recomp/fetch_libs.py fetches Ubuntu 24.04's (pinned,
# checked by SHA-256). OpenSSL is linked natively (openssl.sh builds 1.0.2u on first use).
# Everything the build makes goes under build/: the generated C and objects in build/work.

PM     ?=
WORK   ?= build/work
LIBDIR := $(WORK)/libs
STDCXX := $(LIBDIR)/libstdc++.so.6
GCC_S  := $(LIBDIR)/libgcc_s.so.1
GEN    := $(WORK)/gen
OSSL   := $(WORK)/openssl
OSSL_LIBS := $(OSSL)/lib/libssl.a $(OSSL)/lib/libcrypto.a
OBJ    := $(WORK)/obj
OUT    := build
EXE    := $(OUT)/bbhr.exe

CC     := i686-w64-mingw32-gcc
PYTHON ?= python3
JOBS   ?= $(shell nproc)

COMMON := -fno-strict-aliasing -fwrapv -msse2 -mfpmath=sse -MMD -MP
GENFLAGS := -O1 -w -fno-asynchronous-unwind-tables $(COMMON) -Irecomp/rt -I$(GEN)
RTFLAGS  := -O2 -g $(COMMON) -Wall -Wno-unused-function -Wno-unused-variable \
            -Wno-misleading-indentation -Wno-format-truncation -Werror=implicit-function-declaration \
            -Werror=int-conversion -Werror=incompatible-pointer-types \
            -DLX_RECOMP -D_WIN32_WINNT=0x0A00 -Isrc -Irecomp/rt -I$(GEN) -I$(OSSL)/include
# guest code lives at the guests' own addresses: keep the exe image low and fixed
LDFLAGS := -mwindows -static -static-libgcc -s -Wl,--disable-reloc-section \
           -Wl,--image-base=0x10000000 -Wl,--disable-dynamicbase -Wl,--nxcompat \
           -Wl,--large-address-aware -Wl,--stack,8388608
LIBS    := -lopengl32 -lglu32 -lgdi32 -lwinmm -lws2_32 -liphlpapi -lsynchronization -lcrypt32 -ladvapi32 -luser32

# guest modules and the addresses they were recompiled for; Python is a native Windows program, so
# it gets Windows paths (cygpath -m), make and sh the MSYS ones
winpath = $(if $(CYGPATH),$(shell cygpath -m '$(1)'),$(1))
CYGPATH := $(shell command -v cygpath 2>/dev/null)
MOD_FILES = $(PM)/game $(STDCXX) $(GCC_S)
SPECS = game=$(call winpath,$(PM)/game) \
        libstdc++.so.6=$(call winpath,$(abspath $(STDCXX)))@0a000000 \
        libgcc_s.so.1=$(call winpath,$(abspath $(GCC_S)))@0a400000
IMG := $(WORK)/image

.PHONY: all recomp exe clean distclean need-pm
.DEFAULT_GOAL := all

all: recomp
	@$(MAKE) --no-print-directory -j$(JOBS) exe

need-pm:
	@test -n "$(PM)" || { echo "set PM to the cabinet /pm folder (make PM=...)"; exit 1; }
	@test -f "$(PM)/game" || { echo "$(PM) has no 'game'"; exit 1; }

$(STDCXX) $(GCC_S):
	@$(PYTHON) recomp/fetch_libs.py $(LIBDIR)

# The stamp covers the recompiler and every input file's contents, name and base (not where the
# file sits, so moving the dump does not regenerate): regenerate when any of them changes.
recomp: need-pm $(STDCXX) $(GCC_S)
	@mkdir -p $(GEN)
	@stamp=$$( { cat recomp/analyze.py recomp/recomp.py; for s in $(SPECS); do n=$${s%%=*}; f=$${s#*=}; \
	    case $$f in *@*) b=$${f##*@}; f=$${f%@*};; *) b=;; esac; echo "$$n $$b"; sha1sum < "$$f"; done; } \
	    | sha1sum | cut -c1-40 ); \
	if [ "$$(cat $(GEN)/.stamp 2>/dev/null)" != "$$stamp" ]; then \
	  echo "== recompiling (this takes a while)"; \
	  rm -f $(GEN)/*.c $(GEN)/*.h $(GEN)/.stamp; \
	  $(PYTHON) recomp/recomp.py $(GEN) $(SPECS) 2> $(WORK)/recomp.log || { tail -30 $(WORK)/recomp.log; echo "recompile failed"; exit 1; }; \
	  grep -v 'not translated' $(WORK)/recomp.log | tail -40; \
	  echo $$stamp > $(GEN)/.stamp; \
	fi

# --- compile and link (a separate make run, so the wildcard sees the generated files) ---
GENSRC := $(wildcard $(GEN)/*.c)
GENOBJ := $(patsubst $(GEN)/%.c,$(OBJ)/%.o,$(GENSRC))
RTSRC  := $(wildcard src/*.c) recomp/rt/rt.c
RTOBJ  := $(patsubst %.c,$(OBJ)/rt_%.o,$(notdir $(RTSRC)))

exe: $(EXE)

# the modules' data and link tables (image.c, image.S + one data blob per module)
$(IMG)/image.c: recomp/image.py Makefile $(MOD_FILES)
	@echo "  IMAGE game, libstdc++, libgcc_s"
	@$(PYTHON) recomp/image.py $(IMG) $(SPECS)

$(IMG)/image.S: $(IMG)/image.c

$(OBJ)/image_tab.o: $(IMG)/image.c
	@mkdir -p $(OBJ)
	@$(CC) $(RTFLAGS) -c $< -o $@

$(OBJ)/image_data.o: $(IMG)/image.S
	@mkdir -p $(OBJ)
	@$(CC) -c $< -o $@

$(OSSL_LIBS):
	@sh openssl.sh $(OSSL)

$(OBJ)/rt_ssl.o: $(OSSL_LIBS)

$(EXE): $(GENOBJ) $(RTOBJ) $(OBJ)/image_tab.o $(OBJ)/image_data.o $(OSSL_LIBS)
	@test -n "$(GENOBJ)" || { echo "no generated code: run make PM=... first"; exit 1; }
	@mkdir -p $(OUT)
	@echo "== linking"
	@$(CC) -o $@ $^ $(LDFLAGS) $(LIBS)
	@ls -l $@

$(OBJ)/%.o: $(GEN)/%.c
	@mkdir -p $(OBJ)
	@echo "  CC $(notdir $<)"
	@$(CC) $(GENFLAGS) -c $< -o $@

$(OBJ)/rt_%.o: src/%.c
	@mkdir -p $(OBJ)
	@echo "  CC $<"
	@$(CC) $(RTFLAGS) -c $< -o $@

$(OBJ)/rt_rt.o: recomp/rt/rt.c
	@mkdir -p $(OBJ)
	@echo "  CC $<"
	@$(CC) $(RTFLAGS) -c $< -o $@

clean:
	rm -rf $(OBJ) $(EXE)

distclean: clean
	rm -rf $(GEN)

-include $(wildcard $(OBJ)/*.d)
