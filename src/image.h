/* image.h - the guest modules' data and link tables, generated at build time by recomp/image.py
 * (image.c, image.S). The recompiled code addresses the guest program's data at its original
 * addresses; these tables say what goes there and which pointers are bound by name at startup. */
#pragma once
#include <stdint.h>

typedef struct { uint32_t vaddr, size, offset; } ImgChunk;      /* data bytes at vaddr, from the blob */
typedef struct { uint32_t p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align; } ImgPhdr;
typedef struct { const char *name; uint32_t addr, size; uint8_t type, hidden; } ImgSym;  /* definitions */
typedef struct {                                                 /* a pointer bound at startup */
    uint32_t where;                                              /* already includes the base */
    uint8_t type, bind, defined;
    uint32_t value, size;                                        /* the symbol's own value and size */
    const char *name;                                            /* NULL: no symbol */
} ImgRel;

typedef struct {
    const char *name;
    int is_exe;
    uint32_t bias, lo, hi;                                       /* mapped range */
    uint32_t size, hash;                                         /* of the file it was taken from */
    uint32_t entry, init, init_array, init_arraysz, pltgot, eh_frame_hdr;
    int has_tls; uint32_t tls_image, tls_filesz, tls_memsz, tls_align;
    const unsigned char *data;
    const ImgChunk *chunks; int nchunks;
    const ImgPhdr *phdrs; int nphdrs;                            /* for dl_iterate_phdr (the unwinder) */
    const ImgSym *syms; int nsyms;
    const ImgRel *rels; int nrels;
} GuestImage;

extern const GuestImage guest_images[];
