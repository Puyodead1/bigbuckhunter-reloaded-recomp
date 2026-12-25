/* dev.c - Linux device files the game opens. Big Buck Hunter Reloaded talks to its cabinet
 * hardware (the RIO I/O board and the IR guns) over USB; none of that is present on a PC, so no
 * device opens here: the game sees the hardware as disconnected and the inputs come from the
 * keyboard and mouse instead. */
#include "lx.h"

void (*lx_key_hook)(int key, int down);

int dev_exists(const char *lpath) { (void)lpath; return 0; }
int dev_open(const char *lpath, int flags) { (void)lpath; (void)flags; return -2; }
void dev_frame(void) {}
