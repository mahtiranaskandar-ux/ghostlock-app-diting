#ifndef KSU_BOOT_H
#define KSU_BOOT_H

/*
 * KernelSU handoff for the Garnet/Diting endgame.
 *
 * The service stages the discovered manager payload as an executable inside
 * the private 0711 run directory and the caller runs in the permissive window
 * opened by the AVC grant.  The child probes the staged ksud late-load
 * interface and runs `ksud late-load --kmi <kmi> --allow-shell`, letting ksud
 * extract and load its own embedded kernelsu.ko and install `/data/adb`.
 * When the CLI supports `--package-name`, the manager restart is redirected
 * away from the caller and the old manager process is stopped separately.
 *
 * Returns 0 when the module and ksud userspace are live and Enforcing was
 * restored; Enforcing is restored on every exit path.
 */
int ksu_boot_inline(unsigned long long slide);

#endif
