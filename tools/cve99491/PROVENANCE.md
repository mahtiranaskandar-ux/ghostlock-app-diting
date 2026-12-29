# Garnet/Diting CVE-2026-99491 vendored source provenance

- Upstream source repository: `diting-temp-root`
- Upstream commit: `48dbe9500cba0123253e292c813f048a820ebf0c`
- Imported from `tool/src/{exp.c,ksu_boot.c,ksu_boot.h,ko_patch.c}` and
  `app/assets/ko-syms-5.10.246-diting.txt` into `src/cve99491/` and
  `app/src/main/assets/cve99491/`.
- Release / kernel: `5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348`
  (Garnet/Diting device).

Every patched source file, the vendored module patcher and the release symbol
table are pinned by SHA-256 below. The exploit algorithm, addresses,
spraying/AVC/kprobe verification and fail-closed paths are unchanged from the
generated upstream source. The only changes are the app-owned runtime boundary
and the KernelSU handoff:

- `CVE99491_RUN_DIR` is required and must name a shell-owned `0711` directory
  matching `/data/local/tmp/ghostlock-cve99491-<safe suffix>`; all runtime
  channels, configs, proofs and logs are opened under that directory.
- The active KSU inputs are the staged discovered manager payload
  (`CVE99491_LIBKSUD`, a shell-owned regular executable staged as `libksud.so`
  0755) and the explicit manager package (`CVE99491_PACKAGE`). The old
  `CVE99491_SYMS` and `CVE99491_KO` inputs are superseded and removed from the
  runtime contract; the app never falls back to shared `/data/local/tmp`
  filenames or to an implicit manager APK scan.
- `src/cve99491/ksu_boot.c` follows the shared Sesame handoff behavior: it
  probes `late-load --help`, asks `boot-info current-kmi` when available, runs
  `ksud late-load --kmi <kmi> --allow-shell` (with
  `--package-name gl.ghostlock.no-manager` when advertised), waits boundedly
  for `kernelsu` in `/proc/modules` and for the `/data/adb` userspace,
  retries through a temporary `/system/bin/lmkd` bind mount, stops the old
  manager PID, and restores Enforcing on every exit path. `ksud` daemonizes
  and extracts/loads its own embedded `<kmi>_kernelsu.ko`; the app no longer
  extracts a module, runs `ko_patch`, or calls `finit_module`. The service
  proves the result with direct argv `/system/bin/su -c id`.
- `src/cve99491/ko_patch.c` remains vendored and pinned for provenance only
  and is not linked into either executable. The release symbol table
  `ko-syms-5.10.246-garnet-diting.txt` remains a packaged provenance/identity
  asset verified by the build; it is not staged or read at runtime.
- Channel files stay `0666`; proof/debug logs are created/opened `0600`;
  every runtime open uses `O_NOFOLLOW` where it writes/reads app-owned
  paths. `/data/adb` remains KernelSU's intentional persistent state and is
  retained after cleanup.

## SHA-256

| File | SHA-256 |
|---|---|
| `src/cve99491/exp.c` | `9b98bdd3fe58f9421b3b42677f6c3024be53a425a2100c5eec0548929417dd57` |
| `src/cve99491/ksu_boot.c` | `8a40149e225127ab17d10d68ef4a5e773ec7385c17245e5f1c972e32f074eb7c` |
| `src/cve99491/ksu_boot.h` | `153fecf348c5671244f2e68826fad616cdd10aa1f2cce8c1efce7d861e1f351b` |
| `src/cve99491/ko_patch.c` | `f327633d9fd1c20cc39c0cabd594948c925aac27aed93bf14ac5bec1595301e9` |
| `app/src/main/assets/cve99491/ko-syms-5.10.246-garnet-diting.txt` | `bade9438ec4a78c377df6193355f65dfb02a1210cb965cb3d1153efcdca9ef80` |

## Upstream generated-source SHA-256 (commit `48dbe950`)

| Upstream file | SHA-256 |
|---|---|
| `tool/src/exp.c` | `e32e54d1379462b2f31d0ab628255cf1b7ade8f21c0f1ec760e8c3c455b1f764` |
| `tool/src/ksu_boot.c` | `0ac4e9c48f50b23df003cc69182dd5157a0e7bb147a2df1bc388da41fe73b8ad` |
| `tool/src/ksu_boot.h` | `04fdf20c340be3e98a3bef3305fb67d50c759e850adefad2700793c39d29c511` |
| `tool/src/ko_patch.c` | `f327633d9fd1c20cc39c0cabd594948c925aac27aed93bf14ac5bec1595301e9` |
| `app/assets/ko-syms-5.10.246-diting.txt` | `bade9438ec4a78c377df6193355f65dfb02a1210cb965cb3d1153efcdca9ef80` |

Run `tools/cve99491/verify-source.sh [path-to-diting-temp-root]` to verify the
digests, asset bans, runtime-boundary markers, removed-loader checks and (when
given) the pinned upstream commit/working-tree original digests.
