# Diting CVE-2026-99491 vendored source provenance

- Upstream source repository: `diting-temp-root`
- Upstream commit: `48dbe9500cba0123253e292c813f048a820ebf0c`
- Imported from `tool/src/{exp.c,ksu_boot.c,ksu_boot.h,ko_patch.c}` and
  `app/assets/ko-syms-5.10.246-diting.txt` into `src/cve99491/` and
  `app/src/main/assets/diting/`.
- Release / kernel: `5.10.246-android12-9-00021-gc9ff65e4f0d7-ab15866348`
  (diting / garnet).

Every patched source file and the symbol table is pinned by SHA-256 below.
The exploit algorithm, addresses, spraying/AVC/kprobe verification and
fail-closed paths are unchanged from the generated upstream source. The only
changes are the app-owned runtime boundary:

- `DITING_RUN_DIR` is required and must name a shell-owned `0711` directory
  matching `/data/local/tmp/ghostlock-diting-<safe suffix>`; all runtime
  channels, configs, proofs and logs are opened under that directory.
- KSU inputs (`DITING_SYMS`, `DITING_LIBKSUD`, `DITING_KO`, `DITING_PACKAGE`)
  are explicit; the in-app build never falls back to shared
  `/data/local/tmp` filenames or to an implicit manager APK scan.
- Channel files stay `0666`; proof/debug logs are created/opened `0600`;
  every runtime open uses `O_NOFOLLOW` where it writes/reads app-owned
  paths. `/data/adb` remains KernelSU's intentional persistent state.

## SHA-256

| File | SHA-256 |
|---|---|
| `src/cve99491/exp.c` | `d5aec1e8a405db25e41d34625bb6299453092b41301ff80744e7ff1a556bc7a5` |
| `src/cve99491/ksu_boot.c` | `7bae1f71b8317cc2b0ddd34601d64c3b14686c45acb981050a4c4808c1d17309` |
| `src/cve99491/ksu_boot.h` | `830aab749c702410801d48407ee07e5353b1f666074b070df873c10c10f7b196` |
| `src/cve99491/ko_patch.c` | `f327633d9fd1c20cc39c0cabd594948c925aac27aed93bf14ac5bec1595301e9` |
| `app/src/main/assets/diting/ko-syms-5.10.246-diting.txt` | `bade9438ec4a78c377df6193355f65dfb02a1210cb965cb3d1153efcdca9ef80` |

## Upstream generated-source SHA-256 (commit `48dbe950`)

| Upstream file | SHA-256 |
|---|---|
| `tool/src/exp.c` | `e32e54d1379462b2f31d0ab628255cf1b7ade8f21c0f1ec760e8c3c455b1f764` |
| `tool/src/ksu_boot.c` | `0ac4e9c48f50b23df003cc69182dd5157a0e7bb147a2df1bc388da41fe73b8ad` |
| `tool/src/ksu_boot.h` | `04fdf20c340be3e98a3bef3305fb67d50c759e850adefad2700793c39d29c511` |
| `tool/src/ko_patch.c` | `f327633d9fd1c20cc39c0cabd594948c925aac27aed93bf14ac5bec1595301e9` |
| `app/assets/ko-syms-5.10.246-diting.txt` | `bade9438ec4a78c377df6193355f65dfb02a1210cb965cb3d1153efcdca9ef80` |

Run `tools/cve99491/verify-source.sh [path-to-diting-temp-root]` to verify the
digests, asset bans, runtime-boundary markers and (when given) the upstream
checkout commit/original digests.
