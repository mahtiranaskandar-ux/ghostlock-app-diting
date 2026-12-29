#!/bin/sh
# Verify the vendored Garnet/Diting (CVE-2026-99491) source boundary and packaged assets.
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
UPSTREAM=${1:-${CVE99491_SOURCE_DIR:-}}
UPSTREAM_COMMIT=48dbe9500cba0123253e292c813f048a820ebf0c
fail=0

die() { echo "[-] $*" >&2; fail=1; }

sha_of() { sha256sum "$1" | awk '{print $1}'; }

check_sha() {
    want=$1; file=$2
    [ -f "$ROOT/$file" ] || { die "missing $file"; return; }
    got=$(sha_of "$ROOT/$file")
    [ "$got" = "$want" ] || die "$file sha256 $got != $want"
}

check_sha 9b98bdd3fe58f9421b3b42677f6c3024be53a425a2100c5eec0548929417dd57 src/cve99491/exp.c
check_sha 8a40149e225127ab17d10d68ef4a5e773ec7385c17245e5f1c972e32f074eb7c src/cve99491/ksu_boot.c
check_sha 153fecf348c5671244f2e68826fad616cdd10aa1f2cce8c1efce7d861e1f351b src/cve99491/ksu_boot.h
check_sha f327633d9fd1c20cc39c0cabd594948c925aac27aed93bf14ac5bec1595301e9 src/cve99491/ko_patch.c
check_sha bade9438ec4a78c377df6193355f65dfb02a1210cb965cb3d1153efcdca9ef80 app/src/main/assets/cve99491/ko-syms-5.10.246-garnet-diting.txt

# The shared /data/local/tmp path may only appear in the private-prefix
# declaration (and its explanatory comment).
for f in exp.c ksu_boot.c ksu_boot.h; do
    if grep -n '/data/local/tmp/' "$ROOT/src/cve99491/$f" 2>/dev/null | grep -v 'CVE99491_RUN_PREFIX' >/dev/null; then
        die "$f uses a shared /data/local/tmp path"
    fi
done

grep -q CVE99491_RUN_DIR "$ROOT/src/cve99491/exp.c" || die "exp.c missing CVE99491_RUN_DIR"
grep -q CVE99491_RUN_DIR "$ROOT/src/cve99491/ksu_boot.c" || die "ksu_boot.c missing CVE99491_RUN_DIR"
grep -q CVE99491_LIBKSUD "$ROOT/src/cve99491/ksu_boot.c" || die "ksu_boot.c missing CVE99491_LIBKSUD"
grep -q CVE99491_PACKAGE "$ROOT/src/cve99491/ksu_boot.c" || die "ksu_boot.c missing CVE99491_PACKAGE"

# The old app-side module patching / finit_module runtime contract is superseded
# by the staged-manager ksud late-load handoff and must not return to the sources.
for f in exp.c ksu_boot.c ksu_boot.h; do
    if grep -Eq 'CVE99491_SYMS|CVE99491_KO|ko_patch_cli|KSUD_MODE|GRANT_ROOT|finit_module' \
        "$ROOT/src/cve99491/$f"; then
        die "$f contains a superseded KSU loader or module-patching marker"
    fi
done
if grep -RqE 'CVE99491_SYMS|CVE99491_KO' "$ROOT/app/src/main/kotlin" 2>/dev/null; then
    die "app runtime still references removed CVE99491_SYMS/CVE99491_KO inputs"
fi

# The C handoff mirrors the shared Sesame ksud late-load behavior and always
# restores Enforcing.
for marker in 'late-load' '--allow-shell' '--kmi' '--package-name' 'current-kmi' \
    'gl.ghostlock.no-manager' '/system/bin/lmkd' 'mount(' 'umount2' \
    'restore_enforcing' 'kernelsu '; do
    grep -Fq -- "$marker" "$ROOT/src/cve99491/ksu_boot.c" \
        || die "ksu_boot.c missing handoff marker: $marker"
done
grep -q '"/system/bin/su"' \
    "$ROOT/app/src/main/kotlin/com/sesame/app/shizuku/GhostlockUserService.kt" \
    || die "GhostlockUserService.kt missing /system/bin/su proof"

# ko_patch.c stays pinned for provenance only and must not be compiled.
if grep -Eq '^CVE99491_SRC.*ko_patch' "$ROOT/src/Makefile"; then
    die "src/Makefile still links superseded ko_patch.c"
fi
grep -Eq '^CVE99491_SRC.*exp\.c.*ksu_boot\.c' "$ROOT/src/Makefile" \
    || die "src/Makefile missing cve99491 sources"

# Exploit invariants must still be present in the pinned source.
grep -q 'static int direct_uaf_write(unsigned long long target' "$ROOT/src/cve99491/exp.c" \
    || die "exp.c missing stage-1 direct_uaf_write baseline"
grep -q 'avc_direct_uaf_write_verified_ex' "$ROOT/src/cve99491/exp.c" \
    || die "exp.c missing trace-verified AVC helper"
grep -q 'reclaim unverified' "$ROOT/src/cve99491/exp.c" \
    || die "exp.c missing reclaim-unverified fail-closed message"
grep -q 'tclass=\$arg4:u32' "$ROOT/src/cve99491/exp.c" \
    || die "exp.c missing AVC kprobe tclass verification"
grep -q 'req=\$arg5:u32' "$ROOT/src/cve99491/exp.c" \
    || die "exp.c missing AVC kprobe requested verification"

# Never bundle manager payloads.
if find "$ROOT/app/src/main/assets" "$ROOT/app/src/main/jniLibs" \
    \( -name base.apk -o -name libksud.so -o -name kernelsu.ko \) 2>/dev/null | grep -q .; then
    die "manager payload found in packaged assets/jniLibs"
fi

if [ -n "$UPSTREAM" ]; then
    [ -d "$UPSTREAM/.git" ] || die "upstream path is not a git checkout: $UPSTREAM"
    git -C "$UPSTREAM" cat-file -e "$UPSTREAM_COMMIT^{commit}" 2>/dev/null \
        || die "upstream missing pinned commit $UPSTREAM_COMMIT"
    head=$(git -C "$UPSTREAM" rev-parse HEAD)
    if [ "$head" != "$UPSTREAM_COMMIT" ]; then
        echo "[*] upstream checkout HEAD is $head; verifying pinned commit $UPSTREAM_COMMIT and working-tree files" >&2
    fi
    check_up() {
        want=$1; rel=$2
        got=$(git -C "$UPSTREAM" show "$UPSTREAM_COMMIT:$rel" | sha256sum | awk '{print $1}')
        [ "$got" = "$want" ] || die "upstream $rel@$UPSTREAM_COMMIT sha256 $got != $want"
        [ -f "$UPSTREAM/$rel" ] || { die "upstream working tree missing $rel"; return; }
        got=$(sha_of "$UPSTREAM/$rel")
        [ "$got" = "$want" ] || die "upstream $rel sha256 $got != $want"
    }
    check_up_tree() {
        want=$1; rel=$2
        [ -f "$UPSTREAM/$rel" ] || { die "upstream working tree missing $rel"; return; }
        got=$(sha_of "$UPSTREAM/$rel")
        [ "$got" = "$want" ] || die "upstream $rel sha256 $got != $want"
    }
    check_up e32e54d1379462b2f31d0ab628255cf1b7ade8f21c0f1ec760e8c3c455b1f764 tool/src/exp.c
    check_up 0ac4e9c48f50b23df003cc69182dd5157a0e7bb147a2df1bc388da41fe73b8ad tool/src/ksu_boot.c
    check_up 04fdf20c340be3e98a3bef3305fb67d50c759e850adefad2700793c39d29c511 tool/src/ksu_boot.h
    check_up f327633d9fd1c20cc39c0cabd594948c925aac27aed93bf14ac5bec1595301e9 tool/src/ko_patch.c
    # The release asset is an out-of-tree/ignored fixture in the upstream checkout.
    check_up_tree bade9438ec4a78c377df6193355f65dfb02a1210cb965cb3d1153efcdca9ef80 app/assets/ko-syms-5.10.246-diting.txt
fi

if [ "$fail" -ne 0 ]; then
    echo "[-] Garnet/Diting source verification failed" >&2
    exit 1
fi
echo "[+] Garnet/Diting source and assets verified"
