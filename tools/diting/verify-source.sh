#!/bin/sh
# Verify the vendored Diting source boundary and packaged assets.
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
UPSTREAM=${1:-${DITING_SOURCE_DIR:-}}
fail=0

die() { echo "[-] $*" >&2; fail=1; }

sha_of() { sha256sum "$1" | awk '{print $1}'; }

check_sha() {
    want=$1; file=$2
    [ -f "$ROOT/$file" ] || { die "missing $file"; return; }
    got=$(sha_of "$ROOT/$file")
    [ "$got" = "$want" ] || die "$file sha256 $got != $want"
}

check_sha d5aec1e8a405db25e41d34625bb6299453092b41301ff80744e7ff1a556bc7a5 src/cve99491/exp.c
check_sha 7bae1f71b8317cc2b0ddd34601d64c3b14686c45acb981050a4c4808c1d17309 src/cve99491/ksu_boot.c
check_sha 830aab749c702410801d48407ee07e5353b1f666074b070df873c10c10f7b196 src/cve99491/ksu_boot.h
check_sha f327633d9fd1c20cc39c0cabd594948c925aac27aed93bf14ac5bec1595301e9 src/cve99491/ko_patch.c
check_sha bade9438ec4a78c377df6193355f65dfb02a1210cb965cb3d1153efcdca9ef80 app/src/main/assets/diting/ko-syms-5.10.246-diting.txt

# The shared /data/local/tmp path may only appear in the private-prefix
# declaration (and its explanatory comment).
for f in exp.c ksu_boot.c ksu_boot.h; do
    if grep -n '/data/local/tmp/' "$ROOT/src/cve99491/$f" 2>/dev/null | grep -v 'DITING_RUN_PREFIX' >/dev/null; then
        die "$f uses a shared /data/local/tmp path"
    fi
done

for token in DITING_RUN_DIR DITING_SYMS DITING_KO DITING_LIBKSUD DITING_PACKAGE; do
    grep -q "$token" "$ROOT/src/cve99491/exp.c" "$ROOT/src/cve99491/ksu_boot.c" 2>/dev/null \
        || true
done
grep -q DITING_RUN_DIR "$ROOT/src/cve99491/exp.c" || die "exp.c missing DITING_RUN_DIR"
grep -q DITING_RUN_DIR "$ROOT/src/cve99491/ksu_boot.c" || die "ksu_boot.c missing DITING_RUN_DIR"
grep -q DITING_SYMS "$ROOT/src/cve99491/exp.c" || die "exp.c missing DITING_SYMS"
grep -q DITING_SYMS "$ROOT/src/cve99491/ksu_boot.c" || die "ksu_boot.c missing DITING_SYMS"
grep -q DITING_KO "$ROOT/src/cve99491/ksu_boot.c" || die "ksu_boot.c missing DITING_KO"
grep -q DITING_LIBKSUD "$ROOT/src/cve99491/ksu_boot.c" || die "ksu_boot.c missing DITING_LIBKSUD"
grep -q DITING_PACKAGE "$ROOT/src/cve99491/ksu_boot.c" || die "ksu_boot.c missing DITING_PACKAGE"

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
    head=$(git -C "$UPSTREAM" rev-parse HEAD)
    [ "$head" = "48dbe9500cba0123253e292c813f048a820ebf0c" ] \
        || die "upstream HEAD $head != 48dbe9500cba0123253e292c813f048a820ebf0c"
    check_up() {
        want=$1; rel=$2
        got=$(sha_of "$UPSTREAM/$rel")
        [ "$got" = "$want" ] || die "upstream $rel sha256 $got != $want"
    }
    check_up e32e54d1379462b2f31d0ab628255cf1b7ade8f21c0f1ec760e8c3c455b1f764 tool/src/exp.c
    check_up 0ac4e9c48f50b23df003cc69182dd5157a0e7bb147a2df1bc388da41fe73b8ad tool/src/ksu_boot.c
    check_up 04fdf20c340be3e98a3bef3305fb67d50c759e850adefad2700793c39d29c511 tool/src/ksu_boot.h
    check_up f327633d9fd1c20cc39c0cabd594948c925aac27aed93bf14ac5bec1595301e9 tool/src/ko_patch.c
    check_up bade9438ec4a78c377df6193355f65dfb02a1210cb965cb3d1153efcdca9ef80 app/assets/ko-syms-5.10.246-diting.txt
fi

if [ "$fail" -ne 0 ]; then
    echo "[-] Diting source verification failed" >&2
    exit 1
fi
echo "[+] Diting source and assets verified"
