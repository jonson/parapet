/* Sensor, ISP and VPU initialization with board-specific tables.
 * Run parapet-replay [FRAMES [FLAGS]]. Zero frames means continuous operation.
 * Never poll the ISP register window. The video server consumes encoded output.
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "replay_plan.h"
#include "ae.h"
#include "frame_day.h"
#include "post_tables.h"
#include "gain_tables.h"
#include "frame_night.h"
#include "ctl.h"

#define N(a) (sizeof(a) / sizeof((a)[0]))
#define VMM_ALLOC 0xc0506d0au
#define VMM_MAP 0xc0506d14u
#define ISP_START 0x0000690au
#define ISP_WAIT 0x40046906u
#define ISP_FLOW 0xc0086936u
#define ISP_TRIBUF 0x80786905u
#define I2C_RDWR 0x0707
#define ISP_PHYS 0xe8400000u
#define ISP_LEN 0x3240u

static int fdmap[1024];
static struct blk ours[N(IPC_BLOCKS)];
static unsigned nblk, mism;
static volatile uint32_t *isp;
static uint8_t tribuf[120];
static int ispfd = -1, burst_done;
#define ISP_PRE 2   /* trace fd that issued the frame-wait (ipc's isp_running_pro fd) */

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static double t0;
#define LOG(...) do { fprintf(stderr, "%8.3f ", now() - t0); fprintf(stderr, __VA_ARGS__); fputc('\n', stderr); } while (0)

/* Rewrite words that point into one of ipc's vmm blocks (phys or user VA) to the same offset in ours. */
static uint32_t remap(uint32_t v)
{
    for (unsigned i = 0; i < nblk; i++) {
        const struct blk *b = &IPC_BLOCKS[i];
        if (v - b->phys < b->size) return ours[i].phys + (v - b->phys);
        if (v - b->uva < b->size) return ours[i].uva + (v - b->uva);
    }
    return v;
}
static void remap_buf(uint8_t *p, unsigned len)
{
    for (unsigned i = 0; i + 4 <= len; i += 4) { uint32_t v; memcpy(&v, p + i, 4); v = remap(v); memcpy(p + i, &v, 4); }
}
static int fd_of(int tfd) { return tfd >= 0 && tfd < 1024 ? fdmap[tfd] : -1; }

static int do_i2c(const struct step *s)
{
    const uint8_t *p = BLOB + s->off; unsigned n = *p++;
    struct i2c_msg { uint16_t addr, flags, len; uint8_t *buf; } m[4];
    uint8_t bufs[4][64], want[4][64]; unsigned wl[4] = {0};
    if (n > 4) return -100;
    for (unsigned i = 0; i < n; i++) {
        uint16_t a, f, l; memcpy(&a, p, 2); memcpy(&f, p + 2, 2); memcpy(&l, p + 4, 2); p += 6;
        if (l > 64) return -101;
        memcpy(f & 1 ? want[i] : bufs[i], p, l); wl[i] = f & 1 ? l : 0; p += l;
        if (f & 1) memset(bufs[i], 0, l);
        m[i].addr = a; m[i].flags = f; m[i].len = l; m[i].buf = bufs[i];
    }
    struct { struct i2c_msg *m; uint32_t n; } rd = {m, n};
    int r = ioctl(fd_of(s->fd), I2C_RDWR, &rd);
    for (unsigned i = 0; i < n; i++)
        if (wl[i] && r == s->ret && memcmp(bufs[i], want[i], wl[i]))
            LOG("I2C read differs addr %02x: got %02x want %02x", m[i].addr, bufs[i][0], want[i][0]);
    return r;
}

/* ISP register values are written raw: ipc never stores a DMA address through its register map (isp.ko
 * programs those from 0x40016920, measurements), and a uva remap corrupted gamma word 0x848 (b660b51c). */
static void isp_store(unsigned off, uint32_t v) { isp[off / 4] = v; }

/* Fail-closed DMA guards (measurements: isp.ko took stale bytes as DMA addresses -> kernel RAM overwritten).
 * DDR is 0xa0000000-0xa3ffffff (kernel below the vmm zone at 0xa2500000); the bus may alias higher
 * addresses into it, so ANY payload word in DDR must lie inside one of OUR vmm blocks. */
#define DDR_LO 0xa0000000u
#define DDR_HI 0xa4000000u
static int in_ours(uint32_t v)
{
    for (unsigned i = 0; i < nblk; i++) if (v - ours[i].phys < ours[i].size) return 1;
    return 0;
}
static unsigned true_in(uint32_t req)
{
    for (unsigned i = 0; i < N(TRUE_IN); i++) if (TRUE_IN[i][0] == req) return TRUE_IN[i][1];
    return 0;
}
static int dma_check(const struct step *s, const uint8_t *p, unsigned len)
{
    if (s->req == VMM_ALLOC || s->req == VMM_MAP) return 0;
    unsigned want = true_in(s->req);
    if (want && len < want) { LOG("FATAL req %08x: payload %u bytes < driver copy %u", s->req, len, want); return -1; }
    for (unsigned i = 0; i + 4 <= len; i += 4) {
        uint32_t v; memcpy(&v, p + i, 4);
        int ddr = v >= DDR_LO && v < DDR_HI;
        /* 0x40016920 is the ISP DMA buffer table: every nonzero word must be one of our addresses */
        if ((ddr || (s->req == 0x40016920u && v)) && !in_ours(v)) {
            LOG("FATAL req %08x +%u: %08x is not inside our vmm blocks (would be a DMA target)", s->req, i, v);
            return -1;
        }
    }
    return 0;
}

static int do_ioctl(const struct step *s, unsigned *vmm_idx)
{
    static uint8_t buf[4096], scratch[1024];
    void *arg = 0;
    if (s->kind == 1) {
        memset(buf, 0, sizeof buf); memcpy(buf, BLOB + s->off, s->len); remap_buf(buf, s->len); arg = buf;
        if (dma_check(s, buf, s->len)) return -9999;
    } else if (true_in(s->req)) { LOG("FATAL req %08x without payload", s->req); return -9999; }
    else if (s->kind == 2) { memset(scratch, 0, sizeof scratch); arg = scratch; }
    if (s->req == VMM_ALLOC || s->req == VMM_MAP) {   /* ours: fresh phys/uva, same size/name/order */
        uint32_t *w = (uint32_t *)buf;
        if (s->req == VMM_MAP) { w[0] = ours[*vmm_idx].phys; w[5] = 0; }
        else { w[0] = 0; w[5] = 0; }
    }
    int r = ioctl(fd_of(s->fd), s->req, arg);
#ifdef REPLAY_TEST   /* qemu guard test only: pretend the vmm allocator returned ipc's blocks */
    if (r < 0 && s->req == VMM_ALLOC) { ((uint32_t *)buf)[0] = IPC_BLOCKS[*vmm_idx].phys; r = 0; }
    if (r < 0 && s->req == VMM_MAP) { ((uint32_t *)buf)[5] = IPC_BLOCKS[*vmm_idx].uva; r = 0; }
#endif
    if (s->req == VMM_ALLOC && r == 0) { ours[*vmm_idx].phys = ((uint32_t *)buf)[0]; ours[*vmm_idx].size = ((uint32_t *)buf)[3]; }
    if (s->req == VMM_MAP && r == 0) {
        ours[*vmm_idx].uva = ((uint32_t *)buf)[5];
        const struct blk *b = &IPC_BLOCKS[*vmm_idx];
        LOG("vmm %u '%s' phys %08x (ipc %08x%s) uva %08x size %x", *vmm_idx, (char *)buf + 28, ours[*vmm_idx].phys,
            b->phys, ours[*vmm_idx].phys == b->phys ? " same" : " DIFFERENT", ours[*vmm_idx].uva, ours[*vmm_idx].size);
        ++*vmm_idx; nblk = *vmm_idx;
    }
    if (s->req == ISP_TRIBUF && r == 0) memcpy(tribuf, buf, sizeof tribuf);
    if (s->req == ISP_TRIBUF && isp && !burst_done) {
        for (unsigned k = ISP_PRE; k < N(ISP_BURST); k++) isp_store(ISP_BURST[k][0], ISP_BURST[k][1]);
        burst_done = 1; LOG("ISP bring-up: %u register stores", (unsigned)N(ISP_BURST));
    }
    return r;
}

static void on_alarm(int sig) { (void)sig; }

#define F_SETTLE 1u
#define F_FLIP 2u
#define F_OVERLAY 4u
#define F_SNAP 8u
#define F_AE 16u
#define F_DAY 32u
#define F_PROBE 64u
#define F_AWB 128u
#define F_FLICK60 256u
#define F_FLICK50 512u
#define F_DAYTAB 1024u
#define F_TABLES 2048u
#define F_GAINTAB 4096u
#define F_GTPROBE 8192u
#define F_CCMCT 16384u
#define F_LIGHTLOG 32768u
#define F_AUTONIGHT 65536u
#define F_NIGHTMONO 131072u
#define F_NIGHTPROBE 262144u
#define F_ALL (F_SETTLE | F_FLIP | F_OVERLAY | F_SNAP | F_AE | F_DAY | F_PROBE | F_AWB | F_FLICK60 | F_FLICK50 | F_DAYTAB | \
               F_TABLES | F_GAINTAB | F_GTPROBE | F_CCMCT | F_LIGHTLOG | F_AUTONIGHT | F_NIGHTMONO | F_NIGHTPROBE)
#define AT_LUT 10u
#define AT_CURVE 12u
#define AT_AWB 80u
#define AWB_PERIOD 8u
#define AT_SETTLE 15u
#define AT_FLIP 30u
#define AT_OVERLAY 45u
#define AT_SNAP 300u
#define AT_DAY 5u
#define AT_AE 60u
#define AE_PERIOD 4u
#define YCMEAN_GET 0xc01c6980u

static unsigned table_stores(const unsigned (*t)[2])
{
    unsigned n = 0;
    for (; t[n][0] != 0xffffffffu; n++) isp_store(t[n][0], t[n][1]);
    return n;
}

/* SC3336P at 0x30 on /dev/i2c-0: 16-bit register, 8-bit value (same transfer shape as ipc's writes). */
static int sensor_write(unsigned reg, unsigned val)
{
    int fd = open("/dev/i2c-0", O_RDWR);
    if (fd < 0) return -1;
    uint8_t b[3] = {(uint8_t)(reg >> 8), (uint8_t)reg, (uint8_t)val};
    struct i2c_msg { uint16_t addr, flags, len; uint8_t *buf; } m = {0x30, 0, 3, b};
    struct { struct i2c_msg *m; uint32_t n; } rd = {&m, 1};
    int r = ioctl(fd, I2C_RDWR, &rd);
    close(fd);
    return r;
}

/* sysfs GPIO, the same files ipc writes (this kernel names them GPIO<n>); /sys is rw when the app starts. */
static int write_file(const char *path, const char *s)
{
    int fd = open(path, O_WRONLY);
    if (fd < 0) return -1;
    int r = (int)write(fd, s, strlen(s));
    close(fd);
    return r == (int)strlen(s) ? 0 : -1;
}
static int gpio_set(unsigned n, unsigned v)
{
    char p[64], s[12];
    snprintf(s, sizeof s, "%u", n);
    snprintf(p, sizeof p, "/sys/class/gpio/GPIO%u/value", n);
    if (access(p, F_OK)) write_file("/sys/class/gpio/export", s);   /* EBUSY if already exported: fine */
    snprintf(p, sizeof p, "/sys/class/gpio/GPIO%u/direction", n);
    if (write_file(p, "out")) return -1;
    snprintf(p, sizeof p, "/sys/class/gpio/GPIO%u/value", n);
    return write_file(p, v ? "1" : "0");
}

/* AE (flag 16). The grid is read through our own vpu-sys mapping (vmm block 0), never through MMIO. */
static struct ae ae_s;
static unsigned ae_target = 134, ae_on, ae_last_seq = 0xffffffffu, ae_writes;
struct ycmean { uint32_t yphys, yuva, ysize, cphys, cuva, csize, seq; };
#ifdef REPLAY_TEST
static uint8_t test_grid[0x3000], test_cgrid[0x5c00];
#endif
/* white balance words (per-frame ISP stores, 0x200 = 1x, G = 0x222 in the other halves): 0x570[15:0] = B gain,
 * 0x574[31:16] = R gain (calibration probe: 0x570 moves U, 0x574 moves V). wb_over: our B/R replace the plan's
 * values after the per-frame stores. */
static uint32_t wb570, wb574;
static unsigned wb_r, wb_b, wb_r0, wb_b0, wb_over, probe_on, awb_on;
static struct awb awb_s;
static const unsigned (*frame_tab)[2] = ISP_FRAME;   /* the per-frame stores in use (FLAGS 1024: ISP_FRAME_DAY) */
_Static_assert(sizeof ISP_FRAME == sizeof ISP_FRAME_DAY, "frame_day.h must be a drop-in for ISP_FRAME");
_Static_assert(sizeof GT_VAL[0] / sizeof GT_VAL[0][0] == sizeof ISP_FRAME / sizeof ISP_FRAME[0], "gain tables: one value per ISP_FRAME store");
static unsigned gt_on, gt_idx, gt_force = 0xffffffffu;   /* FLAGS 4096; gt_force: GTPROBE override */
_Static_assert(sizeof ISP_FRAME == sizeof ISP_FRAME_NIGHT, "frame_night.h must be a drop-in for ISP_FRAME");
static struct dn dn_s;                                  /* FLAGS 65536: dn_s.night selects ISP_FRAME_NIGHT */
static void wb_init(void)
{
    for (unsigned k = 0; k < N(ISP_FRAME); k++) {
        if (frame_tab[k][0] == 0x570) wb570 = frame_tab[k][1];
        if (frame_tab[k][0] == 0x574) wb574 = frame_tab[k][1];
    }
    wb_b = wb_b0 = wb570 & 0xffff; wb_r = wb_r0 = wb574 >> 16;
}
/* FLAGS 16384: the CCM follows the AWB gains */
static unsigned ccm_on, ccm_day[5], ccm_lamp[5], ccm_cur[5], ccm_b, ccm_r;
static void ccm_init(void)
{
    for (unsigned k = 0; k < N(ISP_FRAME); k++)
        for (unsigned w = 0; w < 5; w++) {
            if (ISP_FRAME_DAY[k][0] == 0xa30 + 4 * w) ccm_day[w] = ISP_FRAME_DAY[k][1];
            if (ISP_FRAME[k][0] == 0xa30 + 4 * w) ccm_lamp[w] = ISP_FRAME[k][1];
        }
}
static void ccm_store(unsigned f)
{
    if (!ccm_on || dn_s.night) return;
    if (wb_b != ccm_b || wb_r != ccm_r) {
        double t = ccm_t(wb_b, wb_r);
        ccm_interp(ccm_day, ccm_lamp, t, ccm_cur); ccm_b = wb_b; ccm_r = wb_r;
        LOG("frame %u: CCM t %.2f (B %03x R %03x): %08x %08x %08x %08x %08x", f, t, wb_b, wb_r,
            ccm_cur[0], ccm_cur[1], ccm_cur[2], ccm_cur[3], ccm_cur[4]);
    }
    for (unsigned w = 0; w < 5; w++) isp_store(0xa30 + 4 * w, ccm_cur[w]);
}
static void wb_store(void)
{
    if (!wb_over || dn_s.night) return;   /* at night the night table's WB stands */
    isp_store(0x570, (wb570 & 0xffff0000u) | wb_b);
    isp_store(0x574, (wb_r << 16) | (wb574 & 0xffffu));
}
/* FLAGS 64 probe: which C-grid byte is U and how strongly chroma follows the R/B gains (fixed schedule) */
static void probe_frame(unsigned f)
{
    const char *what = 0;
    if (f == 150) { wb_over = 1; wb_r = wb_r0 * 3 / 2; what = "R (0x574) x1.5"; }
    if (f == 166) { wb_r = wb_r0; what = "R restored"; }
    if (f == 200) { wb_b = wb_b0 * 3 / 2; what = "B (0x570) x1.5"; }
    if (f == 216) { wb_b = wb_b0; what = "B restored"; }
    if (what) LOG("frame %u: probe %s: B %03x R %03x", f, what, wb_b, wb_r);
}
static int in_vpusys(uint32_t phys, uint32_t size)
{
    uint32_t off = phys - ours[0].phys;
    return nblk > 0 && off < ours[0].size && ours[0].size - off >= size;
}
/* Fail-closed UVA bounds check for ISP global statistics inside our mapped VMM blocks. */
static int in_ours_uva(uint32_t uva, uint32_t size)
{
    for (unsigned i = 0; i < nblk; i++) {
        if (!ours[i].uva) continue;
        uint32_t off = uva - ours[i].uva;
        if (off < ours[i].size && ours[i].size - off >= size) return 1;
    }
    return 0;
}
static int globe_stat_read(struct smartir_stat *st, unsigned *slot_out, uint32_t *base_out)
{
    uint32_t base = 0;
    memcpy(&base, tribuf, 4);
    unsigned slot = tribuf[20];
    *slot_out = slot; *base_out = base;
    if (slot >= SMARTIR_SLOTS) return -1;
    uint32_t addr = base + slot * SMARTIR_SLOT_STRIDE + SMARTIR_GLOBE_OFF;
    if (!in_ours_uva(addr, SMARTIR_GLOBE_BYTES)) return -1;
#ifdef REPLAY_TEST
    (void)st;
    return -1;
#else
    smartir_compute((const uint32_t *)(uintptr_t)addr, SMARTIR_CFA_ROW2, st);
    return 0;
#endif
}
static int sensor_apply(const struct ae *o, const struct ae *n)
{
    int bad = 0;
    if (n->lines != o->lines) {   /* ipc's order: 3e02, 3e01, 3e00 */
        unsigned char r[3]; ae_exposure_regs(n->lines, r);
        bad |= sensor_write(0x3e02, r[2]) != 1; bad |= sensor_write(0x3e01, r[1]) != 1; bad |= sensor_write(0x3e00, r[0]) != 1;
    }
    if (n->again != o->again) bad |= sensor_write(0x3e09, n->again) != 1;
    if (n->fine != o->fine) bad |= sensor_write(0x3e07, n->fine) != 1;
    ae_writes++;
    return bad ? -1 : 0;
}
static void ycm_tick(int fd, unsigned f)
{
    struct ycmean m; memset(&m, 0, sizeof m);
    int r = ioctl(fd, YCMEAN_GET, &m);
    const uint8_t *grid = 0, *cgrid = 0;
#ifdef REPLAY_TEST   /* qemu: no VPU; a flat grid whose level follows the simulated exposure, C = (128 + B, 128 + R) */
    if (r < 0) {
        const char *e = getenv("REPLAY_TEST_SCENE"); double scene = e ? atof(e) : 0.02;
        double v = scene * ae_total(&ae_s); memset(test_grid, v > 255 ? 255 : (int)v, sizeof test_grid);
        for (unsigned i = 0; i + 1 < sizeof test_cgrid; i += 2) {
            double tu = 140.2 + AWB_DU_DLB * log(wb_b / (double)wb_b0) + AWB_DU_DLR * log(wb_r / (double)wb_r0);
            double tv = 117.5 + AWB_DV_DLB * log(wb_b / (double)wb_b0) + AWB_DV_DLR * log(wb_r / (double)wb_r0);
            test_cgrid[i] = (uint8_t)(tu + 0.5); test_cgrid[i + 1] = (uint8_t)(tv + 0.5);   /* measured cast */
        }
        m.yphys = ours[0].phys + 0x8c00; m.ysize = 0x3000; m.cphys = ours[0].phys + 0xbc00; m.csize = 0x6000;
        m.seq = f; r = 0; grid = test_grid; cgrid = test_cgrid;
        if (getenv("REPLAY_TEST_YPHYS")) m.yphys = (uint32_t)strtoul(getenv("REPLAY_TEST_YPHYS"), 0, 16);
    }
#endif
    if (r < 0) { LOG("frame %u: ycmean off: get -> %d (%s)", f, r, strerror(errno)); ae_on = probe_on = awb_on = 0; return; }
    /* sizes as the getter reports them: Y = 144 x 81 rounded up to 1 KiB = 0x3000, C = 2 x Y = 0x6000 (isp.ko
     * vpu_get_ycmean_frame stores size << 1; /proc/driver/vpu shows the 0x5c00 allocation, the driver refused 0x5c00).
     * We read 144 x 81 and 288 x 81 bytes; the reported ranges must lie wholly inside OUR vpu-sys block. */
    if (m.ysize != 0x3000u || !in_vpusys(m.yphys, m.ysize) || m.csize != 0x6000u || !in_vpusys(m.cphys, m.csize)) {
        LOG("frame %u: ycmean off: grids Y %08x+%x C %08x+%x are not inside our vpu-sys block %08x+%x", f, m.yphys,
            m.ysize, m.cphys, m.csize, ours[0].phys, ours[0].size);
        ae_on = probe_on = awb_on = 0; return;
    }
    if (!grid) grid = (const uint8_t *)(uintptr_t)(ours[0].uva + (m.yphys - ours[0].phys));
    if (!cgrid) cgrid = (const uint8_t *)(uintptr_t)(ours[0].uva + (m.cphys - ours[0].phys));
    if (m.seq == ae_last_seq) return;   /* no new grid since the last period */
    ae_last_seq = m.seq;
    unsigned mean = ae_grid_mean(grid);
    if (probe_on && ((f >= 140 && f <= 236) || f % 75 == 0)) {
        double c0, c1; ae_cgrid_means(cgrid, &c0, &c1);
        LOG("frame %u: C means U %.2f V %.2f (Y %u, B %03x R %03x)", f, c0, c1, mean, wb_b, wb_r);
    }
    if (awb_on && !dn_s.night && f >= AT_AWB && (f - AT_AWB) % AWB_PERIOD == 0 && mean >= 20) {
        double u, v; unsigned n = awb_grey_means(grid, cgrid, &u, &v);
        if (awb_step(&awb_s, u, v)) {
            wb_over = 1; wb_b = awb_s.b; wb_r = awb_s.r;
            LOG("frame %u: AWB U %.2f V %.2f (%u grey blocks) -> B %03x R %03x", f, u, v, n, wb_b, wb_r);
        } else if (f % 150 == 0) LOG("frame %u: AWB U %.2f V %.2f (%u grey blocks) holds B %03x R %03x", f, u, v, n, wb_b, wb_r);
    }
    if (!ae_on) return;
    struct ae o = ae_s;
    if (ae_step(&ae_s, mean, ae_target)) {
        int w = sensor_apply(&o, &ae_s);
        LOG("frame %u: AE mean %u -> lines %u again %02x fine %02x (x%.1f)%s", f, mean, ae_s.lines, ae_s.again, ae_s.fine,
            ae_total(&ae_s) / AE_MAX_LINES, w ? " I2C FAILED" : "");
        if (gt_on) {
            unsigned n = gt_select(GT_GAIN_X1000, GT_N, gt_idx, ae_sensor_gain(&ae_s));
            if (n != gt_idx) LOG("frame %u: gain table %u -> %u (sensor gain %.2f, step %.3f)", f, gt_idx, n,
                                 ae_sensor_gain(&ae_s), GT_GAIN_X1000[n] / 1000.0);
            gt_idx = n;
        }
    } else if (f % 75 == 0) {
        LOG("frame %u: AE mean %u holds lines %u again %02x fine %02x", f, mean, ae_s.lines, ae_s.again, ae_s.fine);
    }
}

/* One read of the ISP register pages, exactly like libdeftrace memsnap(): write(pipe, map + off, 4096)
 * lets the kernel copy the page (no user-space loads of device memory, no faults), then read it back. */
static void isp_snapshot(void)
{
    const char *dir = getenv("REPLAY_SNAPDIR") ? getenv("REPLAY_SNAPDIR") : "/tmp/trace";
    char path[160]; snprintf(path, sizeof path, "%s/replay-isp-regs.bin", dir);
    int p[2]; static uint8_t page[4096]; unsigned ok = 0;
    mkdir(dir, 0700);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0 || pipe(p)) { LOG("snapshot: cannot open %s", path); if (fd >= 0) close(fd); return; }
    for (unsigned off = 0; off < ((ISP_LEN + 4095) & ~4095u); off += 4096) {
        if (write(p[1], (const char *)isp + off, 4096) != 4096 || read(p[0], page, 4096) != 4096) break;
        if (write(fd, page, 4096) != 4096) break;
        ok += 4096;
    }
    close(p[0]); close(p[1]); close(fd);
    LOG("snapshot: %u bytes of ISP registers -> %s", ok, path);
}

/* dashboard control (ctl.h) */
static struct ctl ctl_s;
static const char *ctl_path = "/tmp/parapet/replay.ctl", *status_path = "/tmp/parapet/replay.status";
static int ctl_read(void)   /* 1 if the control changed */
{
    static struct stat last; static int had = -1;
    struct stat st; char buf[512];
    int have = stat(ctl_path, &st) == 0;
    if (have == had && (!have || (st.st_ino == last.st_ino && st.st_mtime == last.st_mtime && st.st_size == last.st_size)))
        return 0;
    had = have; if (have) last = st;
    struct ctl old = ctl_s;
    int fd = have ? open(ctl_path, O_RDONLY) : -1, n = fd < 0 ? 0 : (int)read(fd, buf, sizeof buf - 1);
    if (fd >= 0) close(fd);
    buf[n > 0 ? n : 0] = 0;
    ctl_parse(buf, &ctl_s);
    return memcmp(&old, &ctl_s, sizeof old) != 0;
}
static void status_write(unsigned f, unsigned flags)
{
    char tmp[256], s[384];
    snprintf(tmp, sizeof tmp, "%s.tmp", status_path);
    int n = snprintf(s, sizeof s,
                     "DAYNIGHT=%s\nMODE=%s\nAUTONIGHT=%d\nIRLED=%s\nIRSETTING=%s\nWHITELIGHT=%s\nPICTURE=%s\n"
                     "ORIENTATION=%s\nORIENT_REG=0x%02x\nFLICKER=%s\nDNSENS=%s\nDN_NIGHT_PCT=%.0f\n"
                     "AE_PCT=%.1f\nFRAME=%u\n",
                     dn_s.night ? "night" : "day",
                     (ctl_s.dn == CTL_AUTO && !(flags & F_AUTONIGHT)) ? "auto (no autonight)" : ctl_dn_name(ctl_s.dn),
                     !!(flags & F_AUTONIGHT),
                     ctl_irled(dn_s.night, &ctl_s) ? "on" : "off",
                     ctl_s.ir_off ? "off" : "auto",
                     ctl_s.white_on ? "on" : "off",
                     ctl_mono(&ctl_s, !!(flags & F_NIGHTMONO)) ? "mono" : "colour",
                     ctl_orient_name(&ctl_s, !!(flags & F_FLIP)), ctl_orient_reg(&ctl_s, !!(flags & F_FLIP)),
                     ctl_flicker_name(&ctl_s, !!(flags & F_FLICK60), !!(flags & F_FLICK50)),
                     ctl_dnsens_name(&ctl_s), 100.0 * dn_s.night_frac,
                     ae_on ? 100 * ae_total(&ae_s) / AE_TOTAL_MAX : -1.0, f);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return;
    int ok = write(fd, s, (size_t)n) == n;
    close(fd);
    if (ok) rename(tmp, status_path); else unlink(tmp);
}

int main(int argc, char **argv)
{
    unsigned frames = argc > 1 ? (unsigned)atoi(argv[1]) : 0, vmm_idx = 0;
    unsigned flags = argc > 2 ? (unsigned)atoi(argv[2]) : 0;
    if (argc > 3) ae_target = (unsigned)atoi(argv[3]);
    t0 = now();
    ctl_default(&ctl_s);
    if (getenv("REPLAY_CTL")) ctl_path = getenv("REPLAY_CTL");
    if (getenv("REPLAY_STATUS")) status_path = getenv("REPLAY_STATUS");
    for (int i = 0; i < 1024; i++) fdmap[i] = -1;
    setvbuf(stderr, 0, _IOLBF, 0);
    LOG("parapet-replay v5: %u steps, %u ISP bring-up stores, %u per-frame stores, %u settle, %u overlay; flags %u%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s",
        (unsigned)N(STEPS), (unsigned)N(ISP_BURST), (unsigned)N(ISP_FRAME), (unsigned)N(ISP_SETTLE) - 1,
        (unsigned)N(ISP_OVERLAY) - 1, flags, flags & F_SETTLE ? " settle" : "", flags & F_FLIP ? " flip" : "",
        flags & F_OVERLAY ? " overlay" : "", flags & F_SNAP ? " snap" : "", flags & F_AE ? " ae" : "",
        flags & F_DAY ? " day" : "", flags & F_PROBE ? " probe" : "", flags & F_AWB ? " awb" : "",
        flags & F_FLICK60 ? " flicker60" : flags & F_FLICK50 ? " flicker50" : "", flags & F_DAYTAB ? " daytab" : "", flags & F_TABLES ? " tables" : "",
        flags & F_GAINTAB ? " gaintab" : "", flags & F_GTPROBE ? " gtprobe" : "", flags & F_CCMCT ? " ccmct" : "", flags & F_LIGHTLOG ? " lightlog" : "",
        flags & F_AUTONIGHT ? " autonight" : "", flags & F_NIGHTMONO ? " nightmono" : "", flags & F_NIGHTPROBE ? " nightprobe" : "");
    if (flags & ~F_ALL) { LOG("FATAL unknown flags %u", flags); return 8; }
    if (ae_target < 20 || ae_target > 230) { LOG("FATAL AE target %u outside 20..230", ae_target); return 8; }
    if ((flags & F_FLICK60) && (flags & F_FLICK50)) { LOG("FATAL flags: 50 Hz and 60 Hz anti-flicker"); return 8; }
    if ((flags & F_GTPROBE) && !(flags & F_GAINTAB)) { LOG("FATAL flags: GTPROBE needs GAINTAB"); return 8; }
    if (flags & (F_DAYTAB | F_GAINTAB)) frame_tab = ISP_FRAME_DAY;
    gt_on = !!(flags & F_GAINTAB); dn_init(&dn_s);
    if ((flags & (F_NIGHTMONO | F_NIGHTPROBE)) && !(flags & F_AUTONIGHT)) { LOG("FATAL flags: NIGHTMONO/NIGHTPROBE need AUTONIGHT"); return 8; }
    if ((flags & F_AUTONIGHT) && !(flags & F_AE)) { LOG("FATAL flags: AUTONIGHT needs AE (day/night follows the AE state)"); return 8; }
    ccm_on = !!(flags & F_CCMCT); ccm_init();
    ae_init(&ae_s); ae_on = !!(flags & F_AE); probe_on = !!(flags & F_PROBE); wb_init();
    double flag_flicker = flags & F_FLICK60 ? AE_FLICKER_60 : flags & F_FLICK50 ? AE_FLICKER_50 : 0;
    ae_s.flicker = flag_flicker;
    unsigned cur_orient_reg = 0xffffffffu;
    awb_on = !!(flags & F_AWB); awb_init(&awb_s, wb_b0, wb_r0);
    if ((flags & F_AWB) && (flags & F_PROBE)) { LOG("FATAL flags: AWB and PROBE both drive the WB gains"); return 8; }
    if (probe_on || awb_on) LOG("WB from plan: B %03x R %03x", wb_b0, wb_r0);
    if (ae_on) LOG("AE target %u, from frame %u every %u frames, anti-flicker period %.1f lines", ae_target, AT_AE, AE_PERIOD, ae_s.flicker);
    for (unsigned i = 0; i < N(STEPS); i++) {
        const struct step *s = &STEPS[i]; int r = 0;
        switch (s->op) {
        case 1: {
            int fd = open(PATHS[s->kind], strstr(PATHS[s->kind], "vmm") || strstr(PATHS[s->kind], "i2c") ? O_RDWR : O_RDONLY);
            if (fd < 0) { LOG("FATAL open %s: %s", PATHS[s->kind], strerror(errno)); return 2; }
            if (s->fd >= 0 && s->fd < 1024) { if (fdmap[s->fd] >= 0) close(fdmap[s->fd]); fdmap[s->fd] = fd; }
            continue; }
        case 2: if (fd_of(s->fd) >= 0) { close(fdmap[s->fd]); fdmap[s->fd] = -1; } continue;
        case 3: {
            int fd = open(PATHS[s->kind], O_WRONLY);
            r = fd < 0 ? -1 : (int)write(fd, BLOB + s->off, s->len);
            if (fd >= 0) close(fd);
            LOG("proc %s '%.*s' -> %d", PATHS[s->kind], s->len, (const char *)BLOB + s->off, r);
            if (r != s->len) { LOG("FATAL proc write"); return 3; }
            continue; }
        case 5: r = do_i2c(s); break;
        case 6: {
            int mfd = open("/dev/mem", O_RDWR | O_SYNC);
            isp = mfd < 0 ? MAP_FAILED : mmap(0, ISP_LEN, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, ISP_PHYS);
            if (isp == MAP_FAILED) { LOG("FATAL map ISP registers"); return 4; }
            /* Order (measurements, 1 ms trace resolution): the first 2 stores (ipc 0x5a238/0x5a248) fall in the
             * same ms as the stats ioctls 0x40786904/0x40016920/0x80786905, the bulk runs after them until the
             * main thread's next ioctl. Replay: 2 stores now, the rest after the first stats swap. */
            for (unsigned k = 0; k < ISP_PRE; k++) isp_store(ISP_BURST[k][0], ISP_BURST[k][1]);
            continue; }
        case 4:
            if (s->req == ISP_WAIT) { ispfd = s->fd; goto loop; }   /* the plan ends at the first frame-wait */
            r = do_ioctl(s, &vmm_idx);
            if (r == -9999) return 7;   /* a DMA guard refused: stop before the driver sees it */
            if (s->req == ISP_START) LOG("isp_start -> %d", r);
            break;
        }
        if (r != s->ret) {
            mism++;
            if (mism <= 40) LOG("step %u op %d req %08x fd %d: ret %d (ipc %d)", i, s->op, s->req, s->fd, r, s->ret);
        }
    }
loop:
    if (!burst_done) { LOG("FATAL: ISP burst never written"); return 6; }
    LOG("bring-up done: %u return mismatches; frame loop (isp fd %d)", mism, ispfd);
    struct sigaction sa; memset(&sa, 0, sizeof sa); sa.sa_handler = on_alarm; sigaction(SIGALRM, &sa, 0);
    int fd = fd_of(ispfd), misses = 0; double tl = now();
    for (unsigned f = 0; !frames || f < frames; f++) {
        alarm(3);
        int r = ioctl(fd, ISP_WAIT, 0);
        alarm(0);
#ifdef REPLAY_TEST   /* qemu only: no ISP, pretend every frame arrived so the frame actions run */
        if (r < 0) r = 0;
#endif
        if (r < 0) {
            LOG("frame wait %u: %d (%s)", f, r, strerror(errno));
            if (++misses >= 5) { LOG("no frames: giving up"); return 5; }
            continue;
        }
        uint32_t fl[2] = {2, 0}; ioctl(fd, ISP_FLOW, fl);
        ioctl(fd, ISP_TRIBUF, tribuf);
        if ((flags & F_GTPROBE) && (f == 300 || f == 600)) {
            gt_force = f == 300 ? GT_N - 1 : 0xffffffffu;
            LOG("frame %u: GTPROBE %s", f, f == 300 ? "forcing the top gain table" : "released");
        }
        if (dn_s.night) {
            for (unsigned k = 0; k < N(ISP_FRAME); k++) {
                unsigned v = ISP_FRAME_NIGHT[k][1];
                if (ctl_mono(&ctl_s, !!(flags & F_NIGHTMONO)) && ISP_FRAME_NIGHT[k][0] == 0xe08) v &= ~0x3ffu;
                isp_store(ISP_FRAME_NIGHT[k][0], v);
            }
        } else if (gt_on) {
            const unsigned *v = GT_VAL[gt_force < GT_N ? gt_force : gt_idx];
            for (unsigned k = 0; k < N(ISP_FRAME); k++) isp_store(frame_tab[k][0], v[k]);
        } else
            for (unsigned k = 0; k < N(ISP_FRAME); k++) isp_store(frame_tab[k][0], frame_tab[k][1]);
        if (probe_on) probe_frame(f);
        wb_store();
        ccm_store(f);
        if ((flags & F_SETTLE) && f == AT_SETTLE) LOG("frame %u: settle: %u ISP stores", f, table_stores(ISP_SETTLE));
        if ((flags & F_OVERLAY) && f == AT_OVERLAY) LOG("frame %u: overlay: %u ISP stores", f, table_stores(ISP_OVERLAY));
        fl[1] = 1; ioctl(fd, ISP_FLOW, fl);
        if (f == AT_FLIP) {
            ctl_read();
            ae_s.flicker = ctl_flicker_period(&ctl_s, flag_flicker, AE_FLICKER_60, AE_FLICKER_50);
            dn_set_params(&dn_s, ctl_dn_night_frac(&ctl_s), ctl_dn_day_ratio(&ctl_s));
            if ((flags & F_FLIP) || ctl_s.orient != CTL_ORI_FLAG) {
                cur_orient_reg = ctl_orient_reg(&ctl_s, !!(flags & F_FLIP));
                LOG("frame %u: sensor 0x3221=0x%02x (orientation %s) -> %d", f, cur_orient_reg,
                    ctl_orient_name(&ctl_s, !!(flags & F_FLIP)), sensor_write(0x3221, cur_orient_reg));
            }
        }
        if ((flags & F_SNAP) && f == AT_SNAP) isp_snapshot();
        if ((flags & F_TABLES) && (f == AT_LUT || f == AT_CURVE)) {
            static unsigned char lut[sizeof POST_LUT_6924], curve[sizeof POST_CURVE_6923];   /* the driver copies from these */
            memcpy(lut, POST_LUT_6924, sizeof lut); memcpy(curve, POST_CURVE_6923, sizeof curve);
            int r = f == AT_LUT ? ioctl(fd, 0x40046924u, lut) : ioctl(fd, 0x40016923u, curve);
            LOG("frame %u: table ioctl %s -> %d", f, f == AT_LUT ? "0x40046924 (652-byte LUT)" : "0x40016923 (tone curve)", r);
        }
        if ((flags & F_DAY) && f == AT_DAY) {
            int a = gpio_set(4, 1), b = gpio_set(39, 0);
            LOG("frame %u: day: IR-cut GPIO4=1 -> %d, IR LED GPIO39=0 -> %d", f, a, b);
        }
        if ((ae_on || probe_on || awb_on) && f >= AT_AE && (f - AT_AE) % AE_PERIOD == 0) ycm_tick(fd, f);
        if (f >= AT_DAY + 10 && f % 15 == 0) {
            int was_dn = ctl_s.dn, changed = ctl_read();
            if (changed) {
                ae_s.flicker = ctl_flicker_period(&ctl_s, flag_flicker, AE_FLICKER_60, AE_FLICKER_50);
                dn_set_params(&dn_s, ctl_dn_night_frac(&ctl_s), ctl_dn_day_ratio(&ctl_s));
                unsigned want_ori = ctl_orient_reg(&ctl_s, !!(flags & F_FLIP));
                if (want_ori != cur_orient_reg) {
                    cur_orient_reg = want_ori;
                    LOG("frame %u: sensor 0x3221=0x%02x (orientation %s) -> %d", f, cur_orient_reg,
                        ctl_orient_name(&ctl_s, !!(flags & F_FLIP)), sensor_write(0x3221, cur_orient_reg));
                }
                LOG("frame %u: control: day/night %s (sens %s), IR LEDs %s, white light %s, night picture %s, orient %s, flicker %s",
                    f, ctl_dn_name(ctl_s.dn), ctl_dnsens_name(&ctl_s),
                    ctl_s.ir_off ? "off" : "auto", ctl_s.white_on ? "on" : "off",
                    ctl_mono(&ctl_s, !!(flags & F_NIGHTMONO)) ? "mono" : "colour",
                    ctl_orient_name(&ctl_s, !!(flags & F_FLIP)),
                    ctl_flicker_name(&ctl_s, !!(flags & F_FLICK60), !!(flags & F_FLICK50)));
            }
            int sw = 0;
            if (ctl_s.dn != CTL_AUTO) {                                  /* held by the dashboard */
                int want = ctl_s.dn == CTL_NIGHT;
                if (want != dn_s.night) {
                    dn_init(&dn_s);
                    dn_set_params(&dn_s, ctl_dn_night_frac(&ctl_s), ctl_dn_day_ratio(&ctl_s));
                    dn_s.night = want; dn_s.hold = DN_HOLD; sw = 1;
                }
            } else if (was_dn != CTL_AUTO && changed) {                  /* back to auto: restart from day */
                int was_night = dn_s.night;
                dn_init(&dn_s);
                dn_set_params(&dn_s, ctl_dn_night_frac(&ctl_s), ctl_dn_day_ratio(&ctl_s));
                sw = was_night;
            } else if (flags & F_AUTONIGHT) {
                double tot = ae_on ? ae_total(&ae_s) : -1.0;             /* no AE state: never switch */
                int probe = (flags & F_NIGHTPROBE) && f >= 900 && f <= 1350;
                int forced = probe && ((f < 1350) != dn_s.night);
                if (forced) {
                    dn_init(&dn_s);
                    dn_set_params(&dn_s, ctl_dn_night_frac(&ctl_s), ctl_dn_day_ratio(&ctl_s));
                    dn_s.night = f < 1350; dn_s.hold = DN_HOLD;
                    LOG("frame %u: NIGHTPROBE forcing %s", f, dn_s.night ? "night until frame 1350" : "day");
                }
                sw = forced || (!probe && dn_step(&dn_s, tot, AE_TOTAL_MAX));
            }
            if (sw || changed) {
                double tot = ae_on ? ae_total(&ae_s) : -1.0;
                int c = ctl_ircut(dn_s.night), l = ctl_irled(dn_s.night, &ctl_s);
                int a = gpio_set(4, (unsigned)c), b = gpio_set(39, (unsigned)l);
                if (sw)
                    LOG("frame %u: %s (AE total %.0f = %.1f %% of max, lines %u gain %.2f, ratio %.0f): IR-cut GPIO4=%d -> %d, "
                        "IR LED GPIO39=%d -> %d", f, dn_s.night ? "NIGHT" : "DAY", tot, 100 * tot / AE_TOTAL_MAX, ae_s.lines,
                        ae_sensor_gain(&ae_s), dn_s.ratio, c, a, l, b);
                else
                    LOG("frame %u: control applied: IR-cut GPIO4=%d -> %d, IR LED GPIO39=%d -> %d", f, c, a, l, b);
            }
            if (sw || changed || f % 75 == 0) status_write(f, flags);
        }
        if ((flags & F_LIGHTLOG) && f % 75 == 0) {
            struct smartir_stat sir; unsigned sslot = 0; uint32_t sbase = 0;
            if (globe_stat_read(&sir, &sslot, &sbase) == 0)
                LOG("frame %u: daynight %s AE total %.1f %% of max (lines %u gain %.2f) run %u base %.0f ratio %.0f "
                    "smartir val=%d (avr=%d avb=%d stage=%d nz=%u slot=%u)", f,
                    dn_s.night ? "night" : "day", 100 * ae_total(&ae_s) / AE_TOTAL_MAX, ae_s.lines, ae_sensor_gain(&ae_s),
                    dn_s.run, dn_s.base, dn_s.ratio, sir.val, sir.avr, sir.avb, sir.stage, sir.nonzero, sslot);
            else
                LOG("frame %u: daynight %s AE total %.1f %% of max (lines %u gain %.2f) run %u base %.0f ratio %.0f "
                    "smartir=unavail (base=%08x slot=%u)", f,
                    dn_s.night ? "night" : "day", 100 * ae_total(&ae_s) / AE_TOTAL_MAX, ae_s.lines, ae_sensor_gain(&ae_s),
                    dn_s.run, dn_s.base, dn_s.ratio, sbase, sslot);
        }
        if (f < 5 || f % 75 == 0) LOG("frame %u: wait=%d dt=%.3f", f, r, now() - tl);
        tl = now();
    }
    LOG("done (AE: %u sensor updates)", ae_writes);
    return 0;
}
