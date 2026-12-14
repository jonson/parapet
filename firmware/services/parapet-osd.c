/* parapet-osd: on-stream text, a timestamp and/or the camera name, on the VPU's graphics OSD.
 *
 *   parapet-osd [-f STRFTIME] [-n NAME] [-c CHANNELS] [-p tl|tr|bl|br] [-z TZFILE] [-s STATUS] [-T TESTDIR]
 *
 * -f   time format (strftime; default "%Y-%m-%d %H:%M:%S"); "" shows the name only
 * -n   camera name, shown after the time ("" or absent: none)
 * -c   "0" main stream only (default) or "01" main and substream
 * -p   corner (default tl)
 * -z   POSIX TZ string file (default /etc/TZ), reread every update so a new timezone applies at once
 * -s   status file (default /tmp/parapet/osd.status)
 * -T   test mode: no devices; each update writes TESTDIR/chN.pgm (palette index x 80) and TESTDIR/chN.cfg
 *      (OSD_FAKE_TIME=EPOCH starts the clock there)
 *
 * Hardware (isp.ko): a layer is a bitmap in
 * our own VMM buffer, read by the VPU after the ISP (so it stays in colour in night mono) and before the encoder.
 *   /dev/isp 0xc04c69af vpu_set_chn_gosd (layer 1 on ch0, layer 2 on ch1: indices are shared), 76 bytes: {ch, layer 0-3, enable, bpp (1/2/16), phys, 0, 0, alpha_en,
 *            alpha, 2, 0, 0, 0, w, h, x, y, stride bytes, 0}, in that channel's own pixels
 *   /dev/isp 0xc20c69b6 vpu_set_gosd_color, 524 bytes: {0, layer, 0, ARGB8888 palette[16], ...}
 * 2 bpp, LSB-first: index 0 transparent, 1 white text, 2 black outline. Each update draws into the idle one of two
 * buffers and points the layer at it (no half-drawn digits); palette and layer are re-sent every update, which also
 * restores the OSD after the video pipeline restarts. The encoder is not touched (Lost Cnt 0 with layers on). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#include "osd_font.h"

#define VMM_ALLOC 0xc0506d0au
#define VMM_MAP 0xc0506d14u
#define GOSD_CHN_SET 0xc04c69afu
#define GOSD_COLOR 0xc20c69b6u
/* one layer index per channel: the per-channel layers share their index across channels (
 * layer 1 set on ch0 and then on ch1 showed on ch1 only) */
static const uint32_t LAYER[2] = {1, 2};
#define MAX_CHARS 48
#define NCH 2

static const struct {
    uint32_t w, h, scale, margin;
} CH[NCH] = {{2304, 1296, 2, 24}, {640, 360, 1, 8}};

static struct chan {
    int on;
    uint32_t bw, bh, stride, size;   /* buffer: widest text */
    uint8_t *buf[2];
    uint32_t phys[2];
    int cur;
} C[NCH];

static const char *fmt = "%Y-%m-%d %H:%M:%S", *name = "", *pos = "tl", *tzfile = "/etc/TZ",
                  *status = "/tmp/parapet/osd.status", *testdir;
static int fisp = -1, fvmm = -1;
static volatile sig_atomic_t stop;
static unsigned long updates, failures;
static char last_err[160];

static void on_signal(int s)
{
    (void)s;
    stop = 1;
}

static double fake_t0, real_t0;
static time_t now_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    if (fake_t0)
        return (time_t)(fake_t0 + (ts.tv_sec + ts.tv_nsec / 1e9 - real_t0));
    return ts.tv_sec;
}

static void load_tz(void)
{
    char tz[96] = "";
    FILE *f = fopen(tzfile, "r");
    if (f) {
        if (!fgets(tz, sizeof tz, f))
            tz[0] = 0;
        fclose(f);
    }
    tz[strcspn(tz, "\r\n")] = 0;
    const char *old = getenv("TZ");
    if (!old || strcmp(old, tz)) {
        if (tz[0])
            setenv("TZ", tz, 1);
        else
            unsetenv("TZ");
        tzset();
    }
}

static size_t make_text(char *out, size_t cap, time_t t)
{
    char ts[MAX_CHARS + 1] = "";
    struct tm tm;
    if (fmt[0] && localtime_r(&t, &tm) && !strftime(ts, sizeof ts, fmt, &tm))
        snprintf(ts, sizeof ts, "?");
    char all[2 * MAX_CHARS + 8];
    snprintf(all, sizeof all, "%s%s%.*s", ts, ts[0] && name[0] ? "  " : "", MAX_CHARS, name);
    size_t n = strlen(all);
    if (n > MAX_CHARS)
        n = MAX_CHARS;
    if (n >= cap)
        n = cap - 1;
    memcpy(out, all, n);
    out[n] = 0;
    for (size_t i = 0; i < n; i++)
        if (out[i] < 32 || out[i] > 126)
            out[i] = '?';
    return n;
}

static void setpx(uint8_t *b, uint32_t stride, uint32_t x, uint32_t y, unsigned v)
{
    uint8_t *p = b + y * stride + x / 4;
    unsigned sh = (x % 4) * 2;
    *p = (uint8_t)((*p & ~(3u << sh)) | (v << sh));
}

static unsigned getpx(const uint8_t *b, uint32_t stride, uint32_t x, uint32_t y)
{
    return (b[y * stride + x / 4] >> ((x % 4) * 2)) & 3;
}

/* text into b (bw x bh, 2 bpp): returns the drawn width, a multiple of 32 pixels */
static uint32_t draw(struct chan *c, int ch, uint8_t *b, const char *text, size_t n)
{
    uint32_t s = CH[ch].scale, pad = 2 * s, tw = (uint32_t)n * OSD_FONT_W * s + 2 * pad;
    uint32_t w = (tw + 31) & ~31u;
    if (w > c->bw)
        w = c->bw;
    memset(b, 0, c->size);
    for (size_t i = 0; i < n; i++) {
        const unsigned short *g = OSD_FONT[(unsigned char)text[i] - 32];
        for (uint32_t gy = 0; gy < OSD_FONT_H; gy++)
            for (uint32_t gx = 0; gx < OSD_FONT_W; gx++)
                if (g[gy] >> (OSD_FONT_W - 1 - gx) & 1)
                    for (uint32_t dy = 0; dy < s; dy++)
                        for (uint32_t dx = 0; dx < s; dx++)
                            setpx(b, c->stride, pad + ((uint32_t)i * OSD_FONT_W + gx) * s + dx, pad + gy * s + dy, 1);
    }
    for (uint32_t y = 0; y < c->bh; y++)   /* outline: background next to text (8 neighbours, s pixels thick) */
        for (uint32_t x = 0; x < w; x++) {
            if (getpx(b, c->stride, x, y))
                continue;
            int near = 0;
            for (int dy = -(int)s; dy <= (int)s && !near; dy++)
                for (int dx = -(int)s; dx <= (int)s && !near; dx++) {
                    int xx = (int)x + dx, yy = (int)y + dy;
                    near = xx >= 0 && yy >= 0 && (uint32_t)xx < w && (uint32_t)yy < c->bh && getpx(b, c->stride, (uint32_t)xx, (uint32_t)yy) == 1;
                }
            if (near)
                setpx(b, c->stride, x, y, 2);
        }
    return w;
}

static void place(int ch, uint32_t w, uint32_t h, uint32_t *x, uint32_t *y)
{
    uint32_t m = CH[ch].margin;
    *x = pos[1] == 'r' ? ((CH[ch].w - m - w) & ~15u) : m;
    *y = pos[0] == 'b' ? ((CH[ch].h - m - h) & ~3u) : m;
}

static void fail(const char *what)
{
    char e[160];
    snprintf(e, sizeof e, "%s: %s", what, strerror(errno));
    failures++;
    if (strcmp(e, last_err)) {
        fprintf(stderr, "parapet-osd: %s\n", e);
        snprintf(last_err, sizeof last_err, "%s", e);
    }
}

static int layer_set(int ch, int enable, uint32_t phys, uint32_t w, uint32_t h, uint32_t stride)
{
    uint32_t x, y, cfg[19];
    place(ch, w, h, &x, &y);
    memset(cfg, 0, sizeof cfg);
    cfg[0] = (uint32_t)ch, cfg[1] = LAYER[ch], cfg[2] = (uint32_t)enable, cfg[3] = 2, cfg[4] = phys;
    cfg[8] = 0xff, cfg[9] = 2, cfg[13] = w, cfg[14] = h, cfg[15] = x, cfg[16] = y, cfg[17] = stride;
    if (testdir) {
        char p[512];
        snprintf(p, sizeof p, "%s/ch%d.cfg", testdir, ch);
        FILE *f = fopen(p, "w");
        if (!f) return -1;
        fprintf(f, "enable=%d layer=%u w=%u h=%u x=%u y=%u stride=%u buf=%d\n", enable, LAYER[ch], w, h, x, y, stride, C[ch].cur);
        fclose(f);
        return 0;
    }
    if (ioctl(fisp, GOSD_CHN_SET, cfg)) {
        fail(enable ? "layer" : "layer off");
        return -1;
    }
    return 0;
}

static int palette(void)
{
    if (testdir)
        return 0;
    for (int ch = 0; ch < NCH; ch++) {
        if (!C[ch].on)
            continue;
        uint32_t pal[131];
        memset(pal, 0, sizeof pal);
        pal[1] = LAYER[ch];
        pal[3] = 0x00000000, pal[4] = 0xffffffff, pal[5] = 0xff000000, pal[6] = 0x80000000;
        if (ioctl(fisp, GOSD_COLOR, pal)) {
            fail("palette");
            return -1;
        }
    }
    return 0;
}

static int alloc_buf(int ch, int i)
{
    struct chan *c = &C[ch];
    if (testdir) {
        c->buf[i] = calloc(1, c->size);
        c->phys[i] = 0x10000000u + (uint32_t)(ch * 2 + i) * 0x100000u;
        return c->buf[i] ? 0 : -1;
    }
    uint32_t vw[20];
    memset(vw, 0, sizeof vw);
    vw[2] = 8, vw[3] = (c->size + 0xfff) & ~0xfffu;
    snprintf((char *)vw + 28, 16, "osd-ch%d-%c", ch, 'a' + i);
    if (ioctl(fvmm, VMM_ALLOC, vw)) {
        fail("vmm alloc");
        return -1;
    }
    vw[6] = 0x103;
    if (ioctl(fvmm, VMM_MAP, vw) || !vw[5]) {
        fail("vmm map");
        return -1;
    }
    c->buf[i] = (uint8_t *)(uintptr_t)vw[5], c->phys[i] = vw[0];
    return 0;
}

static void write_status(const char *state, const char *text)
{
    if (!status[0])
        return;
    char tmp[512];
    snprintf(tmp, sizeof tmp, "%s.new", status);
    FILE *f = fopen(tmp, "w");
    if (!f)
        return;
    fprintf(f, "STATE=%s\nCHANNELS=%s%s\nPOSITION=%s\nTEXT=%s\nUPDATES=%lu\nFAILURES=%lu\nERROR=%s\n", state,
            C[0].on ? "ch0" : "", C[1].on ? (C[0].on ? ",ch1" : "ch1") : "", pos, text, updates, failures, last_err);
    fclose(f);
    rename(tmp, status);
}

static void dump_pgm(int ch, const uint8_t *b, uint32_t w)
{
    char p[512];
    snprintf(p, sizeof p, "%s/ch%d.pgm.new", testdir, ch);
    FILE *f = fopen(p, "wb");
    if (!f)
        return;
    fprintf(f, "P5\n%u %u\n255\n", w, C[ch].bh);
    for (uint32_t y = 0; y < C[ch].bh; y++)
        for (uint32_t x = 0; x < w; x++)
            fputc((int)getpx(b, C[ch].stride, x, y) * 80, f);
    fclose(f);
    char q[512];
    snprintf(q, sizeof q, "%s/ch%d.pgm", testdir, ch);
    rename(p, q);
}

int main(int argc, char **argv)
{
    const char *chans = "0";
    for (int i = 1; i < argc; i += 2) {
        const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : 0;
        if (!v || a[0] != '-' || !a[1] || a[2]) {
            fprintf(stderr, "usage: parapet-osd [-f STRFTIME] [-n NAME] [-c 0|01] [-p tl|tr|bl|br] [-z TZFILE] [-s STATUS] [-T TESTDIR]\n");
            return 2;
        }
        switch (a[1]) {
        case 'f': fmt = v; break;
        case 'n': name = v; break;
        case 'c': chans = v; break;
        case 'p': pos = v; break;
        case 'z': tzfile = v; break;
        case 's': status = v; break;
        case 'T': testdir = v; break;
        default: fprintf(stderr, "parapet-osd: unknown option %s\n", a); return 2;
        }
    }
    if (strlen(pos) != 2 || !strchr("tb", pos[0]) || !strchr("lr", pos[1]) || (strcmp(chans, "0") && strcmp(chans, "01"))) {
        fprintf(stderr, "parapet-osd: bad -p or -c\n");
        return 2;
    }
    if (!fmt[0] && !name[0]) {
        fprintf(stderr, "parapet-osd: nothing to show\n");
        return 2;
    }
    if (getenv("OSD_FAKE_TIME")) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        fake_t0 = atof(getenv("OSD_FAKE_TIME")), real_t0 = ts.tv_sec + ts.tv_nsec / 1e9;
    }
    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);
    signal(SIGHUP, on_signal);
    signal(SIGPIPE, SIG_IGN);
    for (int ch = 0; ch < NCH; ch++) {
        struct chan *c = &C[ch];
        c->on = ch == 0 || chans[1] == '1';
        c->bw = (MAX_CHARS * OSD_FONT_W * CH[ch].scale + 4 * CH[ch].scale + 31) & ~31u;
        c->bh = (OSD_FONT_H * CH[ch].scale + 4 * CH[ch].scale + 3) & ~3u;
        c->stride = c->bw / 4, c->size = c->stride * c->bh;
    }
    char text[MAX_CHARS + 1] = "", shown[MAX_CHARS + 1] = "";
    int ready = 0;
    uint32_t shown_w[NCH] = {0, 0};
    time_t last_apply = 0;
    write_status("starting", "");
    while (!stop) {
        if (!ready) {   /* devices and buffers; the VPU may not be up yet at boot: retry */
            if (!testdir && fisp < 0) {
                fisp = open("/dev/isp", O_RDWR | O_CLOEXEC);
                fvmm = open("/dev/vmm_userdev", O_RDWR | O_CLOEXEC);
                if (fisp < 0 || fvmm < 0)
                    fail("open");
            }
            ready = testdir || (fisp >= 0 && fvmm >= 0);
            for (int ch = 0; ch < NCH && ready; ch++)
                for (int i = 0; i < 2 && ready; i++)
                    if (C[ch].on && !C[ch].buf[i] && alloc_buf(ch, i))
                        ready = 0;
            if (!ready) {
                write_status("waiting", "");
                for (int i = 0; i < 50 && !stop; i++)
                    usleep(100000);
                continue;
            }
            fprintf(stderr, "parapet-osd: on (%s%s, %s)\n", C[0].on ? "ch0" : "", C[1].on ? " ch1" : "", pos);
        }
        load_tz();
        time_t t = now_s();
        size_t n = make_text(text, sizeof text, t);
        if (strcmp(text, shown) || t - last_apply >= 10) {   /* new text, or a periodic re-send */
            int ok = palette() == 0;
            for (int ch = 0; ch < NCH; ch++) {
                struct chan *c = &C[ch];
                if (!c->on)
                    continue;
                int nb = strcmp(text, shown) ? !c->cur : c->cur;
                uint32_t w = nb != c->cur || !shown_w[ch] ? draw(c, ch, c->buf[nb], text, n) : shown_w[ch];
                if (layer_set(ch, 1, c->phys[nb], w, c->bh, c->stride) == 0) {
                    c->cur = nb, shown_w[ch] = w;
                    if (testdir) {
                        dump_pgm(ch, c->buf[nb], w);
                        layer_set(ch, 1, c->phys[nb], w, c->bh, c->stride);   /* cfg with the new buffer index */
                    }
                } else
                    ok = 0;
            }
            if (ok) {
                if (strcmp(text, shown))
                    updates++;
                snprintf(shown, sizeof shown, "%s", text);
                last_apply = t;
                if (last_err[0]) {
                    fprintf(stderr, "parapet-osd: recovered\n");
                    last_err[0] = 0;
                }
            }
            write_status(ok ? "on" : "error", text);
        }
        struct timespec ts;   /* wake just after the next second */
        clock_gettime(CLOCK_REALTIME, &ts);
        long ns = 1000000000L - ts.tv_nsec + 20000000L;
        struct timespec d = {ns / 1000000000L, ns % 1000000000L};
        nanosleep(&d, 0);
    }
    for (int ch = 0; ch < NCH; ch++)   /* layers off before their buffers go */
        if (C[ch].on && shown_w[ch])
            layer_set(ch, 0, C[ch].phys[C[ch].cur], shown_w[ch], C[ch].bh, C[ch].stride);
    if (!testdir)
        usleep(150000);   /* a couple of frames */
    if (fisp >= 0)
        close(fisp);
    if (fvmm >= 0)
        close(fvmm);   /* frees the buffers */
    write_status("off", "");
    fprintf(stderr, "parapet-osd: off\n");
    return 0;
}
