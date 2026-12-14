/*
 * parapet-streamd: the camera's stream server.
 *
 *   parapet-streamd [-r RTSP_PORT] [-w RAW_PORT ALLOW_IP] [-a AUTHFILE] [-s STATUSFILE] [-l LIVESOCKET]
 *                    [-f FAKE_CH0.h264] [-F FAKE_CH1.h264]
 *
 * One encoder child, two hardware channels (ch0 2304x1296, ch1 640x360), many clients. Because media_process.ko and
 * enc.ko share one kernel H.264 stream FIFO across channels (descriptor word d[3] holds the channel ID), a single
 * child process owns both ch0 and ch1, demuxes frames by d[3], and writes channel-tagged DFR2 records to a pipe.
 * This process fans each channel's frames out to its clients, with no second encoder read and no transcoding. The
 * child is restarted if it dies; clients stay connected.
 *
 * RTSP (default port 554), like any IP camera: `rtsp://parapet:PASSWORD@CAMERA/ch0` (also `/`) for the main stream
 * (2304x1296 @ 15 fps) and `rtsp://parapet:PASSWORD@CAMERA/ch1` for the substream (640x360 @ 15 fps). RTSP 1.0 over TCP:
 * OPTIONS, DESCRIBE (per-channel SDP with SPS/PPS), SETUP (RTP interleaved on the RTSP connection; a UDP request gets
 * 461 so clients such as ffmpeg retry over TCP), PLAY, PAUSE, TEARDOWN, GET/SET_PARAMETER (keep-alive). H.264 RTP
 * per RFC 6184 (single NAL units and FU-A). Digest authentication (RFC 2617, dedicated stream account; Basic is
 * refused so the password never crosses the network in clear): AUTHFILE line RTSP_HA1=MD5(user:realm:password),
 * written by parapet-setupd / the dashboard and re-read when it changes. Missing or invalid credentials: every RTSP
 * request is refused (401). A failed answer closes the connection after the 401. The initial Digest challenge
 * stays open for a reply. Twenty failed logins in a minute lock RTSP logins for a minute.
 *
 * Raw feed (-w, transition only): Annex-B H.264 (ch0) on RAW_PORT to ALLOW_IP only.
 *
 * New clients start with their channel's current group of pictures (cached from the last keyframe), so playback starts
 * at once. A client that falls behind (Wi-Fi) skips to the next keyframe once 512 KiB are queued and is dropped at
 * 2 MiB: it never stalls the encoder or other clients (on the same or other channel). The starting GOP is queued at
 * once on purpose, so until the client's queue first drains below 512 KiB both limits are raised by that burst.
 *
 * STATUSFILE (rewritten every 5 s): per-channel fps, kbit/s, clients, encoder state, for the dashboard. Log lines on
 * stderr; passwords and Digest answers are never logged.
 * -c STREAMCONF: CH0_KBPS/CH1_KBPS, CH0_GOP/CH1_GOP, CH0_RC/CH1_RC (avbr|cbr|vbr), CH1_FPS (1..15),
 * optional CHn_QP_MIN/CHn_QP_MAX (10..51; default auto-scaled from KBPS like stock's 5 video levels).
 * from /rom/parapet/stream.conf, applied when the encoder child starts; out-of-range values keep the default.
 * STREAMD_FPS_MODE=enc switches CH1_FPS from VPU frame control (0xc0086978, default) to enc.ko user drop (0xc034540f).
 * -n: print the settings and exit.
 * -p PIDFILE: written (atomically) once the ports are held, so a streamd that lost the port to another never names
 * itself there; the launchers (setup.sh, webd-hook.sh stream-restart) rely on it instead of writing $!.
 * -f FAKE_CH0.h264 [-F FAKE_CH1.h264] (tests): play Annex-B file(s) in a loop at 15 fps instead of the hardware encoder.
 *
 * JPEG snapshots: the dashboard hands an authenticated GET /ch0.jpg or /ch1.jpg connection over LIVESOCKET with
 * "jpeg chN IP"; the hardware JPEG encoder encodes the next frame of that channel (2304x1296 or 640x360) and the
 * reply is the JPEG. -j FAKE_CH0.jpg [-J FAKE_CH1.jpg] (tests): serve these files instead.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "pwfile.h"
#include "fmp4.h"

static char auth_user[33];
#define NCHAN 2
#define MAX_SNAP 3               /* JPEG snapshot requests waiting or being written */
/* One extra slot can only serve a local OPTIONS health check at capacity. */
#define MAX_CLIENTS (MAX_RTSP + MAX_RAW + MAX_LIVE + MAX_SNAP + 1)
#define AUTH_TIMEOUT 5.0
#define MAX_RTSP 8
#define MAX_RAW 2
#define MAX_LIVE 2              /* dashboard live views (fMP4 over the browser's HTTP connection, ch0) */
#define RTP_MAX 1400            /* RTP payload per packet */
static size_t BACKLOG_SKIP = 512 * 1024;   /* STREAMD_BACKLOG_SKIP overrides (tests) */
#define BACKLOG_DROP (4 * BACKLOG_SKIP)
#define GOP_MAX_CH0 (4 * 1024 * 1024) /* cache cap: ch0 GOP is ~0.8 MB at the default 1200 kbit/s, 60 frames */
#define GOP_MAX_CH1 (2 * 1024 * 1024) /* cache cap: ch1 GOP is ~0.2 MB at 500 kbit/s; the limits stay under both */
#define REC_MAGIC 0x32524644u   /* "DFR2" */
#define REC_HDR 20              /* u32 magic, u32 ch, u32 nals, u64 pts */

static volatile sig_atomic_t stop_req;
static void on_stop(int sig) { (void)sig; stop_req = 1; }
static double now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

/* ------------------------------------------------------------------ frame records (child -> parent pipe)
 * u32 magic ("DFR2"), u32 ch (0|1), u32 nals, u64 pts (microseconds), then per NAL: u32 len, the NAL with start code. */
static int write_all(int fd, const void *p, size_t n)
{
    const uint8_t *b = p;
    while (n) {
        ssize_t w = write(fd, b, n);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return -1;
        b += w, n -= (size_t)w;
    }
    return 0;
}
static void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static uint32_t get32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }

static int put_frame(uint32_t ch, const uint8_t *const *nal, const uint32_t *len, uint32_t n, uint64_t pts)
{
    uint8_t h[REC_HDR];
    put32(h, REC_MAGIC), put32(h + 4, ch), put32(h + 8, n), memcpy(h + 12, &pts, 8);
    if (write_all(1, h, REC_HDR))
        return -1;
    for (uint32_t i = 0; i < n; i++) {
        put32(h, len[i]);
        if (write_all(1, h, 4) || write_all(1, nal[i], len[i]))
            return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------ encoder child (venc-tap's sequence) */
#define VMM_ALLOC 0xc0506d0au
#define VMM_MAP 0xc0506d14u
#define ENC_BUFSIZE 0xc0145402u
#define ENC_SETBUF 0xc01c5403u
#define ENC_ATTR 0xc0785405u
#define ENC_RC 0xc06c540cu
#define ENC_RC_DROP 0xc034540fu
#define ENC_START 0xc0045407u
#define ENC_STOP 0xc0045408u
#define ENC_RELEASE 0xc004540au
#define ENC_UNINIT 0xc0105404u
#define VPU_SET_FRM_CTRL 0xc0086978u
#define VPU_GET_FRM_CTRL 0xc0086979u
#define MP_BIND 0xc0104d00u
#define MP_UNBIND 0xc0084d02u
#define MP_QUERY 0xc1a04d06u
#include "encoder.h"
static const struct {
    uint32_t w, h;
    const char *name;
} CH_CFG[NCHAN] = {
    {2304, 1296, "tap-ch-0"},   /* main stream: 2304x1296 @ 15 fps (default 1228800 bit/s, enc_cfg) */
    {640,  360,  "tap-ch-1"},   /* substream:   640x360  @ 15 fps (default 512000 bit/s) */
};
/* per-channel encoder settings from stream.conf (-c). kbps are the driver's 1024-bit units (1200 -> 1228800 bit/s,
 * the stock value); rate control modes are enc.ko's numbers (its proc names them: 0 VBR, 1 CBR, 4 AVBR). The limits keep
 * a whole GOP (kbps x GOP / 15 fps) well inside the cache caps above and the bitrate inside what 2.4 GHz Wi-Fi carries
 * for a few cameras; the driver's own range is 16 kbit/s to 600 Mbit/s and GOP 1..65535. */
static const struct {
    const char *name;
    uint32_t val;
} RC_MODES[] = {{"avbr", 4}, {"cbr", 1}, {"vbr", 0}};
static const struct {
    uint32_t kbps_def, kbps_min, kbps_max;
} KBPS_LIM[NCHAN] = {{1200, 256, 3000}, {500, 64, 1000}};
#define GOP_DEF 60
#define GOP_MIN 15
#define GOP_MAX 120
#define FPS_DEF 15u
#define FPS_MIN 1u
#define FPS_MAX 15u
#define QP_MIN_LIM 10u
#define QP_MAX_LIM 51u
#define QP_INIT_DEF 35u
static struct {
    uint32_t kbps, gop, rc, fps;
    uint32_t qp_min, qp_max;   /* 0 = auto-scaled from kbps */
} enc_cfg[NCHAN] = {{1200, GOP_DEF, 4, FPS_DEF, 0, 0}, {500, GOP_DEF, 4, FPS_DEF, 0, 0}};

/* Scale I/P QP bounds with target bitrate matching stock's five video levels for ch0
 * (768: 32..51, 896: 30..50, 1024: 28..49, 1200: 26..48, 1600: 24..46) and extrapolating to 22..44
 * at >= 2200 kbit/s so high targets are not pinned to the QP-26 floor. ch1 uses matching tiers around
 * its 500 kbit/s default (26..48). Explicit CHn_QP_MIN/CHn_QP_MAX overrides in stream.conf take precedence. */
static void qp_for_kbps(unsigned ch, uint32_t kbps, uint32_t *qmin, uint32_t *qmax)
{
    static const struct { uint32_t max_kbps, qmin, qmax; } T0[] = {
        {768, 32, 51}, {896, 30, 50}, {1024, 28, 49}, {1399, 26, 48}, {2199, 24, 46}, {0xffffffffu, 22, 44},
    };
    static const struct { uint32_t max_kbps, qmin, qmax; } T1[] = {
        {128, 32, 51}, {256, 30, 50}, {384, 28, 49}, {600, 26, 48}, {800, 24, 46}, {0xffffffffu, 22, 44},
    };
    const size_t n = ch == 0 ? sizeof T0 / sizeof T0[0] : sizeof T1 / sizeof T1[0];
    for (size_t i = 0; i < n; i++) {
        uint32_t lim = ch == 0 ? T0[i].max_kbps : T1[i].max_kbps;
        if (kbps <= lim) {
            *qmin = ch == 0 ? T0[i].qmin : T1[i].qmin;
            *qmax = ch == 0 ? T0[i].qmax : T1[i].qmax;
            return;
        }
    }
    *qmin = 26, *qmax = 48;
}

static void effective_qp(unsigned ch, uint32_t *qmin, uint32_t *qmax, uint32_t *qinit)
{
    uint32_t amin, amax;
    qp_for_kbps(ch, enc_cfg[ch].kbps, &amin, &amax);
    uint32_t lo = enc_cfg[ch].qp_min ? enc_cfg[ch].qp_min : amin;
    uint32_t hi = enc_cfg[ch].qp_max ? enc_cfg[ch].qp_max : amax;
    if (lo > hi)
        lo = amin, hi = amax;
    uint32_t init = QP_INIT_DEF;
    if (init < lo) init = lo;
    if (init > hi) init = hi;
    *qmin = lo, *qmax = hi, *qinit = init;
}

static int fps_mode_enc(void)
{
    const char *m = getenv("STREAMD_FPS_MODE");
    return m && !strcmp(m, "enc");
}

static const char *rc_name(uint32_t v)
{
    for (size_t i = 0; i < sizeof RC_MODES / sizeof RC_MODES[0]; i++)
        if (RC_MODES[i].val == v)
            return RC_MODES[i].name;
    return "?";
}

static int parse_uint(const char *v, uint32_t lo, uint32_t hi, uint32_t *out)
{
    char *e;
    if (*v < '0' || *v > '9' || strlen(v) > 6)
        return -1;
    unsigned long n = strtoul(v, &e, 10);
    if (*e || n < lo || n > hi)
        return -1;
    *out = (uint32_t)n;
    return 0;
}

/* KEY=VALUE lines (stream.conf is also sourced by setup.sh: FLAGS=, CLIENT=). Unknown keys belong to others and are
 * skipped; a bad value of ours keeps the default and is logged (by key and value: nothing secret lives here). */
static void load_enc_cfg(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return;
    char line[256];
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = 0;
        unsigned ch;
        char key[16];
        if (strncmp(line, "CH", 2) || (line[2] != '0' && line[2] != '1') || line[3] != '_')
            continue;
        ch = (unsigned)(line[2] - '0');
        char *eq = strchr(line, '=');
        if (!eq || eq - (line + 4) >= (long)sizeof key)
            continue;
        memcpy(key, line + 4, (size_t)(eq - (line + 4)));
        key[eq - (line + 4)] = 0;
        const char *v = eq + 1;
        int bad = 0;
        if (!strcmp(key, "KBPS"))
            bad = parse_uint(v, KBPS_LIM[ch].kbps_min, KBPS_LIM[ch].kbps_max, &enc_cfg[ch].kbps);
        else if (!strcmp(key, "GOP"))
            bad = parse_uint(v, GOP_MIN, GOP_MAX, &enc_cfg[ch].gop);
        else if (!strcmp(key, "RC")) {
            bad = -1;
            for (size_t i = 0; i < sizeof RC_MODES / sizeof RC_MODES[0]; i++)
                if (!strcmp(v, RC_MODES[i].name))
                    enc_cfg[ch].rc = RC_MODES[i].val, bad = 0;
        } else if (ch == 1 && !strcmp(key, "FPS"))
            bad = parse_uint(v, FPS_MIN, FPS_MAX, &enc_cfg[ch].fps);
        else if (!strcmp(key, "QP_MIN"))
            bad = parse_uint(v, QP_MIN_LIM, QP_MAX_LIM, &enc_cfg[ch].qp_min);
        else if (!strcmp(key, "QP_MAX"))
            bad = parse_uint(v, QP_MIN_LIM, QP_MAX_LIM, &enc_cfg[ch].qp_max);
        else
            continue;
        if (bad)
            fprintf(stderr, "streamd: %s: CH%u_%s=%.16s is not valid (KBPS %u..%u, GOP %u..%u, RC avbr|cbr|vbr, CH1_FPS %u..%u, QP %u..%u): default kept\n",
                    path, ch, key, v, KBPS_LIM[ch].kbps_min, KBPS_LIM[ch].kbps_max, GOP_MIN, GOP_MAX, FPS_MIN, FPS_MAX, QP_MIN_LIM, QP_MAX_LIM);
    }
    fclose(f);
    for (unsigned ch = 0; ch < NCHAN; ch++) {
        uint32_t amin, amax;
        qp_for_kbps(ch, enc_cfg[ch].kbps, &amin, &amax);
        uint32_t lo = enc_cfg[ch].qp_min ? enc_cfg[ch].qp_min : amin;
        uint32_t hi = enc_cfg[ch].qp_max ? enc_cfg[ch].qp_max : amax;
        if (lo > hi) {
            fprintf(stderr, "streamd: %s: CH%u_QP_MIN=%u > CH%u_QP_MAX=%u is not valid: auto QP kept\n",
                    path, ch, lo, ch, hi);
            enc_cfg[ch].qp_min = 0, enc_cfg[ch].qp_max = 0;
        }
    }
}
static int fenc = -1, fmp = -1, fmem = -1;
static int inited[NCHAN], started[NCHAN], bound[NCHAN];
static int enc_vmm_fd = -1;
static struct {
    uint32_t phys, uva, size;
} enc_buf[NCHAN];

static void unhex(const char *h, uint8_t *o, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        sscanf(h + 2 * i, "%2x", &v);
        o[i] = (uint8_t)v;
    }
}
static int xio(int fd, unsigned long req, void *arg, const char *what)
{
    int r = ioctl(fd, req, arg);
    fprintf(stderr, "streamd: encoder %s -> %d\n", what, r);
    return r;
}

/* unbind -> stop -> uninit every H.264 channel unconditionally, ignoring errors.
 * /dev/enc and /dev/media_process state is global (not per open file) and only tears down on the last close,
 * which never happens while parapet-replay holds them open. Any process can run this to reclaim channels
 * left behind by a killed child or a previous streamd. */
static void enc_force_cleanup(int fd_mp, int fd_enc, const char *why)
{
    int own_mp = fd_mp < 0, own_enc = fd_enc < 0;
    if (own_mp)
        fd_mp = open("/dev/media_process", O_RDONLY | O_CLOEXEC);
    if (own_enc)
        fd_enc = open("/dev/enc", O_RDONLY | O_CLOEXEC);
    for (int ch = NCHAN - 1; ch >= 0; ch--) {
        if (fd_mp >= 0) {
            uint32_t a[2] = {4, (uint32_t)ch};
            if (!ioctl(fd_mp, MP_UNBIND, a))
                fprintf(stderr, "streamd: encoder %s unbind ch%d -> 0\n", why, ch);
        }
        if (fd_enc >= 0) {
            uint32_t s[1] = {(uint32_t)ch};
            if (!ioctl(fd_enc, ENC_STOP, s))
                fprintf(stderr, "streamd: encoder %s stop ch%d -> 0\n", why, ch);
            uint32_t u[4] = {(uint32_t)ch, 0, 0, 0};
            if (!ioctl(fd_enc, ENC_UNINIT, u))
                fprintf(stderr, "streamd: encoder %s uninit ch%d -> 0\n", why, ch);
        }
    }
    if (own_mp && fd_mp >= 0)
        close(fd_mp);
    if (own_enc && fd_enc >= 0)
        close(fd_enc);
}

static void enc_bufs_free(void)
{
    for (int ch = 0; ch < NCHAN; ch++) {
        if (enc_buf[ch].uva && enc_buf[ch].size) {
            size_t mlen = (enc_buf[ch].size + 0xfffu) & ~0xfffu;
            munmap((void *)(uintptr_t)enc_buf[ch].uva, mlen);
        }
        enc_buf[ch].phys = enc_buf[ch].uva = enc_buf[ch].size = 0;
    }
    if (enc_vmm_fd >= 0) {
        close(enc_vmm_fd);
        enc_vmm_fd = -1;
    }
}

/* Allocate and map both H.264 stream buffers on a parent-owned /dev/vmm_userdev handle so that an unclean
 * child exit (SIGKILL, crash, OOM) cannot free MMZ memory while enc.ko is still writing to it. */
static int enc_bufs_alloc(void)
{
    if (enc_vmm_fd >= 0)
        return 0;
    enc_force_cleanup(-1, -1, "pre-clean");
    int fv = open("/dev/vmm_userdev", O_RDWR | O_CLOEXEC);
    int fe = open("/dev/enc", O_RDONLY | O_CLOEXEC);
    if (fv < 0 || fe < 0) {
        fprintf(stderr, "streamd: encoder devices missing\n");
        if (fv >= 0)
            close(fv);
        if (fe >= 0)
            close(fe);
        return -1;
    }
    enc_vmm_fd = fv;
    for (uint32_t ch = 0; ch < NCHAN; ch++) {
        uint32_t w = CH_CFG[ch].w, h = CH_CFG[ch].h;
        char tag[32];
        uint32_t q[5] = {ch, 1, w, h, 0};
        snprintf(tag, sizeof tag, "bufsize ch%u", ch);
        if (xio(fe, ENC_BUFSIZE, q, tag) || !q[1] || q[1] > 0x800000)
            goto fail;
        uint32_t size = q[1];
        uint32_t vw[20];   /* 80-byte vmm request, as words: name "tap-ch-N" at byte 28 */
        memset(vw, 0, sizeof vw);
        vw[2] = 8, vw[3] = size;
        memcpy((uint8_t *)vw + 28, CH_CFG[ch].name, strlen(CH_CFG[ch].name));
        snprintf(tag, sizeof tag, "vmm-alloc ch%u", ch);
        if (xio(enc_vmm_fd, VMM_ALLOC, vw, tag))
            goto fail;
        vw[6] = 0x103;
        snprintf(tag, sizeof tag, "vmm-map ch%u", ch);
        if (xio(enc_vmm_fd, VMM_MAP, vw, tag))
            goto fail;
        enc_buf[ch].phys = vw[0];
        enc_buf[ch].uva = vw[5];
        enc_buf[ch].size = size;
    }
    close(fe);
    return 0;
fail:
    close(fe);
    enc_bufs_free();
    return -1;
}

static void enc_cleanup(void)
{
    for (int ch = NCHAN - 1; ch >= 0; ch--) {
        uint32_t a[4];
        char tag[32];
        if (bound[ch]) {
            a[0] = 4, a[1] = (uint32_t)ch;
            snprintf(tag, sizeof tag, "unbind ch%d", ch);
            xio(fmp, MP_UNBIND, a, tag);
            bound[ch] = 0;
        }
        if (started[ch]) {
            a[0] = (uint32_t)ch;
            snprintf(tag, sizeof tag, "stop ch%d", ch);
            xio(fenc, ENC_STOP, a, tag);
            started[ch] = 0;
        }
        if (inited[ch]) {
            uint32_t u[4] = {(uint32_t)ch, 0, 0, 0};
            snprintf(tag, sizeof tag, "uninit ch%d", ch);
            xio(fenc, ENC_UNINIT, u, tag);
            inited[ch] = 0;
        }
    }
}

/* VPU per-channel output frame rate via /dev/isp 0xc0086978 (vpu_set_frm_ctrl_cfg).
 * Once set, isp.ko keeps its frame-control timer armed until reboot, so when fps == FPS_DEF (15)
 * we only issue the set ioctl if vpu_get_frm_ctrl_cfg (0xc0086979) shows it was previously enabled
 * at a different rate (e.g. restoring 15 fps after a lower setting without rebooting). */
static int vpu_apply_fps(uint32_t ch, uint32_t fps)
{
    int fisp = open("/dev/isp", O_RDONLY | O_CLOEXEC);
    if (fisp < 0) {
        if (fps < FPS_DEF)
            fprintf(stderr, "streamd: encoder vpu-fps ch%u: /dev/isp open failed: %s\n", ch, strerror(errno));
        return fps < FPS_DEF ? -1 : 0;
    }
    uint32_t want = fps | (1u << 16);
    uint32_t cur[2] = {ch, 0};
    int have = ioctl(fisp, VPU_GET_FRM_CTRL, cur) == 0;
    int r = 0;
    if (fps < FPS_DEF || (have && cur[1] != 0 && cur[1] != want)) {
        uint32_t set[2] = {ch, want};
        char tag[32];
        snprintf(tag, sizeof tag, "vpu-fps ch%u=%u", ch, fps);
        r = xio(fisp, VPU_SET_FRM_CTRL, set, tag);
    }
    close(fisp);
    return r;
}

static int enc_open_ch(uint32_t ch)
{
    uint32_t w = CH_CFG[ch].w, h = CH_CFG[ch].h, bps = enc_cfg[ch].kbps * 1024u;
    uint32_t rc_fps = FPS_DEF;
    int enc_drop = 0;
    char tag[32];
    uint32_t sb[7] = {ch, enc_buf[ch].phys, enc_buf[ch].uva, enc_buf[ch].size, w, h, 0};
    snprintf(tag, sizeof tag, "setbuf ch%u", ch);
    if (xio(fenc, ENC_SETBUF, sb, tag))
        return 6;
    inited[ch] = 1;
    if (ch == 1) {
        if (fps_mode_enc()) {
            vpu_apply_fps(ch, FPS_DEF);   /* ensure VPU is back at 15/1 if previously throttled */
            enc_drop = enc_cfg[ch].fps < FPS_DEF;
        } else if (!vpu_apply_fps(ch, enc_cfg[ch].fps)) {
            rc_fps = enc_cfg[ch].fps;
        }
    }
    uint8_t attr[120], rc[108];
    unhex(ATTR_HEX, attr, sizeof attr), unhex(RC_HEX, rc, sizeof rc);
    put32(attr + 0, ch);
    put32(attr + 8, w), put32(attr + 12, h);
    put32(attr + 16, w), put32(attr + 20, h);
    put32(attr + 24, enc_cfg[ch].gop);   /* keyframe interval in frames */
    uint32_t qmin, qmax, qinit;
    effective_qp(ch, &qmin, &qmax, &qinit);
    put32(rc + 0, ch);
    put32(rc + 4, enc_cfg[ch].rc);       /* rate control mode */
    put32(rc + 20, qinit);               /* initial QP clamped into [qmin, qmax] */
    put32(rc + 24, qmin);                /* I-frame min QP */
    put32(rc + 28, qmax);                /* I-frame max QP */
    put32(rc + 32, qmin);                /* P-frame min QP */
    put32(rc + 36, qmax);                /* P-frame max QP */
    put32(rc + 48, rc_fps | (1u << 16)); /* RC reference fps count | time<<16 */
    put32(rc + 52, bps);
    snprintf(tag, sizeof tag, "attr ch%u", ch);
    if (xio(fenc, ENC_ATTR, attr, tag))
        return 7;
    snprintf(tag, sizeof tag, "rc ch%u", ch);
    if (xio(fenc, ENC_RC, rc, tag))
        return 7;
    if (enc_drop) {   /* must follow ENC_RC, because hhe_set_rc_cfg -> fh_rc_Init zeroes the drop state */
        uint32_t dr[13];
        memset(dr, 0, sizeof dr);
        dr[0] = ch;
        dr[1] = FPS_DEF | (1u << 16);
        dr[2] = 1;
        dr[3] = enc_cfg[ch].fps | (1u << 16);
        dr[4] = 0;   /* drop frame (not P-skip) */
        snprintf(tag, sizeof tag, "rc-drop ch%u=%u", ch, enc_cfg[ch].fps);
        xio(fenc, ENC_RC_DROP, dr, tag);
    }
    uint32_t c0[1] = {ch};
    snprintf(tag, sizeof tag, "start ch%u", ch);
    if (xio(fenc, ENC_START, c0, tag))
        return 8;
    started[ch] = 1;
    uint32_t bind[4] = {2, ch, 4, ch};
    snprintf(tag, sizeof tag, "bind ch%u", ch);
    if (xio(fmp, MP_BIND, bind, tag))
        return 9;
    bound[ch] = 1;
    return 0;
}

static int enc_run(void)
{
    fenc = open("/dev/enc", O_RDONLY);
    fmp = open("/dev/media_process", O_RDONLY), fmem = open("/dev/mem", O_RDONLY | O_SYNC);
    if (fenc < 0 || fmp < 0 || fmem < 0) {
        fprintf(stderr, "streamd: encoder devices missing\n");
        return 2;
    }
    enc_force_cleanup(fmp, fenc, "pre-clean");
    for (uint32_t ch = 0; ch < NCHAN; ch++) {
        int rc = enc_open_ch(ch);
        if (rc) {
            enc_cleanup();
            return rc;
        }
    }

    int got[NCHAN] = {0, 0}, misses = 0, rcode = 0, bad_ch = 0;
    while (misses < 100 && !stop_req && !rcode) {
        uint32_t d[104];
        memset(d, 0, sizeof d);
        d[0] = 4;
        if (ioctl(fmp, MP_QUERY, d)) { misses++; continue; }
        misses = 0;
        uint32_t ch = d[3], phys = d[6], len = d[8], n = d[4];
        if (ch >= NCHAN) {
            if (bad_ch++ < 5)
                fprintf(stderr, "streamd: unexpected encoder channel %u (dropping)\n", ch);
            uint32_t rel[1] = {0};
            ioctl(fenc, ENC_RELEASE, rel);
            continue;
        }
        if (!phys || !len || len > 0x400000 || n > 20) {
            fprintf(stderr, "streamd: bad ch%u frame descriptor phys=%08x len=%u n=%u\n", ch, phys, len, n);
            uint32_t rel[1] = {ch};
            ioctl(fenc, ENC_RELEASE, rel);
            rcode = 10;
            break;
        }
        uint32_t base = phys & ~0xfffu, off = phys - base, mlen = (off + len + 0xfff) & ~0xfffu;
        uint8_t *m = mmap(0, mlen, PROT_READ, MAP_SHARED, fmem, base);
        if (m == MAP_FAILED) {
            rcode = 11;
        } else {
            const uint8_t *np[20];
            uint32_t nl[20];
            for (uint32_t i = 0; i < n && !rcode; i++) {   /* NAL table {type, phys, uva, len} from word 12 */
                uint32_t nphys = d[12 + 4 * i + 1], nlen = d[12 + 4 * i + 3];
                if (nphys < phys || nphys - phys + nlen > len) rcode = 12;
                np[i] = m + off + (nphys - phys), nl[i] = nlen;
            }
            /* the pts is in microseconds (frames 66666 apart at 15 fps, measurements) */
            if (!rcode && put_frame(ch, np, nl, n, (uint64_t)d[10]))
                rcode = 14;   /* parent gone */
            munmap(m, mlen);
        }
        uint32_t rel[1] = {ch};
        ioctl(fenc, ENC_RELEASE, rel);
        if (got[ch] < 2)
            fprintf(stderr, "streamd: encoder ch%u frame %d type=%u nals=%u len=%u\n", ch, got[ch], d[5], n, len);
        got[ch]++;
    }
    fprintf(stderr, "streamd: encoder stops after ch0=%d ch1=%d frames (misses %d, rc %d%s)\n",
            got[0], got[1], misses, rcode, stop_req ? ", signal" : "");
    enc_cleanup();
    return rcode ? rcode : (misses >= 100 ? 13 : 0);
}

/* -f / -F: Annex-B file(s) in a loop at 15 fps; a picture ends with each slice NAL (types 1 and 5) */
typedef struct { uint8_t *data; size_t len, pos; } fake_src_t;

static int fake_load(fake_src_t *s, const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) { perror("streamd: fake file"); return -1; }
    s->data = malloc(16 << 20);
    if (!s->data) { fclose(f); return -1; }
    s->len = fread(s->data, 1, 16 << 20, f);
    s->pos = 0;
    fclose(f);
    return s->len > 4 ? 0 : -1;
}

static uint32_t fake_next(fake_src_t *s, const uint8_t **np, uint32_t *nl)
{
    uint32_t k = 0;
    for (int wrap = 0; wrap < 2; wrap++) {
        size_t i = s->pos, n = s->len;
        const uint8_t *d = s->data;
        while (i + 3 < n) {
            size_t st = i, j = i + 3;
            while (j + 3 <= n && !(d[j] == 0 && d[j + 1] == 0 && (d[j + 2] == 1 || (d[j + 2] == 0 && j + 3 < n && d[j + 3] == 1))))
                j++;
            if (j + 3 > n)
                j = n;
            size_t sc = d[st + 2] == 1 ? 3 : 4;
            int type = d[st + sc] & 31;
            if (type != 9 && k < 20)
                np[k] = d + st, nl[k++] = (uint32_t)(j - st);
            i = j;
            if (type == 1 || type == 5) {
                s->pos = i + 3 < n ? i : 0;
                return k;
            }
        }
        s->pos = 0;
    }
    return k;
}

static int fake_run(const char *path0, const char *path1)
{
    fake_src_t src[NCHAN];
    memset(src, 0, sizeof src);
    if (fake_load(&src[0], path0))
        return 2;
    if (path1 && fake_load(&src[1], path1))
        return 2;
    const uint8_t *np[20];
    uint32_t nl[20];
    uint64_t pts = 1000000;
    uint32_t ch1_acc = FPS_DEF;
    double t = now();
    while (!stop_req) {
        t += 1.0 / 15;
        double w = t - now();
        if (w > 0) {
            struct timespec ts = {(time_t)w, (long)((w - (time_t)w) * 1e9)};
            nanosleep(&ts, 0);
        }
        uint32_t k0 = fake_next(&src[0], np, nl);
        if (k0 && put_frame(0, np, nl, k0, pts))
            return 0;
        if (src[1].data) {
            if (ch1_acc >= FPS_DEF) {
                ch1_acc -= FPS_DEF;
                uint32_t k1 = fake_next(&src[1], np, nl);
                if (k1 && put_frame(1, np, nl, k1, pts))
                    return 0;
            }
            ch1_acc += enc_cfg[1].fps;
        }
        pts += 66667;
    }
    return 0;
}

/* ------------------------------------------------------------------ byte buffers */
typedef struct { uint8_t *p; size_t off, len, cap; } buf_t;
static size_t bpend(const buf_t *b) { return b->len - b->off; }
static int bput(buf_t *b, const void *d, size_t n)
{
    if (b->off == b->len)
        b->off = b->len = 0;
    if (b->len + n > b->cap && b->off) {
        memmove(b->p, b->p + b->off, b->len - b->off);
        b->len -= b->off, b->off = 0;
    }
    if (b->len + n > b->cap) {
        size_t c = b->cap ? b->cap : 4096;
        while (c < b->len + n)
            c *= 2;
        uint8_t *q = realloc(b->p, c);
        if (!q)
            return -1;
        b->p = q, b->cap = c;
    }
    memcpy(b->p + b->len, d, n);
    b->len += n;
    return 0;
}
static void bfree(buf_t *b) { free(b->p); memset(b, 0, sizeof *b); }

/* ------------------------------------------------------------------ server state */
enum { FREE, RTSP, RAW, LIVE, SNAP, PROBE };
static const char *KIND[] = {"free", "rtsp", "raw", "live", "snap", "probe"};
typedef struct {
    int fd, kind, stream_ch, authed, setup, playing, need_key, closing, skipping;
    size_t burst;   /* bytes of the starting GOP still allowed on top of the backlog limits */
    char ip[INET_ADDRSTRLEN], nonce[33], session[17];
    buf_t in, out;
    uint8_t ch;
    uint16_t seq;
    uint32_t ssrc;
    double since;
    int inited;      /* LIVE: the init segment is sent */
    uint32_t fseq;   /* LIVE: fragment sequence */
    uint64_t t0;     /* LIVE: 90 kHz time of the first frame sent */
    uint64_t dts;    /* LIVE: decode time of the last fragment */
} client;

typedef struct {
    buf_t gop;           /* records since the last keyframe */
    size_t gop_max;
    uint8_t sps[256], pps[64];
    size_t sps_len, pps_len;
    uint32_t last_ts;
    uint64_t prev_pts, frame_dur;
    unsigned long frames_total, bytes_total, f0, b0;
} stream_t;

static client C[MAX_CLIENTS];
static buf_t pipebuf;
static stream_t S[NCHAN];
static char ha1[33], auth_path[256];
static time_t auth_mtime;
static ino_t auth_ino;   /* the dashboard replaces the file (rename): a new inode on every change */
static double fail_t[20];
static int fail_i;
static unsigned long auth_rejections;
static double locked_until;
static double live_max = 600;   /* s: a live view ends (the page reconnects, so the login is checked again) */
static int raw_port, rtsp_port = 554;
static struct in_addr raw_allow;

static void rnd(void *p, size_t n)
{
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0 || read(fd, p, n) != (ssize_t)n) {   /* never expected; still unique enough for ids */
        uint8_t *b = p;
        for (size_t i = 0; i < n; i++)
            b[i] = (uint8_t)(rand() ^ (int)(now() * 1e6));
    }
    if (fd >= 0)
        close(fd);
}
static void rnd_hex(char *out, size_t bytes)
{
    uint8_t b[32];
    rnd(b, bytes);
    for (size_t i = 0; i < bytes; i++)
        sprintf(out + 2 * i, "%02x", b[i]);
}

static void load_auth(int force)
{
    struct stat st;
    if (!auth_path[0])
        return;
    if (stat(auth_path, &st)) {
        if (ha1[0] || force)
            fprintf(stderr, "streamd: no password file: RTSP refuses every login\n");
        ha1[0] = 0, auth_mtime = 0, auth_ino = 0;
        return;
    }
    if (!force && st.st_mtime == auth_mtime && st.st_ino == auth_ino)
        return;
    auth_mtime = st.st_mtime, auth_ino = st.st_ino;
    FILE *f = fopen(auth_path, "r");
    char file[512];
    struct rtsp_credentials r;
    ha1[0] = auth_user[0] = 0;
    if (f) {
        size_t n = fread(file, 1, sizeof file, f);
        if (n < sizeof file && !ferror(f) && !memchr(file, 0, n)) {
            file[n] = 0;
            if (rtsp_credentials_read(file, &r)) {
                strcpy(auth_user, r.user);
                strcpy(ha1, r.ha1);
            }
        }
        fclose(f);
    }
    fprintf(stderr, "streamd: %s\n", ha1[0] ? "stream credentials loaded" :
            "invalid stream credentials: RTSP refuses every login");
}

static void drop(client *c, const char *why)
{
    fprintf(stderr, "streamd: %s client %s closed (%s, %.0fs)\n", KIND[c->kind], c->ip, why,
            now() - c->since);
    close(c->fd);
    bfree(&c->in), bfree(&c->out);
    memset(c, 0, sizeof *c);
    c->fd = -1, c->stream_ch = -1;
}

static int count(int kind)
{
    int n = 0;
    for (int i = 0; i < MAX_CLIENTS; i++)
        n += C[i].kind == kind;
    return n;
}

static int playing_on(int ch)
{
    int n = 0;
    for (int i = 0; i < MAX_CLIENTS; i++)
        n += C[i].kind == RTSP && C[i].playing && !C[i].closing && C[i].stream_ch == ch;
    return n;
}

/* ------------------------------------------------------------------ RTP packetisation (RFC 6184) */
static void nal_body(const uint8_t *p, uint32_t len, const uint8_t **b, uint32_t *bl)
{
    uint32_t sc = len >= 4 && !p[0] && !p[1] && !p[2] && p[3] == 1 ? 4 : (len >= 3 && !p[0] && !p[1] && p[2] == 1 ? 3 : 0);
    *b = p + sc, *bl = len - sc;
}

static void rtp_packet(client *c, int marker, uint32_t ts, const uint8_t *pre, size_t pl, const uint8_t *d, size_t dl)
{
    uint8_t h[16];
    size_t n = 12 + pl + dl;
    h[0] = '$', h[1] = c->ch, h[2] = (uint8_t)(n >> 8), h[3] = (uint8_t)n;
    h[4] = 0x80, h[5] = (uint8_t)(96 | (marker ? 0x80 : 0));
    h[6] = (uint8_t)(c->seq >> 8), h[7] = (uint8_t)c->seq;
    h[8] = (uint8_t)(ts >> 24), h[9] = (uint8_t)(ts >> 16), h[10] = (uint8_t)(ts >> 8), h[11] = (uint8_t)ts;
    h[12] = (uint8_t)(c->ssrc >> 24), h[13] = (uint8_t)(c->ssrc >> 16), h[14] = (uint8_t)(c->ssrc >> 8), h[15] = (uint8_t)c->ssrc;
    c->seq++;
    bput(&c->out, h, 16);
    if (pl)
        bput(&c->out, pre, pl);
    bput(&c->out, d, dl);
}

/* walk a record: returns the record's length, 0 if incomplete, or (size_t)-1 if malformed */
static size_t rec_len(const uint8_t *r, size_t avail)
{
    if (avail < REC_HDR)
        return 0;
    uint32_t ch = get32(r + 4), n = get32(r + 8);
    if (get32(r) != REC_MAGIC || ch >= NCHAN || n > 20)
        return (size_t)-1;
    size_t pos = REC_HDR;
    for (uint32_t i = 0; i < n; i++) {
        if (avail < pos + 4)
            return 0;
        uint32_t l = get32(r + pos);
        if (l > 0x400000)
            return (size_t)-1;
        pos += 4 + l;
        if (avail < pos)
            return 0;
    }
    return pos;
}

static int rec_key(const uint8_t *r)
{
    uint32_t n = get32(r + 8);
    size_t pos = REC_HDR;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t l = get32(r + pos);
        const uint8_t *b;
        uint32_t bl;
        nal_body(r + pos + 4, l, &b, &bl);
        if (bl && (b[0] & 31) == 5)
            return 1;
        pos += 4 + l;
    }
    return 0;
}

static void deliver_live(client *c, const uint8_t *r);
static void deliver(client *c, const uint8_t *r)
{
    if (c->kind == LIVE) {
        deliver_live(c, r);
        return;
    }
    uint32_t n = get32(r + 8);
    uint64_t pts;
    memcpy(&pts, r + 12, 8);
    uint32_t ts = (uint32_t)(pts * 9 / 100);
    int last = -1;
    size_t pos = REC_HDR;
    for (uint32_t i = 0; i < n; i++) {   /* the last NAL that is sent carries the marker */
        uint32_t l = get32(r + pos);
        const uint8_t *b;
        uint32_t bl;
        nal_body(r + pos + 4, l, &b, &bl);
        if (bl && (b[0] & 31) != 9)
            last = (int)i;
        pos += 4 + l;
    }
    pos = REC_HDR;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t l = get32(r + pos);
        const uint8_t *nal = r + pos + 4, *b;
        uint32_t bl;
        pos += 4 + l;
        nal_body(nal, l, &b, &bl);
        if (!bl || (b[0] & 31) == 9)
            continue;
        if (c->kind == RAW) {
            bput(&c->out, nal, l);
            continue;
        }
        int m = (int)i == last;
        if (bl <= RTP_MAX) {
            rtp_packet(c, m, ts, 0, 0, b, bl);
            continue;
        }
        uint8_t fu[2] = {(uint8_t)((b[0] & 0xe0) | 28), (uint8_t)(b[0] & 31)};
        for (uint32_t o = 1; o < bl;) {
            uint32_t k = bl - o > RTP_MAX - 2 ? RTP_MAX - 2 : bl - o;
            uint8_t pre[2] = {fu[0], (uint8_t)(fu[1] | (o == 1 ? 0x80 : 0) | (o + k == bl ? 0x40 : 0))};
            rtp_packet(c, m && o + k == bl, ts, pre, 2, b + o, k);
            o += k;
        }
    }
}

/* a new viewer starts with its channel's cached GOP (from the last keyframe) */
static void start_client(client *c)
{
    c->need_key = 0;
    if (c->stream_ch < 0 || c->stream_ch >= NCHAN) {
        c->need_key = 1;
        return;
    }
    stream_t *s = &S[c->stream_ch];
    size_t before = bpend(&c->out);
    if (!s->gop.len) {
        c->need_key = 1;
        return;
    }
    for (size_t o = 0; o < s->gop.len;) {
        size_t l = rec_len(s->gop.p + o, s->gop.len - o);
        if (!l || l == (size_t)-1)
            break;
        deliver(c, s->gop.p + o);
        o += l;
    }
    c->burst = bpend(&c->out) - before;
}

/* LIVE: the init segment (at the first keyframe), then one fragment per frame: AVCC NALs, no AUD/SPS/PPS */
static void deliver_live(client *c, const uint8_t *r)
{
    stream_t *s = &S[c->stream_ch >= 0 && c->stream_ch < NCHAN ? c->stream_ch : 0];
    int key = rec_key(r);
    if (!c->inited) {
        unsigned w, h;
        if (!key || !s->sps_len || !s->pps_len || sps_size(s->sps, s->sps_len, &w, &h))
            return;
        uint8_t ib[1024];
        mb_t b = {ib, 0, sizeof ib, 0};
        fmp4_init(&b, s->sps, s->sps_len, s->pps, s->pps_len, w, h);
        if (b.bad)
            return;
        bput(&c->out, ib, b.n);
        c->inited = 1;
        uint64_t p0;
        memcpy(&p0, r + 12, 8);
        c->t0 = p0 * 9 / 100;
    }
    uint32_t n = get32(r + 8), size = 0;
    uint64_t pts;
    memcpy(&pts, r + 12, 8);
    size_t pos = REC_HDR;
    for (int pass = 0; pass < 2; pass++) {
        if (pass) {
            uint8_t hb[128];
            mb_t b = {hb, 0, sizeof hb, 0};
            uint64_t t = pts * 9 / 100, d = t > c->t0 ? t - c->t0 : 0;
            if (c->fseq && d <= c->dts) {   /* time went back (an encoder restart): keep the timeline moving */
                d = c->dts + s->frame_dur;
                c->t0 = t - d;
            }
            c->dts = d;
            fmp4_frag(&b, ++c->fseq, d, (uint32_t)s->frame_dur, size, key);
            bput(&c->out, hb, b.n);
            pos = REC_HDR;
        }
        for (uint32_t i = 0; i < n; i++) {
            uint32_t l = get32(r + pos);
            const uint8_t *b;
            uint32_t bl;
            nal_body(r + pos + 4, l, &b, &bl);
            pos += 4 + l;
            int t = bl ? b[0] & 31 : 0;
            if (!bl || t == 9 || t == 7 || t == 8)
                continue;
            if (!pass)
                size += 4 + bl;
            else {
                uint8_t be[4] = {(uint8_t)(bl >> 24), (uint8_t)(bl >> 16), (uint8_t)(bl >> 8), (uint8_t)bl};
                bput(&c->out, be, 4), bput(&c->out, b, bl);
            }
        }
    }
}

static void on_frame(const uint8_t *r, size_t rl)
{
    uint32_t ch = get32(r + 4);
    if (ch >= NCHAN)
        return;
    stream_t *s = &S[ch];
    int key = rec_key(r);
    uint32_t n = get32(r + 8);
    uint64_t pts;
    memcpy(&pts, r + 12, 8);
    s->last_ts = (uint32_t)(pts * 9 / 100);
    if (s->prev_pts && pts > s->prev_pts && (pts - s->prev_pts) * 9 / 100 <= 180000)
        s->frame_dur = (pts - s->prev_pts) * 9 / 100;
    s->prev_pts = pts;
    size_t pos = REC_HDR;
    for (uint32_t i = 0; i < n; i++) {   /* keep the latest SPS / PPS for this channel's SDP */
        uint32_t l = get32(r + pos);
        const uint8_t *b;
        uint32_t bl;
        nal_body(r + pos + 4, l, &b, &bl);
        if (bl && (b[0] & 31) == 7 && bl <= sizeof s->sps)
            memcpy(s->sps, b, bl), s->sps_len = bl;
        if (bl && (b[0] & 31) == 8 && bl <= sizeof s->pps)
            memcpy(s->pps, b, bl), s->pps_len = bl;
        pos += 4 + l;
    }
    s->frames_total++, s->bytes_total += rl;
    if (key)
        s->gop.off = s->gop.len = 0;
    if (key || s->gop.len)   /* before the first keyframe there is nothing worth caching */
        if (s->gop.len + rl <= s->gop_max)
            bput(&s->gop, r, rl);
    for (int i = 0; i < MAX_CLIENTS; i++) {
        client *c = &C[i];
        if (c->kind == FREE || c->kind == SNAP || c->kind == PROBE || c->stream_ch != (int)ch || (c->kind == RTSP && !c->playing) || c->closing)
            continue;
        size_t p = bpend(&c->out);
        if (c->burst && p <= BACKLOG_SKIP)
            c->burst = 0;   /* the starting GOP has drained: normal limits from now on */
        if (p > BACKLOG_DROP + c->burst) {
            drop(c, "too slow");
            continue;
        }
        if (p > BACKLOG_SKIP + c->burst && !c->need_key) {
            c->need_key = 1;
            if (!c->skipping++)
                fprintf(stderr, "streamd: %s ch%u falls behind: skipping to the next keyframe\n", c->ip, ch);
        }
        if (c->need_key) {
            if (!key || p > BACKLOG_SKIP / 8)
                continue;
            c->need_key = 0;
        }
        deliver(c, r);
    }
}

/* ------------------------------------------------------------------ RTSP */
static int hdr(const char *req, const char *name, char *out, size_t cap)
{
    size_t nl = strlen(name);
    for (const char *p = strstr(req, "\r\n"); p && p[2]; p = strstr(p + 2, "\r\n")) {
        const char *l = p + 2;
        if (!strncasecmp(l, name, nl) && l[nl] == ':') {
            l += nl + 1;
            while (*l == ' ' || *l == '\t')
                l++;
            size_t k = strcspn(l, "\r\n");
            if (k >= cap)
                k = cap - 1;
            memcpy(out, l, k), out[k] = 0;
            return 1;
        }
    }
    out[0] = 0;
    return 0;
}

/* Digest parameter `name` from an Authorization value (quoted or token) */
static int dparam(const char *v, const char *name, char *out, size_t cap)
{
    size_t nl = strlen(name);
    for (const char *p = v; *p;) {
        while (*p == ' ' || *p == ',')
            p++;
        const char *eq = strchr(p, '=');
        if (!eq)
            break;
        int match = (size_t)(eq - p) == nl && !strncasecmp(p, name, nl);
        const char *s = eq + 1, *e;
        if (*s == '"') {
            s++;
            e = strchr(s, '"');
            if (!e)
                break;
        } else {
            e = s + strcspn(s, ", ");
        }
        if (match) {
            size_t k = (size_t)(e - s);
            if (k >= cap)
                return 0;
            memcpy(out, s, k), out[k] = 0;
            return 1;
        }
        p = *e == '"' ? e + 1 : e;
    }
    return 0;
}

static void reply(client *c, int code, const char *status, const char *cseq, const char *extra, const char *body)
{
    char h[1024];
    int n = snprintf(h, sizeof h, "RTSP/1.0 %d %s\r\nCSeq: %s\r\nServer: parapet-streamd\r\n%s", code, status, cseq,
                     extra ? extra : "");
    if (body)
        n += snprintf(h + n, sizeof h - (size_t)n, "Content-Length: %zu\r\n", strlen(body));
    n += snprintf(h + n, sizeof h - (size_t)n, "\r\n");
    bput(&c->out, h, (size_t)n);
    if (body)
        bput(&c->out, body, strlen(body));
}

static int ct_equal(const char *a, const char *b, size_t n)
{
    unsigned d = 0;
    for (size_t i = 0; i < n; i++)
        d |= (unsigned)(a[i] ^ b[i]);
    return !d;
}

/* 1: authorised. 0: a 401 has been queued (and the connection may be closing). */
static int check_auth(client *c, const char *req, const char *method, const char *cseq)
{
    if (c->authed)
        return 1;
    load_auth(0);   /* a password changed a moment ago counts at once (a stat per login attempt) */
    char v[1024], user[64], realm[64], nonce[64], uri[512], resp[64], qop[16], nc[16] = "", cnonce[128] = "";
    int has = hdr(req, "Authorization", v, sizeof v);
    double t = now();
    int ok = 0;
    if (has && !strncasecmp(v, "Digest ", 7) && ha1[0] && t >= locked_until && dparam(v + 7, "username", user, sizeof user) &&
        dparam(v + 7, "realm", realm, sizeof realm) && dparam(v + 7, "nonce", nonce, sizeof nonce) &&
        dparam(v + 7, "uri", uri, sizeof uri) && dparam(v + 7, "response", resp, sizeof resp) && strlen(resp) == 32 &&
        !strcmp(user, auth_user) && !strcmp(realm, RTSP_REALM) && !strcmp(nonce, c->nonce)) {
        char ha2[33], want[33];
        const char *p2[2] = {method, uri};
        md5_hex_join(ha2, p2, 2);
        int valid = 1;
        if (dparam(v + 7, "qop", qop, sizeof qop)) {
            valid = !strcmp(qop, "auth") && dparam(v + 7, "nc", nc, sizeof nc) && dparam(v + 7, "cnonce", cnonce, sizeof cnonce);
            const char *p[6] = {ha1, nonce, nc, cnonce, qop, ha2};
            if (valid)
                md5_hex_join(want, p, 6);
        } else {
            const char *p[3] = {ha1, nonce, ha2};
            md5_hex_join(want, p, 3);
        }
        for (char *q = resp; *q; q++)
            if (*q >= 'A' && *q <= 'F')
                *q = (char)(*q + 32);
        ok = valid && ct_equal(want, resp, 32);
    }
    if (ok) {
        c->authed = 1;
        fprintf(stderr, "streamd: rtsp %s logged in\n", c->ip);
        return 1;
    }
    char extra[160];
    snprintf(extra, sizeof extra, "WWW-Authenticate: Digest realm=\"%s\", nonce=\"%s\"\r\n", RTSP_REALM, c->nonce);
    if (has) {   /* a wrong answer (not the first, unauthenticated request) */
        auth_rejections++;
        fail_t[fail_i] = t, fail_i = (fail_i + 1) % 20;
        int recent = 0;
        for (int i = 0; i < 20; i++)
            recent += fail_t[i] > 0 && t - fail_t[i] < 60;
        if (recent >= 20 && t >= locked_until) {
            locked_until = t + 60;
            fprintf(stderr, "streamd: 20 failed RTSP logins in a minute: logins locked for 60 s\n");
        }
        fprintf(stderr, "streamd: rtsp %s login refused (%s)\n", c->ip,
                !ha1[0] ? "no password set" : t < locked_until ? "locked" : strncasecmp(v, "Digest ", 7) ? "not Digest" : "wrong");
    }
    reply(c, 401, "Unauthorized", cseq, extra, 0);
    if (has)
        c->closing = 1;   /* flush the rejection, then free this slot even if the peer waits */
    return 0;
}

static int b64(char *out, const uint8_t *in, size_t n)
{
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int o = 0;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16 | (i + 1 < n ? (uint32_t)in[i + 1] << 8 : 0) | (i + 2 < n ? in[i + 2] : 0);
        out[o++] = T[v >> 18 & 63], out[o++] = T[v >> 12 & 63];
        out[o++] = i + 1 < n ? T[v >> 6 & 63] : '=';
        out[o++] = i + 2 < n ? T[v & 63] : '=';
    }
    out[o] = 0;
    return o;
}

/* the stream path of a request URL: "/" and "/ch0" -> 0, "/ch1" -> 1, else -1; "/trackID=0" may follow */
static int stream_path(const char *url, int allow_track)
{
    const char *p = url;
    if (!strncasecmp(p, "rtsp://", 7)) {
        p = strchr(p + 7, '/');
        if (!p)
            return 0;
    }
    char path[512];
    snprintf(path, sizeof path, "%s", p);
    path[strcspn(path, "?")] = 0;
    size_t l = strlen(path);
    if (allow_track && l >= 9 && !strcmp(path + l - 9, "trackID=0"))
        path[l -= 9] = 0;
    while (l && path[l - 1] == '/')
        path[--l] = 0;
    if (!strcmp(path, "") || !strcmp(path, "/ch0"))
        return 0;
    if (!strcmp(path, "/ch1"))
        return 1;
    return -1;
}

static void rtsp_request(client *c, char *req)
{
    char method[24], url[512], cseq[16], v[512], extra[700];
    if (sscanf(req, "%23s %511s RTSP/1.0", method, url) != 2) {
        reply(c, 400, "Bad Request", "0", 0, 0);
        c->closing = 1;
        return;
    }
    hdr(req, "CSeq", cseq, sizeof cseq);
    if (!cseq[0] || strspn(cseq, "0123456789") != strlen(cseq))
        snprintf(cseq, sizeof cseq, "0");
    if (c->kind == PROBE) {
        /* Health checks still exercise the normal parser and OPTIONS response.
         * Never admit a ninth session, even for a local client. */
        c->closing = 1;
        if (strcmp(method, "OPTIONS")) {
            reply(c, 453, "Not Enough Bandwidth", cseq, 0, 0);
            return;
        }
    }
    if (!strcmp(method, "OPTIONS")) {
        reply(c, 200, "OK", cseq, "Public: OPTIONS, DESCRIBE, SETUP, PLAY, PAUSE, TEARDOWN, GET_PARAMETER, SET_PARAMETER\r\n", 0);
        return;
    }
    if (!strcmp(method, "GET_PARAMETER") || !strcmp(method, "SET_PARAMETER")) {
        reply(c, 200, "OK", cseq, 0, 0);
        return;
    }
    if (!strcmp(method, "TEARDOWN")) {
        reply(c, 200, "OK", cseq, 0, 0);
        c->playing = 0, c->closing = 1;
        return;
    }
    int known = !strcmp(method, "DESCRIBE") || !strcmp(method, "SETUP") || !strcmp(method, "PLAY") || !strcmp(method, "PAUSE");
    if (!known) {
        reply(c, 501, "Not Implemented", cseq, 0, 0);
        return;
    }
    if (!check_auth(c, req, method, cseq))
        return;
    int sch = stream_path(url, !strcmp(method, "SETUP") || !strcmp(method, "PLAY") || !strcmp(method, "PAUSE"));
    if (sch < 0) {
        reply(c, 404, "Not Found", cseq, 0, 0);
        return;
    }
    if (!strcmp(method, "DESCRIBE")) {
        if (c->setup && c->stream_ch != sch) {
            reply(c, 400, "Bad Request", cseq, 0, 0);
            return;
        }
        c->stream_ch = sch;
        stream_t *s = &S[sch];
        struct sockaddr_in me;
        socklen_t ml = sizeof me;
        char ip[INET_ADDRSTRLEN] = "0.0.0.0", fmtp[600], s64[360], p64[100], body[1024];
        if (!getsockname(c->fd, (struct sockaddr *)&me, &ml))
            inet_ntop(AF_INET, &me.sin_addr, ip, sizeof ip);
        int n = snprintf(fmtp, sizeof fmtp, "a=fmtp:96 packetization-mode=1");
        if (s->sps_len >= 4 && s->pps_len) {
            b64(s64, s->sps, s->sps_len), b64(p64, s->pps, s->pps_len);
            snprintf(fmtp + n, sizeof fmtp - (size_t)n, ";profile-level-id=%02x%02x%02x;sprop-parameter-sets=%s,%s",
                     s->sps[1], s->sps[2], s->sps[3], s64, p64);
        }
        snprintf(body, sizeof body,
                 "v=0\r\no=- %lu 1 IN IP4 %s\r\ns=Parapet camera\r\nc=IN IP4 0.0.0.0\r\nt=0 0\r\na=control:*\r\n"
                 "a=range:npt=0-\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n%s\r\na=control:trackID=0\r\n",
                 (unsigned long)time(0), ip, fmtp);
        size_t ul = strlen(url);
        snprintf(extra, sizeof extra, "Content-Base: %s%s\r\nContent-Type: application/sdp\r\n", url,
                 ul && url[ul - 1] == '/' ? "" : "/");
        reply(c, 200, "OK", cseq, extra, body);
        return;
    }
    if (!strcmp(method, "SETUP")) {
        if (c->stream_ch >= 0 && c->stream_ch != sch) {
            reply(c, 400, "Bad Request", cseq, 0, 0);
            return;
        }
        hdr(req, "Transport", v, sizeof v);
        if (!strstr(v, "RTP/AVP/TCP")) {   /* UDP is not offered: clients retry over TCP */
            reply(c, 461, "Unsupported Transport", cseq, 0, 0);
            return;
        }
        unsigned a = 0, b = 1;
        const char *il = strstr(v, "interleaved=");
        if (il && sscanf(il, "interleaved=%u-%u", &a, &b) < 1)
            a = 0, b = 1;
        if (a > 254)
            a = 0;
        b = a + 1;
        c->stream_ch = sch, c->ch = (uint8_t)a, c->setup = 1;
        if (!c->session[0])
            rnd_hex(c->session, 8);
        snprintf(extra, sizeof extra, "Transport: RTP/AVP/TCP;unicast;interleaved=%u-%u;ssrc=%08X;mode=\"play\"\r\nSession: %s;timeout=60\r\n",
                 a, b, (unsigned)c->ssrc, c->session);
        reply(c, 200, "OK", cseq, extra, 0);
        return;
    }
    hdr(req, "Session", v, sizeof v);
    v[strcspn(v, ";")] = 0;
    if (!c->setup || (v[0] && strcmp(v, c->session))) {
        reply(c, 454, "Session Not Found", cseq, 0, 0);
        return;
    }
    if (c->stream_ch != sch) {
        reply(c, 400, "Bad Request", cseq, 0, 0);
        return;
    }
    if (!strcmp(method, "PAUSE")) {
        c->playing = 0;
        snprintf(extra, sizeof extra, "Session: %s\r\n", c->session);
        reply(c, 200, "OK", cseq, extra, 0);
        return;
    }
    size_t ul = strlen(url);
    snprintf(extra, sizeof extra, "Session: %s\r\nRange: npt=0.000-\r\nRTP-Info: url=%s%strackID=0;seq=%u;rtptime=%u\r\n",
             c->session, url, ul && url[ul - 1] == '/' ? "" : "/", c->seq, S[c->stream_ch].last_ts);
    reply(c, 200, "OK", cseq, extra, 0);
    if (!c->playing) {
        c->playing = 1;
        fprintf(stderr, "streamd: rtsp %s playing ch%d\n", c->ip, c->stream_ch);
        start_client(c);
    }
}

static void rtsp_input(client *c)
{
    while (bpend(&c->in) && !c->closing) {
        uint8_t *p = c->in.p + c->in.off;
        size_t n = bpend(&c->in);
        if (p[0] == '$') {   /* interleaved data from the client (RTCP receiver reports): skip */
            if (n < 4)
                return;
            size_t l = 4 + ((size_t)p[2] << 8 | p[3]);
            if (n < l)
                return;
            c->in.off += l;
            continue;
        }
        uint8_t *e = memmem(p, n, "\r\n\r\n", 4);
        if (!e)
            return;
        size_t hl = (size_t)(e - p) + 4;
        char req[8192];
        if (hl >= sizeof req) {
            c->closing = 1;
            return;
        }
        memcpy(req, p, hl), req[hl] = 0;
        char cl[16];
        size_t body = hdr(req, "Content-Length", cl, sizeof cl) ? (size_t)strtoul(cl, 0, 10) : 0;
        if (body > 4096) {
            c->closing = 1;
            return;
        }
        if (n < hl + body)
            return;
        c->in.off += hl + body;
        rtsp_request(c, req);
    }
}

/* ------------------------------------------------------------------ main loop */
static int listen_tcp(int port)
{
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), one = 1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET, a.sin_port = htons((uint16_t)port);
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (s < 0 || bind(s, (struct sockaddr *)&a, sizeof a) || listen(s, 8)) {
        fprintf(stderr, "streamd: cannot listen on port %d: %s\n", port, strerror(errno));
        return -1;
    }
    fcntl(s, F_SETFL, O_NONBLOCK);
    return s;
}

static void accept_one(int ls, int kind)
{
    struct sockaddr_in peer;
    socklen_t pl = sizeof peer;
    int fd = accept4(ls, (struct sockaddr *)&peer, &pl, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd < 0)
        return;
    char ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof ip);
    if (kind == RAW && peer.sin_addr.s_addr != raw_allow.s_addr) {
        fprintf(stderr, "streamd: raw feed refused for %s\n", ip);
        close(fd);
        return;
    }
    int slot = -1;
    for (int i = 0; i < MAX_CLIENTS && slot < 0; i++)
        if (C[i].kind == FREE)
            slot = i;
    int full = count(kind) >= (kind == RTSP ? MAX_RTSP : MAX_RAW);
    if (full && kind == RTSP && peer.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && !count(PROBE)) {
        kind = PROBE;
        full = 0;
    }
    if (slot < 0 || full) {
        if (kind == RTSP) {
            static const char busy[] = "RTSP/1.0 453 Not Enough Bandwidth\r\nCSeq: 0\r\n\r\n";
            if (write(fd, busy, sizeof busy - 1) < 0) {}
        }
        fprintf(stderr, "streamd: %s client %s refused: too many clients\n", KIND[kind], ip);
        close(fd);
        return;
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    if (getenv("STREAMD_SNDBUF")) {   /* tests: a small kernel buffer, like the camera's Wi-Fi link */
        int sb = atoi(getenv("STREAMD_SNDBUF"));
        setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sb, sizeof sb);
    }
    client *c = &C[slot];
    memset(c, 0, sizeof *c);
    c->fd = fd, c->kind = kind, c->stream_ch = kind == RAW ? 0 : -1, c->since = now();
    snprintf(c->ip, sizeof c->ip, "%s", ip);
    rnd_hex(c->nonce, 16);
    uint8_t r[6];
    rnd(r, sizeof r);
    c->seq = (uint16_t)(r[0] << 8 | r[1]), c->ssrc = (uint32_t)r[2] << 24 | (uint32_t)r[3] << 16 | (uint32_t)r[4] << 8 | r[5];
    fprintf(stderr, "streamd: %s client %s connected\n", KIND[kind], ip);
    if (kind == RAW)
        start_client(c);
}

/* the dashboard (parapet-webd) checked the login and hands over the browser's connection (SCM_RIGHTS) with
 * "live IP" (ch0) or "live ch0|ch1 IP"; "drop" (no connection) ends every live view (logout, password change) */

/* ------------------------------------------------------------------ JPEG snapshots
 * The hardware JPEG encoder (jpeg.ko, one channel) encodes one VPU frame per bind: release the output slot, bind
 * VPU chN -> JPEG (media object 5), poll the non-blocking stream query (type mask 1) until the JPEG is there (about
 * one frame time, 66 ms at 15 fps), copy it out of our own mapping of its buffer, unbind. Nothing runs between
 * snapshots, and the H.264 channels are untouched. The dashboard hands each authenticated GET /chN.jpg connection over
 * the live socket ("jpeg chN IP"); requests for the same channel within SNAP_REUSE share one JPEG.
 * ABI (static, jpeg.ko / media_process.ko of this board):
 *   /dev/jpeg 0xc0104a02 {mode 1, w, h, out size} -> 0xc0184a00 {1, phys, uva, size, w, h} -> 0xc0104a03 {quality,
 *   0, 0, rotate}; 0xc0044a10 {1} releases the slot; 0xc0184a01 destroys the channel.
 *   /dev/media_process 0xc0104d00 {2, vpu ch, 5, 0} bind, 0xc0084d02 {5, 0} unbind, 0xc1a04d05 query (no wait):
 *   out word1 = 1 (JPEG), words 3/4 = width/height, 5 = phys, 6 = our user address, 7 = length. */
#define J_MEMQ 0xc0104a02u
#define J_INIT 0xc0184a00u
#define J_UNINIT 0xc0184a01u
#define J_CFG 0xc0104a03u
#define J_REL 0xc0044a10u
#define MP_QUERY_NB 0xc1a04d05u
#define SNAP_TIMEOUT 3.0
#define SNAP_REUSE 0.3   /* s: a JPEG this fresh answers new requests for the same channel */
static const char *fake_jpeg[NCHAN];   /* -j / -J (tests): these files instead of the hardware */
static struct {
    int state;   /* 0 closed, 1 ready, -1 failed (retry after retry_at) */
    int fj, fmp, fvmm;
    uint8_t *map;
    uint32_t phys, size, mi[6];
    int busy_ch;   /* -1 idle */
    double t0, retry_at;
    uint8_t *last[NCHAN];
    size_t last_len[NCHAN];
    double last_t[NCHAN];
    unsigned long ok, fail;
    double ms;
} J = {.fj = -1, .fmp = -1, .fvmm = -1, .busy_ch = -1};

static void snap_close(void)
{
    if (J.state == 1) {
        if (J.busy_ch >= 0) {
            uint32_t ub[2] = {5, 0};
            ioctl(J.fmp, MP_UNBIND, ub);
        }
        ioctl(J.fj, J_UNINIT, J.mi);
    }
    if (J.fj >= 0) close(J.fj);
    if (J.fmp >= 0) close(J.fmp);
    if (J.fvmm >= 0) close(J.fvmm);   /* frees the buffer (after the channel is gone) */
    J.fj = J.fmp = J.fvmm = -1, J.map = 0, J.state = 0, J.busy_ch = -1;
}

static int snap_open(void)
{
    if (J.state == 1) return 0;
    if (J.state == -1 && now() < J.retry_at) return -1;
    const char *why = "devices missing";
    J.fvmm = open("/dev/vmm_userdev", O_RDWR | O_CLOEXEC), J.fj = open("/dev/jpeg", O_RDWR | O_CLOEXEC);
    J.fmp = open("/dev/media_process", O_RDONLY | O_CLOEXEC);
    if (J.fvmm >= 0 && J.fj >= 0 && J.fmp >= 0) {
        uint32_t q[4] = {1, CH_CFG[0].w, CH_CFG[0].h, 0}, vw[20];
        memset(vw, 0, sizeof vw);
        why = "size query";
        if (!ioctl(J.fj, J_MEMQ, q) && q[3] && q[3] < 0x400000) {
            J.size = (q[3] + 0xfff) & ~0xfffu;
            vw[2] = 8, vw[3] = J.size;
            memcpy((uint8_t *)vw + 28, "jpeg-snap", 9);
            why = "buffer";
            if (!ioctl(J.fvmm, VMM_ALLOC, vw) && (vw[6] = 0x103, !ioctl(J.fvmm, VMM_MAP, vw)) && vw[5]) {
                J.phys = vw[0], J.map = (uint8_t *)(uintptr_t)vw[5];
                uint32_t mi[6] = {1, J.phys, vw[5], J.size, CH_CFG[0].w, CH_CFG[0].h};
                memcpy(J.mi, mi, sizeof mi);
                uint32_t qual = getenv("STREAMD_JPEG_Q") ? (uint32_t)atoi(getenv("STREAMD_JPEG_Q")) : 80;
                uint32_t cfg[4] = {qual > 98 || qual < 10 ? 80 : qual, 0, 0, 0};
                why = "channel";
                if (!ioctl(J.fj, J_INIT, J.mi)) {
                    J.state = 1;   /* from here snap_close() destroys the channel */
                    why = "config";
                    if (!ioctl(J.fj, J_CFG, cfg)) {
                        fprintf(stderr, "streamd: JPEG snapshots ready (%u KiB buffer, quality %u)\n", J.size >> 10, cfg[0]);
                        return 0;
                    }
                }
            }
        }
    }
    fprintf(stderr, "streamd: JPEG snapshots unavailable (%s: %s); retrying in 60 s\n", why, strerror(errno));
    snap_close();
    J.state = -1, J.retry_at = now() + 60;
    return -1;
}

static void snap_answer(int ch, const uint8_t *jpg, size_t len)
{
    for (int i = 0; i < MAX_CLIENTS; i++) {
        client *c = &C[i];
        if (c->kind != SNAP || c->closing || c->stream_ch != ch)
            continue;
        char hd[256];
        int n = jpg ? snprintf(hd, sizeof hd, "HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: %zu\r\n"
                                              "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
                                              "Connection: close\r\n\r\n", len)
                    : snprintf(hd, sizeof hd, "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\n"
                                              "Content-Length: 12\r\nCache-Control: no-store\r\nRetry-After: 5\r\n"
                                              "Connection: close\r\n\r\nno snapshot\n");
        if (bput(&c->out, hd, (size_t)n) || (jpg && bput(&c->out, jpg, len)))
            drop(c, "out of memory");
        else
            c->closing = 1;   /* the flush loop closes it once written */
    }
}

static void snap_kick(void)   /* start the next capture, or answer from the last JPEG */
{
    double t = now();
    while (J.busy_ch < 0) {
        int ch = -1;
        double oldest = 0;
        for (int i = 0; i < MAX_CLIENTS; i++)
            if (C[i].kind == SNAP && !C[i].closing && (ch < 0 || C[i].since < oldest))
                ch = C[i].stream_ch, oldest = C[i].since;
        if (ch < 0)
            return;
        if (J.last[ch] && t - J.last_t[ch] < SNAP_REUSE) {
            snap_answer(ch, J.last[ch], J.last_len[ch]);
            continue;
        }
        if (!fake_jpeg[0] && snap_open()) {
            J.fail++;
            snap_answer(ch, 0, 0);
            continue;
        }
        if (!fake_jpeg[0]) {
            uint32_t rel[1] = {1}, bind[4] = {2, (uint32_t)ch, 5, 0};
            ioctl(J.fj, J_REL, rel);   /* empty slot: an error, and that is fine */
            if (ioctl(J.fmp, MP_BIND, bind)) {
                fprintf(stderr, "streamd: JPEG bind ch%d failed: %s\n", ch, strerror(errno));
                J.fail++;
                snap_answer(ch, 0, 0);
                continue;
            }
        }
        J.busy_ch = ch, J.t0 = t;
    }
}

static void snap_poll(void)   /* called every loop turn while a capture runs */
{
    int ch = J.busy_ch;
    if (ch < 0)
        return;
    double t = now();
    const uint8_t *jpg = 0;
    size_t len = 0;
    uint8_t *fbuf = 0;
    if (fake_jpeg[0]) {   /* tests: about one frame time, like the hardware */
        if (t - J.t0 < 0.07)
            return;
        const char *path = fake_jpeg[ch] ? fake_jpeg[ch] : fake_jpeg[0];
        FILE *f = fopen(path, "rb");
        if (f) {
            fbuf = malloc(4 << 20);
            if (fbuf) len = fread(fbuf, 1, 4 << 20, f), jpg = fbuf;
            fclose(f);
        }
    } else {
        uint32_t d[104];
        memset(d, 0, sizeof d);
        d[0] = 1;
        if (ioctl(J.fmp, MP_QUERY_NB, d) || d[1] != 1) {
            if (t - J.t0 < SNAP_TIMEOUT)
                return;
            fprintf(stderr, "streamd: JPEG ch%d: no picture in %.0f s\n", ch, SNAP_TIMEOUT);
        } else if (d[5] < J.phys || d[7] < 4 || d[5] - J.phys + d[7] > J.size) {
            fprintf(stderr, "streamd: JPEG ch%d: bad descriptor phys=%08x len=%u\n", ch, d[5], d[7]);
        } else {
            jpg = J.map + (d[5] - J.phys), len = d[7];
            if (jpg[0] != 0xff || jpg[1] != 0xd8 || jpg[len - 2] != 0xff || jpg[len - 1] != 0xd9) {
                fprintf(stderr, "streamd: JPEG ch%d: not a JPEG (%u bytes)\n", ch, d[7]);
                jpg = 0;
            }
        }
        uint32_t ub[2] = {5, 0};
        ioctl(J.fmp, MP_UNBIND, ub);
    }
    J.busy_ch = -1;
    if (jpg && len) {
        uint8_t *copy = malloc(len);
        if (copy) {
            memcpy(copy, jpg, len);
            free(J.last[ch]);
            J.last[ch] = copy, J.last_len[ch] = len, J.last_t[ch] = t;
        }
        J.ok++, J.ms = (t - J.t0) * 1000;
        if (J.ok <= 2)
            fprintf(stderr, "streamd: JPEG ch%d %zu bytes in %.0f ms\n", ch, len, J.ms);
        snap_answer(ch, jpg, len);
    } else {
        J.fail++;
        snap_answer(ch, 0, 0);
    }
    free(fbuf);
    snap_kick();
}

static int listen_unix(const char *path)
{
    struct sockaddr_un sa = {.sun_family = AF_UNIX};
    if (strlen(path) >= sizeof sa.sun_path)
        return -1;
    snprintf(sa.sun_path, sizeof sa.sun_path, "%s", path);
    unlink(path);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    mode_t old = umask(077);
    int bad = fd < 0 || bind(fd, (struct sockaddr *)&sa, sizeof sa) || listen(fd, 4);
    umask(old);
    if (bad) {
        fprintf(stderr, "streamd: live socket %s: %s\n", path, strerror(errno));
        if (fd >= 0)
            close(fd);
        return -1;
    }
    return fd;
}

static void accept_live(int ls)
{
    int cs = accept4(ls, 0, 0, SOCK_CLOEXEC);
    if (cs < 0)
        return;
    struct timeval tv = {1, 0};
    setsockopt(cs, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    char msg[64] = "";
    union {
        struct cmsghdr h;
        char b[CMSG_SPACE(sizeof(int))];
    } cb;
    memset(&cb, 0, sizeof cb);
    struct iovec iov = {msg, sizeof msg - 1};
    struct msghdr mh = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = cb.b, .msg_controllen = sizeof cb.b};
    ssize_t n = recvmsg(cs, &mh, MSG_CMSG_CLOEXEC);
    int fd = -1;
    struct cmsghdr *h = n > 0 ? CMSG_FIRSTHDR(&mh) : 0;   /* webd sends one (musl's CMSG_NXTHDR trips -Wsign-compare) */
    if (h && h->cmsg_level == SOL_SOCKET && h->cmsg_type == SCM_RIGHTS && h->cmsg_len == CMSG_LEN(sizeof(int)))
        memcpy(&fd, CMSG_DATA(h), sizeof fd);
    close(cs);
    msg[n > 0 ? n : 0] = 0;
    msg[strcspn(msg, "\r\n")] = 0;
    if (fd < 0) {
        if (!strcmp(msg, "drop"))
            for (int i = 0; i < MAX_CLIENTS; i++)
                if (C[i].kind == LIVE)
                    drop(&C[i], "the dashboard ended it");
        return;
    }
    int ch = 0;
    const char *ip = "?";
    if (!strncmp(msg, "jpeg ch0 ", 9) || !strncmp(msg, "jpeg ch1 ", 9)) {   /* GET /chN.jpg */
        int slot = -1;
        for (int i = 0; i < MAX_CLIENTS && slot < 0; i++)
            if (C[i].kind == FREE)
                slot = i;
        if (slot < 0 || count(SNAP) >= MAX_SNAP) {
            static const char busy[] = "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n"
                                       "Cache-Control: no-store\r\nRetry-After: 1\r\nConnection: close\r\n\r\nbusy\n";
            if (write(fd, busy, sizeof busy - 1) < 0) {}
            close(fd);
            return;
        }
        fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
        client *c = &C[slot];
        memset(c, 0, sizeof *c);
        c->fd = fd, c->kind = SNAP, c->stream_ch = msg[7] - '0', c->since = now();
        snprintf(c->ip, sizeof c->ip, "%.*s", (int)sizeof c->ip - 1, msg + 9);
        snap_kick();
        return;
    }
    if (!strncmp(msg, "live ch1 ", 9))
        ch = 1, ip = msg + 9;
    else if (!strncmp(msg, "live ch0 ", 9))
        ch = 0, ip = msg + 9;
    else if (!strncmp(msg, "live ", 5))
        ip = msg + 5;
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    int slot = -1;
    for (int i = 0; i < MAX_CLIENTS && slot < 0; i++)
        if (C[i].kind == FREE)
            slot = i;
    if (slot < 0 || count(LIVE) >= MAX_LIVE) {
        static const char busy[] = "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n"
                                   "Cache-Control: no-store\r\nConnection: close\r\n\r\nbusy\n";
        if (write(fd, busy, sizeof busy - 1) < 0) {}
        fprintf(stderr, "streamd: live client %s refused: too many clients\n", ip);
        close(fd);
        return;
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    if (getenv("STREAMD_SNDBUF")) {
        int sb = atoi(getenv("STREAMD_SNDBUF"));
        setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sb, sizeof sb);
    }
    client *c = &C[slot];
    memset(c, 0, sizeof *c);
    c->fd = fd, c->kind = LIVE, c->stream_ch = ch, c->since = now();
    snprintf(c->ip, sizeof c->ip, "%.*s", (int)sizeof c->ip - 1, ip);
    static const char hd[] = "HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\nCache-Control: no-store\r\n"
                             "X-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n";
    bput(&c->out, hd, sizeof hd - 1);
    fprintf(stderr, "streamd: live client %s connected (ch%d)\n", c->ip, ch);
    start_client(c);
    c->burst += sizeof hd - 1;
}

static pid_t enc_pid;
static int enc_fd = -1;
static const char *fake, *fake1;

static int enc_start(void)
{
    if (!fake && enc_bufs_alloc())
        return -1;
    int p[2];
    if (pipe2(p, O_CLOEXEC)) {
        if (!fake)
            enc_bufs_free();
        return -1;
    }
    enc_pid = fork();
    if (enc_pid == 0) {   /* SIGPIPE stays ignored: a gone parent is a write error, and the encoder is cleaned up */
        dup2(p[1], 1);
        for (int fd = 3; fd < 1024; fd++)
            close(fd);   /* listening sockets, clients and parent's VMM fd belong to the parent */
        _exit(fake ? fake_run(fake, fake1) : enc_run());
    }
    close(p[1]);
    if (enc_pid < 0) {
        enc_pid = 0;
        close(p[0]);
        if (!fake)
            enc_bufs_free();
        return -1;
    }
    enc_fd = p[0];
    fcntl(enc_fd, F_SETFL, O_NONBLOCK);
    fprintf(stderr, "streamd: encoder started (pid %d%s)\n", (int)enc_pid, fake ? ", fake source" : "");
    return 0;
}

static void write_status(const char *path, double dt)
{
    if (!path)
        return;
    char tmp[300];
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    FILE *f = fopen(tmp, "w");
    if (!f)
        return;
    unsigned long df0 = S[0].frames_total - S[0].f0, db0 = S[0].bytes_total - S[0].b0;
    unsigned long df1 = S[1].frames_total - S[1].f0, db1 = S[1].bytes_total - S[1].b0;
    int pending = 0;
    for (int i = 0; i < MAX_CLIENTS; i++)
        pending += C[i].kind == RTSP && !C[i].authed;
    int connections = count(RTSP), main_playing = playing_on(0), sub_playing = playing_on(1);
    fprintf(f,
            "encoder=%s\nfps=%.1f\nkbps=%.0f\nch1_fps=%.1f\nch1_kbps=%.0f\n"
            "rtsp_clients=%d\nch0_rtsp_clients=%d\nch1_rtsp_clients=%d\nraw_clients=%d\nlive_clients=%d\npassword=%s\n"
            "rtsp_pending=%d\nrtsp_idle=%d\nrtsp_rejections=%lu\n"
            "snapshots=%lu\nsnapshot_fail=%lu\nsnapshot_ms=%.0f\n",
            enc_fd >= 0 ? "running" : "restarting",
            dt > 0 ? df0 / dt : 0, dt > 0 ? db0 * 8 / dt / 1000 : 0,
            dt > 0 ? df1 / dt : 0, dt > 0 ? db1 * 8 / dt / 1000 : 0,
            connections, main_playing, sub_playing, count(RAW), count(LIVE), ha1[0] ? "set" : "none",
            pending, connections - pending - main_playing - sub_playing, auth_rejections,
            J.ok, J.fail, J.ms);
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (C[i].kind == FREE || C[i].kind == PROBE)
            continue;
        if (C[i].kind == RTSP && (!C[i].playing || C[i].closing))
            fprintf(f, "client=rtsp/%s %s %.0f\n", C[i].authed ? "idle" : "pending", C[i].ip, now() - C[i].since);
        else if (C[i].kind == RTSP)
            fprintf(f, "client=rtsp/ch%d %s %.0f\n", C[i].stream_ch, C[i].ip, now() - C[i].since);
        else if (C[i].kind == LIVE)
            fprintf(f, "client=live/ch%d %s %.0f\n", C[i].stream_ch, C[i].ip, now() - C[i].since);
        else if (C[i].kind == SNAP)
            continue;   /* a snapshot lasts a moment: not a client worth listing */
        else
            fprintf(f, "client=%s %s %.0f\n", KIND[C[i].kind], C[i].ip, now() - C[i].since);
    }
    fclose(f);
    rename(tmp, path);
}

int main(int argc, char **argv)
{
    const char *status = 0, *live_path = 0, *conf = 0, *pidfile = 0;
    int check = 0;
    if (getenv("STREAMD_BACKLOG_SKIP") && atol(getenv("STREAMD_BACKLOG_SKIP")) > 0)
        BACKLOG_SKIP = (size_t)atol(getenv("STREAMD_BACKLOG_SKIP"));
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-r") && i + 1 < argc)
            rtsp_port = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-w") && i + 2 < argc) {
            raw_port = atoi(argv[++i]);
            if (inet_pton(AF_INET, argv[++i], &raw_allow) != 1)
                raw_port = 0;
        } else if (!strcmp(argv[i], "-a") && i + 1 < argc)
            snprintf(auth_path, sizeof auth_path, "%s", argv[++i]);
        else if (!strcmp(argv[i], "-s") && i + 1 < argc)
            status = argv[++i];
        else if (!strcmp(argv[i], "-f") && i + 1 < argc)
            fake = argv[++i];
        else if (!strcmp(argv[i], "-F") && i + 1 < argc)
            fake1 = argv[++i];
        else if (!strcmp(argv[i], "-l") && i + 1 < argc)
            live_path = argv[++i];
        else if (!strcmp(argv[i], "-j") && i + 1 < argc)
            fake_jpeg[0] = argv[++i];
        else if (!strcmp(argv[i], "-J") && i + 1 < argc)
            fake_jpeg[1] = argv[++i];
        else if (!strcmp(argv[i], "-c") && i + 1 < argc)
            conf = argv[++i];
        else if (!strcmp(argv[i], "-n"))
            check = 1;
        else if (!strcmp(argv[i], "-p") && i + 1 < argc)
            pidfile = argv[++i];
        else {
            fprintf(stderr, "usage: parapet-streamd [-r RTSP_PORT] [-w RAW_PORT ALLOW_IP] [-a AUTHFILE] [-s STATUSFILE] [-l LIVESOCKET] [-f FAKE_CH0.h264] [-F FAKE_CH1.h264] [-j FAKE_CH0.jpg] [-J FAKE_CH1.jpg] [-c STREAMCONF [-n]] [-p PIDFILE]\n");
            return 2;
        }
    }
    if (conf)
        load_enc_cfg(conf);
    for (int ch = 0; ch < NCHAN; ch++) {
        uint32_t qmin, qmax, qinit;
        effective_qp((unsigned)ch, &qmin, &qmax, &qinit);
        if (ch == 1)
            fprintf(check ? stdout : stderr, "%sch%d: %u kbit/s, GOP %u, %s, %u fps%s, QP %u..%u\n",
                    check ? "" : "streamd: encoder ", ch, enc_cfg[ch].kbps, enc_cfg[ch].gop, rc_name(enc_cfg[ch].rc),
                    enc_cfg[ch].fps, fps_mode_enc() ? " (enc)" : "", qmin, qmax);
        else
            fprintf(check ? stdout : stderr, "%sch%d: %u kbit/s, GOP %u, %s, QP %u..%u\n", check ? "" : "streamd: encoder ", ch,
                    enc_cfg[ch].kbps, enc_cfg[ch].gop, rc_name(enc_cfg[ch].rc), qmin, qmax);
    }
    if (check)
        return 0;
#ifdef PARAPET_FIXTURE
    if (!fake && !(getenv("LD_PRELOAD") && getenv("MOCK_STATE"))) {
        fprintf(stderr, "Test build requires a synthetic video file (-f)\n");
        return 2;
    }
#endif
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_stop;
    sigaction(SIGTERM, &sa, 0), sigaction(SIGINT, &sa, 0), sigaction(SIGHUP, &sa, 0);
    signal(SIGPIPE, SIG_IGN);
    S[0].gop_max = GOP_MAX_CH0, S[0].frame_dur = 90000 / enc_cfg[0].fps;
    S[1].gop_max = GOP_MAX_CH1, S[1].frame_dur = 90000 / enc_cfg[1].fps;
    for (int i = 0; i < MAX_CLIENTS; i++)
        C[i].fd = -1, C[i].stream_ch = -1;
    /* the RTSP port first: a second streamd (a restart racing the supervisor) stops here, before it could unlink and
     * take over the running one's live socket */
    int lr = listen_tcp(rtsp_port), lw = raw_port && lr >= 0 ? listen_tcp(raw_port) : -1;
    if (lr < 0 || (raw_port && lw < 0))
        return 1;
    int ll = live_path ? listen_unix(live_path) : -1;
    if (live_path && ll < 0)
        return 1;
    if (pidfile) {   /* only the streamd that holds the ports names itself: launchers do not write $! (race) */
        char tmp[512];
        snprintf(tmp, sizeof tmp, "%s.%d", pidfile, (int)getpid());
        FILE *pf = fopen(tmp, "w");
        if (!pf || fprintf(pf, "%d\n", (int)getpid()) < 0 || fclose(pf) || rename(tmp, pidfile)) {
            fprintf(stderr, "streamd: cannot write %s\n", pidfile);
            unlink(tmp);
        }
    }
    if (getenv("STREAMD_LIVE_MAX") && atof(getenv("STREAMD_LIVE_MAX")) > 0)
        live_max = atof(getenv("STREAMD_LIVE_MAX"));
    char allow[INET_ADDRSTRLEN] = "";
    if (raw_port)
        inet_ntop(AF_INET, &raw_allow, allow, sizeof allow);
    fprintf(stderr, "streamd: RTSP on port %d%s%s%s\n", rtsp_port, raw_port ? ", raw feed for " : "", allow,
            raw_port ? "" : "");
    load_auth(1);
    double restart_at = 0, backoff = 2, last_stat = now(), enc_since = now();
    if (enc_start())
        restart_at = now() + backoff;
    while (!stop_req) {
        struct pollfd pf[4 + MAX_CLIENTS];
        int np = 0, idx[MAX_CLIENTS];
        pf[np++] = (struct pollfd){lr, POLLIN, 0};
        pf[np++] = (struct pollfd){lw, POLLIN, 0};
        pf[np++] = (struct pollfd){enc_fd, POLLIN, 0};
        pf[np++] = (struct pollfd){ll, POLLIN, 0};
        for (int i = 0; i < MAX_CLIENTS; i++) {
            idx[i] = -1;
            if (C[i].kind == FREE)
                continue;
            idx[i] = np;
            pf[np++] = (struct pollfd){C[i].fd, (short)((C[i].closing ? 0 : POLLIN) | (bpend(&C[i].out) ? POLLOUT : 0)), 0};
        }
        int r = poll(pf, (nfds_t)np, J.busy_ch >= 0 ? 5 : 1000);   /* a JPEG capture is polled every 5 ms */
        if (r < 0 && errno != EINTR)
            break;
        double t = now();
        if (r > 0) {
            if (pf[0].revents & POLLIN)
                accept_one(lr, RTSP);
            if (lw >= 0 && pf[1].revents & POLLIN)
                accept_one(lw, RAW);
            if (ll >= 0 && pf[3].revents & POLLIN)
                accept_live(ll);
            if (enc_fd >= 0 && pf[2].revents & (POLLIN | POLLHUP | POLLERR)) {
                uint8_t tmp[65536];
                ssize_t n;
                while ((n = read(enc_fd, tmp, sizeof tmp)) > 0)
                    bput(&pipebuf, tmp, (size_t)n);
                for (;;) {
                    size_t l = rec_len(pipebuf.p + pipebuf.off, bpend(&pipebuf));
                    if (l == (size_t)-1) {
                        fprintf(stderr, "streamd: bad frame record from the encoder: restarting it\n");
                        kill(enc_pid, SIGTERM);
                        pipebuf.off = pipebuf.len = 0;
                        break;
                    }
                    if (!l)
                        break;
                    on_frame(pipebuf.p + pipebuf.off, l);
                    pipebuf.off += l;
                }
                if (n == 0) {   /* the encoder child exited */
                    close(enc_fd);
                    enc_fd = -1;
                    int st = 0;
                    waitpid(enc_pid, &st, 0);
                    enc_pid = 0;
                    fprintf(stderr, "streamd: encoder exited (%s %d) after %.0f s\n", WIFEXITED(st) ? "rc" : "signal",
                            WIFEXITED(st) ? WEXITSTATUS(st) : WTERMSIG(st), t - enc_since);
                    if (!fake) {
                        if (!WIFEXITED(st))
                            enc_force_cleanup(-1, -1, "recover");
                        enc_bufs_free();   /* after channels are uninited: never freed while enc.ko can write */
                    }
                    backoff = t - enc_since > 60 ? 2 : (backoff * 2 > 30 ? 30 : backoff * 2);
                    restart_at = t + backoff;
                    pipebuf.off = pipebuf.len = 0;
                    for (int ch = 0; ch < NCHAN; ch++)
                        S[ch].gop.off = S[ch].gop.len = 0;
                    for (int i = 0; i < MAX_CLIENTS; i++)
                        C[i].need_key = 1;
                }
            }
            for (int i = 0; i < MAX_CLIENTS; i++) {
                client *c = &C[i];
                if (idx[i] < 0 || c->kind == FREE)
                    continue;
                short ev = pf[idx[i]].revents;
                if (ev & POLLIN) {
                    uint8_t tmp[4096];
                    ssize_t n = recv(c->fd, tmp, sizeof tmp, 0);
                    if (n <= 0) {
                        drop(c, n == 0 ? "disconnected" : "error");
                        continue;
                    }
                    if (c->kind == RAW || c->kind == LIVE || c->kind == SNAP)
                        continue;   /* the raw feed, live views and snapshots ignore input */
                    if (bpend(&c->in) + (size_t)n > 16384) {
                        drop(c, "request too large");
                        continue;
                    }
                    bput(&c->in, tmp, (size_t)n);
                    rtsp_input(c);
                }
                if (ev & (POLLERR | POLLHUP) && !(ev & POLLIN)) {
                    drop(c, "hung up");
                    continue;
                }
            }
        }
        snap_poll();
        for (int i = 0; i < MAX_CLIENTS; i++) {   /* flush what is queued */
            client *c = &C[i];
            if (c->kind == FREE)
                continue;
            if ((c->kind == RTSP && !c->authed && t - c->since >= AUTH_TIMEOUT) ||
                (c->kind == PROBE && t - c->since >= 2)) {
                drop(c, "handshake timeout");
                continue;
            }
            while (bpend(&c->out)) {
                ssize_t n = send(c->fd, c->out.p + c->out.off, bpend(&c->out), MSG_NOSIGNAL | MSG_DONTWAIT);
                if (n > 0)
                    c->out.off += (size_t)n;
                else
                    break;
            }
            if (!bpend(&c->out) && c->out.cap > 262144)
                bfree(&c->out);
            if (c->closing && !bpend(&c->out))
                drop(c, "closed by the server");
        }
        for (int i = 0; i < MAX_CLIENTS; i++)
            if (C[i].kind == LIVE && !C[i].closing && t - C[i].since > live_max)
                C[i].closing = 1;   /* the page reconnects through the dashboard, which checks the login again */
        if (enc_fd < 0 && restart_at && t >= restart_at) {
            restart_at = 0, enc_since = t;
            if (enc_start()) {
                backoff = backoff * 2 > 30 ? 30 : backoff * 2;
                restart_at = t + backoff;
            }
        }
        if (t - last_stat >= 5) {
            load_auth(0);
            double dt = t - last_stat;
            write_status(status, dt);
            static int minute;
            if (++minute % 12 == 0)
                fprintf(stderr,
                        "streamd: ch0 %.1f fps %.0f kbit/s, ch1 %.1f fps %.0f kbit/s, %d rtsp (%d+%d) + %d raw + %d live clients\n",
                        (S[0].frames_total - S[0].f0) / dt, (S[0].bytes_total - S[0].b0) * 8 / dt / 1000,
                        (S[1].frames_total - S[1].f0) / dt, (S[1].bytes_total - S[1].b0) * 8 / dt / 1000,
                        count(RTSP), playing_on(0), playing_on(1), count(RAW), count(LIVE));
            for (int ch = 0; ch < NCHAN; ch++)
                S[ch].f0 = S[ch].frames_total, S[ch].b0 = S[ch].bytes_total;
            last_stat = t;
        }
    }
    fprintf(stderr, "streamd: stopping\n");
    if (enc_pid > 0) {
        kill(enc_pid, SIGTERM);
        int st = 0, reaped = 0;
        for (int i = 0; i < 30; i++) {
            if (waitpid(enc_pid, &st, WNOHANG) > 0) {
                reaped = 1;
                break;
            }
            usleep(100000);
        }
        if (!reaped) {
            kill(enc_pid, SIGKILL);
            waitpid(enc_pid, &st, 0);
        }
        enc_pid = 0;
        if (!fake && (!reaped || !WIFEXITED(st)))
            enc_force_cleanup(-1, -1, "recover");
    }
    if (!fake)
        enc_bufs_free();
    for (int i = 0; i < MAX_CLIENTS; i++)
        if (C[i].kind != FREE)
            drop(&C[i], "server stopping");
    snap_close();
    if (live_path)
        unlink(live_path);
    return 0;
}
