/* Single-channel diagnostic encoder for an already initialized pipeline.
 * The production stream server owns the encoder during normal operation. */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define VMM_ALLOC 0xc0506d0au
#define VMM_MAP 0xc0506d14u
#define ENC_BUFSIZE 0xc0145402u
#define ENC_SETBUF 0xc01c5403u
#define ENC_ATTR 0xc0785405u
#define ENC_RC 0xc06c540cu
#define ENC_START 0xc0045407u
#define ENC_STOP 0xc0045408u
#define ENC_RELEASE 0xc004540au
#define ENC_UNINIT 0xc0105404u /* hhe_chn_uninit(word0); ipc never calls it (keeps channels for reuse) */
#define MP_BIND 0xc0104d00u
#define MP_UNBIND 0xc0084d02u
#define MP_QUERY 0xc1a04d06u /* blocking (timeout) */

#include "encoder.h"

static int fenc = -1, fmp = -1, fvmm = -1, fmem = -1, inited, started, bound;
static volatile sig_atomic_t stop_req;
static void on_stop(int sig) { (void)sig; stop_req = 1; }

static void unhex(const char *h, uint8_t *o, size_t n)
{
    for (size_t i = 0; i < n; i++) { unsigned v; sscanf(h + 2 * i, "%2x", &v); o[i] = (uint8_t)v; }
}
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static int xio(int fd, unsigned long req, void *arg, const char *what)
{
    int r = ioctl(fd, req, arg);
    fprintf(stderr, "TAP ioctl %s 0x%08lx -> %d\n", what, req, r);
    return r;
}
static void cleanup(void)
{
    uint32_t a[4];
    if (bound) { a[0] = 4; a[1] = 0; xio(fmp, MP_UNBIND, a, "unbind"); bound = 0; }
    if (started) { a[0] = 0; xio(fenc, ENC_STOP, a, "stop"); started = 0; }
    /* our vmm buffer is freed when this process exits: the channel must not keep pointing at it, and
     * hhe_chn_init refuses an initialised channel (0x81024080), so ipc could not start ch0 later */
    if (inited) { uint32_t u[4] = {0, 0, 0, 0}; xio(fenc, ENC_UNINIT, u, "uninit"); inited = 0; }
}

#ifdef TAP_TEST
static void cleanup_test(void) { fprintf(stderr, "TAP cleanup (unbind, stop, uninit)\n"); }
static int tap_run(int frames)
{
    static uint8_t nal[200] = {0, 0, 0, 1, 0x65};
    int got = 0; double t0 = now();
    while ((!frames || got < frames) && !stop_req) {
        struct timespec ts = {0, 66000000}; nanosleep(&ts, 0);
        if (fwrite(nal, 1, sizeof nal, stdout) != sizeof nal || fflush(stdout)) { fprintf(stderr, "TAP client gone\n"); break; }
        got++;
    }
    fprintf(stderr, "TAP frames=%d misses=0 in %.2fs rc=0%s\n", got, now() - t0, stop_req ? " (signal)" : "");
    cleanup_test();
    return 0;
}
#else
static int tap_run(int frames)
{
    fvmm = open("/dev/vmm_userdev", O_RDWR); fenc = open("/dev/enc", O_RDONLY);
    fmp = open("/dev/media_process", O_RDONLY); fmem = open("/dev/mem", O_RDONLY | O_SYNC);
    fprintf(stderr, "TAP open vmm=%d enc=%d mp=%d mem=%d\n", fvmm, fenc, fmp, fmem);
    if (fvmm < 0 || fenc < 0 || fmp < 0 || fmem < 0) return 2;

    uint32_t q[5] = {0, 1, 2304, 1296, 0};
    if (xio(fenc, ENC_BUFSIZE, q, "bufsize") || !q[1] || q[1] > 0x800000) return 3;
    uint32_t size = q[1];
    uint8_t v[80]; memset(v, 0, sizeof v);
    uint32_t *vw = (uint32_t *)v; vw[2] = 8; vw[3] = size; memcpy(v + 28, "tap-ch-0", 8);
    if (xio(fvmm, VMM_ALLOC, v, "vmm-alloc")) return 4;
    vw[6] = 0x103;
    if (xio(fvmm, VMM_MAP, v, "vmm-map")) return 5;
    fprintf(stderr, "TAP buffer phys=%08x uva=%08x size=%x\n", vw[0], vw[5], size);

    uint32_t sb[7] = {0, vw[0], vw[5], size, 2304, 1296, 0};  /* {chn, phys, uva, size, w, h, 0} → hhe_chn_init */
    if (xio(fenc, ENC_SETBUF, sb, "setbuf")) return 6;
    inited = 1;
    uint8_t attr[120], rc[108];
    unhex(ATTR_HEX, attr, sizeof attr); unhex(RC_HEX, rc, sizeof rc);
    if (xio(fenc, ENC_ATTR, attr, "attr") || xio(fenc, ENC_RC, rc, "rc")) { cleanup(); return 7; }
    uint32_t c0[1] = {0};
    if (xio(fenc, ENC_START, c0, "start")) { cleanup(); return 8; }
    started = 1;
    uint32_t bind[4] = {2, 0, 4, 0};
    if (xio(fmp, MP_BIND, bind, "bind")) { cleanup(); return 9; }
    bound = 1;

    int got = 0, misses = 0, rcode = 0, gone = 0; double t0 = now();
    while ((!frames || got < frames) && misses < 100 && !stop_req && !gone) {
        uint32_t d[104]; memset(d, 0, sizeof d); d[0] = 4;
        int r = ioctl(fmp, MP_QUERY, d);
        if (r) { misses++; continue; }
        misses = 0;
        uint32_t phys = d[6], len = d[8], n = d[4];
        if (!phys || !len || len > 0x400000 || n > 20) {
            fprintf(stderr, "TAP bad descriptor phys=%08x len=%u n=%u\n", phys, len, n); rcode = 10; break;
        }
        uint32_t base = phys & ~0xfffu, off = phys - base, mlen = (off + len + 0xfff) & ~0xfffu;
        uint8_t *m = mmap(0, mlen, PROT_READ, MAP_SHARED, fmem, base);
        if (m == MAP_FAILED) { fprintf(stderr, "TAP mmap /dev/mem %08x failed\n", base); rcode = 11; }
        else {
            for (uint32_t i = 0; i < n; i++) {       /* NAL table: {type, phys, uva, len} from +0x30 */
                uint32_t nphys = d[12 + 4 * i + 1], nlen = d[12 + 4 * i + 3];
                if (nphys < phys || nphys - phys + nlen > len) { rcode = 12; break; }
                if (fwrite(m + off + (nphys - phys), 1, nlen, stdout) != nlen) { gone = 1; break; }
            }
            munmap(m, mlen);
            if (!frames && fflush(stdout)) gone = 1;   /* serve mode: one frame per flush (latency) */
        }
        uint32_t ch[1] = {0};
        ioctl(fenc, ENC_RELEASE, ch);
        if (got < 3 || got % 30 == 0)
            fprintf(stderr, "TAP frame %d t=%.3f type=%u nals=%u len=%u pts=%u\n", got, now() - t0, d[5], n, len, d[10]);
        got++;
        if (rcode) break;
    }
    fflush(stdout);
    fprintf(stderr, "TAP frames=%d misses=%d in %.2fs rc=%d%s%s\n", got, misses, now() - t0, rcode,
            gone ? " (client gone)" : "", stop_req ? " (signal)" : "");
    cleanup();
    if (!frames) return rcode ? rcode : (misses >= 100 ? 13 : 0);
    return rcode ? rcode : (got == frames ? 0 : 13);
}
#endif

/* serve PORT ALLOW_IP: one client at a time; the child streams with stdout = the socket. */
static pid_t child;
static int serve(int port, const char *allow)
{
    struct in_addr ok;
    if (port < 1024 || port > 65535 || inet_pton(AF_INET, allow, &ok) != 1) { fprintf(stderr, "SERVE bad args\n"); return 20; }
    int ls = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a; memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_port = htons((uint16_t)port);
    if (ls < 0 || bind(ls, (struct sockaddr *)&a, sizeof a) || listen(ls, 1)) { perror("SERVE listen"); return 21; }
    fprintf(stderr, "SERVE listening on :%d, client allowed: %s\n", port, allow);
    for (unsigned n = 1; !stop_req; n++) {
        struct sockaddr_in peer; socklen_t pl = sizeof peer;
        int c = accept(ls, (struct sockaddr *)&peer, &pl);
        if (c < 0) { if (errno == EINTR) continue; perror("SERVE accept"); return 22; }
        char ip[INET_ADDRSTRLEN]; inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof ip);
        if (peer.sin_addr.s_addr != ok.s_addr) { fprintf(stderr, "SERVE refused %s\n", ip); close(c); continue; }
        fprintf(stderr, "SERVE client %u from %s\n", n, ip);
        child = fork();
        if (child == 0) {
            close(ls); dup2(c, 1); close(c);
            _exit(tap_run(0));
        }
        close(c);
        int st = 0;
        while (waitpid(child, &st, 0) < 0 && errno == EINTR)
            if (stop_req) kill(child, SIGTERM);
        fprintf(stderr, "SERVE client %u done: child rc %d\n", n, WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st));
        child = 0;
    }
    close(ls);
    fprintf(stderr, "SERVE stopped\n");
    return 0;
}

int main(int argc, char **argv)
{
    struct sigaction sa; memset(&sa, 0, sizeof sa); sa.sa_handler = on_stop;   /* no SA_RESTART: ioctl/accept wake */
    sigaction(SIGTERM, &sa, 0); sigaction(SIGINT, &sa, 0); sigaction(SIGHUP, &sa, 0);
    signal(SIGPIPE, SIG_IGN);   /* a gone client shows up as a write error, not a kill */
    if (argc > 1 && !strcmp(argv[1], "serve")) return serve(argc > 2 ? atoi(argv[2]) : 0, argc > 3 ? argv[3] : "");
    int frames = argc > 1 ? atoi(argv[1]) : 30;
    if (frames < 1 || frames > 3000) frames = 30;
    return tap_run(frames);
}
