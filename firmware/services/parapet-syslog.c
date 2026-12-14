/*
 * parapet-syslog: lightweight RFC 3164 UDP syslog forwarder for LAN collectors.
 *
 *   parapet-syslog -t RUNDIR -h HOST [-p PORT] [-i POLL_MS] [-a]
 *
 * Tails Parapet's local RAM logs in RUNDIR without altering or replacing them, handles
 * log rotation/truncation cleanly, redacts secret patterns, and forwards lines over UDP
 * (non-blocking / fire-and-forget so an unreachable collector never stalls the camera).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig)
{
    (void)sig;
    g_stop = 1;
}

typedef struct {
    const char *file;
    const char *tag;
    ino_t ino;
    off_t off;
    int seen;
} watch_t;

static watch_t WATCHES[] = {
    {"boot.log", "parapet-boot", 0, 0, 0},
    {"replay.log", "parapet-replay", 0, 0, 0},
    {"serve.log", "parapet-streamd", 0, 0, 0},
    {"webd.log", "parapet-webd", 0, 0, 0},
    {"ntp.log", "parapet-ntp", 0, 0, 0},
    {"wd.log", "parapet-wd", 0, 0, 0},
    {"udhcpc.log", "udhcpc", 0, 0, 0},
    {"dropbear.log", "dropbear", 0, 0, 0},
};

#define NWATCH (sizeof(WATCHES) / sizeof(WATCHES[0]))

static int has_secret(const char *s)
{
    static const char *const needles[] = {
        "SHADOW=", "RTSP_HA1=", "RTSP_PASS=", "psk=", "wpa_passphrase", "PRIVATE KEY", "$6$", "Bearer ", "token=",
    };
    for (size_t i = 0; i < sizeof(needles) / sizeof(needles[0]); i++) {
        if (strstr(s, needles[i]))
            return 1;
    }
    return 0;
}

static int resolve_dest(const char *host, int port, struct sockaddr_in *sa)
{
    memset(sa, 0, sizeof *sa);
    sa->sin_family = AF_INET;
    sa->sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &sa->sin_addr) == 1)
        return 0;
    struct addrinfo hints, *ai = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host, NULL, &hints, &ai) != 0 || !ai)
        return -1;
    sa->sin_addr = ((struct sockaddr_in *)ai->ai_addr)->sin_addr;
    freeaddrinfo(ai);
    return 0;
}

static void send_line(int sock, const struct sockaddr_in *dst, const char *host, const char *tag, const char *line)
{
    if (!line[0])
        return;
    const char *msg = has_secret(line) ? "[redacted]" : line;
    int sev = 6; /* info */
    if (strstr(msg, "FAIL") || strstr(msg, "REBOOT") || strstr(msg, "error") || strstr(msg, "ERROR"))
        sev = 3; /* err */
    else if (strstr(msg, "warn") || strstr(msg, "WARN") || strstr(msg, "stalled") || strstr(msg, "lost"))
        sev = 4; /* warning */
    int pri = 3 * 8 + sev; /* LOG_DAEMON (3) */

    time_t now = time(NULL);
    struct tm tm;
    char ts[32] = "Jan  1 00:00:00";
    if (localtime_r(&now, &tm))
        strftime(ts, sizeof ts, "%b %e %H:%M:%S", &tm);

    char pkt[1024];
    int n = snprintf(pkt, sizeof pkt, "<%d>%s %s %s: ", pri, ts, host, tag);
    if (n < 0 || n >= (int)sizeof pkt - 1)
        return;
    size_t pos = (size_t)n;
    for (size_t i = 0; msg[i] && pos < sizeof pkt - 1; i++) {
        unsigned char ch = (unsigned char)msg[i];
        pkt[pos++] = (ch >= 0x20 && ch < 0x7f) ? (char)ch : ' ';
    }
    pkt[pos] = 0;
    ssize_t r = sendto(sock, pkt, pos, MSG_DONTWAIT, (const struct sockaddr *)dst, sizeof *dst);
    (void)r;
}

static void poll_watch(watch_t *w, const char *run_dir, int sock, const struct sockaddr_in *dst,
                       const char *host, int from_start)
{
    char path[512];
    snprintf(path, sizeof path, "%s/%s", run_dir, w->file);
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return;

    if (!w->seen) {
        w->seen = 1;
        w->ino = st.st_ino;
        if (from_start) {
            w->off = 0;
        } else if (strcmp(w->file, "boot.log") == 0) {
            w->off = st.st_size > 4096 ? st.st_size - 4096 : 0;
        } else {
            w->off = st.st_size;
            return;
        }
    } else if (st.st_ino != w->ino || st.st_size < w->off) {
        /* Log rotated or truncated by setup.sh */
        w->ino = st.st_ino;
        w->off = 0;
    }

    if (st.st_size <= w->off)
        return;

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return;
    if (lseek(fd, w->off, SEEK_SET) < 0) {
        close(fd);
        return;
    }

    char buf[4096];
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0)
        return;
    buf[n] = 0;

    /* Only consume complete newline-terminated lines (unless buffer full) */
    char *cur = buf;
    char *nl;
    ssize_t consumed = 0;
    while ((nl = strchr(cur, '\n')) != NULL) {
        *nl = 0;
        size_t len = (size_t)(nl - cur);
        if (len > 0 && cur[len - 1] == '\r')
            cur[len - 1] = 0;
        send_line(sock, dst, host, w->tag, cur);
        consumed = (nl - buf) + 1;
        cur = nl + 1;
    }
    if (consumed == 0 && n == (ssize_t)(sizeof buf - 1)) {
        send_line(sock, dst, host, w->tag, buf);
        consumed = n;
    }
    w->off += consumed;
}

int main(int argc, char **argv)
{
    const char *run_dir = "/tmp/parapet";
    const char *host = NULL;
    int port = 514;
    int poll_ms = 1000;
    int from_start = 0;

    int opt;
    while ((opt = getopt(argc, argv, "t:h:p:i:a")) != -1) {
        switch (opt) {
        case 't': run_dir = optarg; break;
        case 'h': host = optarg; break;
        case 'p': port = atoi(optarg); break;
        case 'i': poll_ms = atoi(optarg); break;
        case 'a': from_start = 1; break;
        default:
            fprintf(stderr, "usage: parapet-syslog -t RUNDIR -h HOST [-p PORT] [-i POLL_MS] [-a]\n");
            return 2;
        }
    }
    if (!host || !host[0] || port <= 0 || port > 65535) {
        fprintf(stderr, "usage: parapet-syslog -t RUNDIR -h HOST [-p PORT] [-i POLL_MS] [-a]\n");
        return 2;
    }
    if (poll_ms < 50) poll_ms = 50;
    if (poll_ms > 10000) poll_ms = 10000;

    setvbuf(stderr, NULL, _IOLBF, 0);
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);

    int sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (sock < 0) {
        perror("syslog: socket");
        return 1;
    }

    struct sockaddr_in dst;
    int resolved = (resolve_dest(host, port, &dst) == 0);
    if (!resolved)
        fprintf(stderr, "syslog: initial resolve of %s failed (will retry)\n", host);
    else
        fprintf(stderr, "syslog: forwarding %s -> %s:%d\n", run_dir, host, port);

    char hname[64] = "parapet";
    if (gethostname(hname, sizeof hname - 1) == 0 && hname[0])
        hname[sizeof hname - 1] = 0;

    struct timespec slp = {poll_ms / 1000, (long)(poll_ms % 1000) * 1000000L};
    int retry_ticks = 0;

    while (!g_stop) {
        if (!resolved) {
            if (++retry_ticks >= 10) {
                retry_ticks = 0;
                resolved = (resolve_dest(host, port, &dst) == 0);
            }
        }
        if (resolved) {
            if (gethostname(hname, sizeof hname - 1) == 0 && hname[0])
                hname[sizeof hname - 1] = 0;
            for (size_t i = 0; i < NWATCH; i++)
                poll_watch(&WATCHES[i], run_dir, sock, &dst, hname, from_start);
        }
        nanosleep(&slp, NULL);
    }

    close(sock);
    return 0;
}
