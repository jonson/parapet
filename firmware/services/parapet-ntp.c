/*
 * parapet-ntp: minimal SNTP v4 client (RFC 4330) for camera time sync.
 *
 *   parapet-ntp [-s] [-p PORT] [-t TIMEOUT_MS] [-o STATUS_FILE] [SERVER ...]
 *
 * Queries one or more NTP servers (defaulting to the IPv4 default gateway from /proc/net/route)
 * over UDP, validates the SNTP v4 reply (origin timestamp, stratum 1..15, LI != 3, server mode),
 * computes clock offset and RTT, optionally steps CLOCK_REALTIME (-s), and writes a machine-
 * readable status file (-o) atomically for the dashboard and diagnostics.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define NTP_EPOCH_DELTA 2208988800ULL /* 1900-01-01 to 1970-01-01 */

typedef struct {
    int64_t sec; /* NTP seconds (since 1900) */
    uint32_t frac;
} ntp_ts;

static uint32_t be32_get(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void be32_put(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static ntp_ts now_ntp(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ntp_ts r;
    r.sec = (int64_t)ts.tv_sec + (int64_t)NTP_EPOCH_DELTA;
    r.frac = (uint32_t)(((uint64_t)ts.tv_nsec << 32) / 1000000000ULL);
    return r;
}

static double ntp_diff_sec(ntp_ts a, ntp_ts b)
{
    double ds = (double)(a.sec - b.sec);
    double df = ((double)a.frac - (double)b.frac) / 4294967296.0;
    return ds + df;
}

static void fmt_utc(time_t t, char *out, size_t cap)
{
    struct tm tm;
    if (!gmtime_r(&t, &tm)) {
        out[0] = 0;
        return;
    }
    strftime(out, cap, "%Y-%m-%dT%H:%M:%SZ", &tm);
}

static int default_gateway(char *out, size_t cap)
{
    FILE *f = fopen("/proc/net/route", "r");
    if (!f)
        return -1;
    char line[256];
    int found = 0;
    if (fgets(line, sizeof line, f)) {
        while (fgets(line, sizeof line, f)) {
            char iface[32];
            unsigned long dest = 1, gw = 0, flags = 0;
            if (sscanf(line, "%31s %lx %lx %lx", iface, &dest, &gw, &flags) == 4 && dest == 0 && (flags & 0x2)) {
                struct in_addr a;
                a.s_addr = (uint32_t)gw;
                if (inet_ntop(AF_INET, &a, out, (socklen_t)cap)) {
                    found = 1;
                    if (!strcmp(iface, "wlan0"))
                        break;
                }
            }
        }
    }
    fclose(f);
    return found ? 0 : -1;
}

static void read_prev_sync(const char *path, char *prev_utc, size_t utc_cap, char *prev_epoch, size_t ep_cap)
{
    prev_utc[0] = 0;
    prev_epoch[0] = 0;
    if (!path)
        return;
    FILE *f = fopen(path, "r");
    if (!f)
        return;
    char line[128];
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = 0;
        if (!strncmp(line, "SYNCED_UTC=", 11))
            snprintf(prev_utc, utc_cap, "%.*s", (int)(utc_cap - 1), line + 11);
        else if (!strncmp(line, "SYNCED_EPOCH=", 13))
            snprintf(prev_epoch, ep_cap, "%.*s", (int)(ep_cap - 1), line + 13);
    }
    fclose(f);
}

static int write_status(const char *path, const char *content)
{
    if (!path)
        return 0;
    char tmp[520];
    if (snprintf(tmp, sizeof tmp, "%s.tmp", path) >= (int)sizeof tmp)
        return -1;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0)
        return -1;
    size_t len = strlen(content), off = 0;
    while (off < len) {
        ssize_t n = write(fd, content + off, len - off);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            close(fd);
            unlink(tmp);
            return -1;
        }
        off += (size_t)n;
    }
    if (close(fd) != 0 || rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

typedef struct {
    int ok;
    int stratum;
    double offset_s;
    double rtt_s;
    struct timespec target_utc;
    char err[96];
} ntp_result;

static void query_one(const char *server, int port, int timeout_ms, ntp_result *res)
{
    memset(res, 0, sizeof *res);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);

    if (inet_pton(AF_INET, server, &sa.sin_addr) != 1) {
        struct addrinfo hints, *ai = NULL;
        memset(&hints, 0, sizeof hints);
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_DGRAM;
        if (getaddrinfo(server, NULL, &hints, &ai) != 0 || !ai) {
            snprintf(res->err, sizeof res->err, "resolve failed");
            return;
        }
        sa.sin_addr = ((struct sockaddr_in *)ai->ai_addr)->sin_addr;
        freeaddrinfo(ai);
    }

    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        snprintf(res->err, sizeof res->err, "socket failed");
        return;
    }
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
        snprintf(res->err, sizeof res->err, "connect failed");
        close(fd);
        return;
    }

    uint8_t req[48];
    memset(req, 0, sizeof req);
    req[0] = 0x23; /* LI=0, VN=4, Mode=3 (client) */
    ntp_ts t1 = now_ntp();
    be32_put(req + 40, (uint32_t)t1.sec);
    be32_put(req + 44, t1.frac);

    if (send(fd, req, sizeof req, 0) != (ssize_t)sizeof req) {
        snprintf(res->err, sizeof res->err, "send failed");
        close(fd);
        return;
    }

    uint8_t rep[64];
    ssize_t n = recv(fd, rep, sizeof rep, 0);
    ntp_ts t4 = now_ntp();
    close(fd);

    if (n < 48) {
        snprintf(res->err, sizeof res->err, n < 0 ? "timeout or unreachable" : "short reply");
        return;
    }
    uint8_t li = (rep[0] >> 6) & 0x03;
    uint8_t mode = rep[0] & 0x07;
    uint8_t stratum = rep[1];
    if (mode != 4 && mode != 5) {
        snprintf(res->err, sizeof res->err, "unexpected mode %u", mode);
        return;
    }
    if (li == 3 || stratum == 0 || stratum >= 16) {
        snprintf(res->err, sizeof res->err, "server unsynchronized (stratum %u, li %u)", stratum, li);
        return;
    }
    if (memcmp(rep + 24, req + 40, 8) != 0) {
        snprintf(res->err, sizeof res->err, "origin timestamp mismatch");
        return;
    }

    ntp_ts t2 = {(int64_t)be32_get(rep + 32), be32_get(rep + 36)};
    ntp_ts t3 = {(int64_t)be32_get(rep + 40), be32_get(rep + 44)};
    if (t3.sec < (int64_t)NTP_EPOCH_DELTA) {
        snprintf(res->err, sizeof res->err, "server time before 1970");
        return;
    }

    double offset = (ntp_diff_sec(t2, t1) + ntp_diff_sec(t3, t4)) * 0.5;
    double rtt = ntp_diff_sec(t4, t1) - ntp_diff_sec(t3, t2);
    if (rtt < 0.0)
        rtt = 0.0;

    /* target Unix time = t4_unix + offset */
    double t4_unix = (double)(t4.sec - (int64_t)NTP_EPOCH_DELTA) + ((double)t4.frac / 4294967296.0);
    double target = t4_unix + offset;
    if (target < 0.0) {
        snprintf(res->err, sizeof res->err, "invalid target time");
        return;
    }
    int64_t sec = (int64_t)target;
    long nsec = (long)((target - (double)sec) * 1e9);
    if (nsec < 0) {
        nsec += 1000000000L;
        sec -= 1;
    } else if (nsec >= 1000000000L) {
        nsec -= 1000000000L;
        sec += 1;
    }

    res->ok = 1;
    res->stratum = stratum;
    res->offset_s = offset;
    res->rtt_s = rtt;
    res->target_utc.tv_sec = (time_t)sec;
    res->target_utc.tv_nsec = nsec;
}

int main(int argc, char **argv)
{
    int do_set = 0;
    int port = 123;
    int timeout_ms = 3000;
    const char *status_path = NULL;

    int opt;
    while ((opt = getopt(argc, argv, "sp:t:o:")) != -1) {
        switch (opt) {
        case 's':
            do_set = 1;
            break;
        case 'p':
            port = atoi(optarg);
            break;
        case 't':
            timeout_ms = atoi(optarg);
            break;
        case 'o':
            status_path = optarg;
            break;
        default:
            fprintf(stderr, "usage: parapet-ntp [-s] [-p PORT] [-t TIMEOUT_MS] [-o STATUS_FILE] [SERVER ...]\n");
            return 2;
        }
    }
    if (port <= 0 || port > 65535)
        port = 123;
    if (timeout_ms < 100)
        timeout_ms = 100;
    if (timeout_ms > 15000)
        timeout_ms = 15000;

    char gw_buf[32] = {0};
    const char *servers[8];
    int nservers = 0;
    for (int i = optind; i < argc && nservers < 8; i++) {
        if (argv[i][0])
            servers[nservers++] = argv[i];
    }
    if (nservers == 0) {
        if (default_gateway(gw_buf, sizeof gw_buf) == 0 && gw_buf[0]) {
            servers[nservers++] = gw_buf;
        }
    }

    char prev_utc[32], prev_epoch[32];
    read_prev_sync(status_path, prev_utc, sizeof prev_utc, prev_epoch, sizeof prev_epoch);

    time_t try_now = time(NULL);
    char last_err[96] = "no NTP server or default gateway";
    const char *tried = nservers > 0 ? servers[0] : "";

    for (int i = 0; i < nservers; i++) {
        ntp_result r;
        tried = servers[i];
        query_one(servers[i], port, timeout_ms, &r);
        if (!r.ok) {
            snprintf(last_err, sizeof last_err, "%s", r.err);
            fprintf(stderr, "ntp: %s failed: %s\n", servers[i], r.err);
            continue;
        }
        if (do_set) {
            if (clock_settime(CLOCK_REALTIME, &r.target_utc) != 0) {
                snprintf(last_err, sizeof last_err, "clock_settime: %s", strerror(errno));
                fprintf(stderr, "ntp: %s failed: %s\n", servers[i], last_err);
                continue;
            }
        }
        char utc[32];
        fmt_utc(r.target_utc.tv_sec, utc, sizeof utc);
        double off_ms = r.offset_s * 1000.0;
        double rtt_ms = r.rtt_s * 1000.0;
        fprintf(stderr, "ntp: synced %s stratum=%d offset=%.1fms rtt=%.1fms utc=%s%s\n",
                servers[i], r.stratum, off_ms, rtt_ms, utc, do_set ? "" : " (dry-run)");
        char out[512];
        snprintf(out, sizeof out,
                 "STATE=synced\nSERVER=%s\nSTRATUM=%d\nOFFSET_MS=%.1f\nRTT_MS=%.1f\n"
                 "SYNCED_UTC=%s\nSYNCED_EPOCH=%lld\nLAST_TRY_EPOCH=%lld\nERROR=\n",
                 servers[i], r.stratum, off_ms, rtt_ms, utc,
                 (long long)r.target_utc.tv_sec, (long long)r.target_utc.tv_sec);
        write_status(status_path, out);
        return 0;
    }

    char out[512];
    snprintf(out, sizeof out,
             "STATE=unsynced\nSERVER=%s\nSTRATUM=0\nOFFSET_MS=\nRTT_MS=\n"
             "SYNCED_UTC=%s\nSYNCED_EPOCH=%s\nLAST_TRY_EPOCH=%lld\nERROR=%s\n",
             tried, prev_utc, prev_epoch, (long long)try_now, last_err);
    write_status(status_path, out);
    return 1;
}
