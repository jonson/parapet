/*
 * parapet-mdns: minimal mDNS responder.
 *
 *   parapet-mdns -n NAME -i IFNAME [-a ADDR] [-H HTTP_PORT] [-R RTSP_PORT]
 *                [-p PORT] [-g GROUP] [-G GROUP_PORT]
 *
 * Answers, on the LAN only (station mode; setup.sh never starts it while the setup hotspot is up):
 *   NAME.local                      A      the address of IFNAME (re-read every few seconds; a new lease re-announces)
 *   _services._dns-sd._udp.local    PTR    _http._tcp, _rtsp._tcp
 *   _http._tcp.local                PTR    NAME._http._tcp.local          SRV HTTP_PORT, TXT path=/
 *   _rtsp._tcp.local                PTR    NAME._rtsp._tcp.local          SRV RTSP_PORT, TXT path=/ch0
 * Queries from port 5353 get multicast answers (or unicast for the QU bit); others are legacy unicast (RFC 6762
 * 6.7: the ID and question echoed, TTL 10). Starts with two announcements, ends with a goodbye (TTL 0) on SIGTERM.
 * No probing/conflict resolution: the name is the one the operator chose for DHCP.
 *
 * -a, -p, -g, -G are for tests: fixed address, another listen port, and where multicast output goes.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MDNS_PORT 5353
#define TTL_HOST 120
#define TTL_OTHER 4500
#define PKT_MAX 1500
#define T_A 1
#define T_PTR 12
#define T_TXT 16
#define T_SRV 33
#define T_ANY 255

static volatile sig_atomic_t g_stop;
static void on_sig(int s) { (void)s; g_stop = 1; }

static struct {
    const char *name, *ifname;
    char host[80]; /* NAME.local */
    unsigned http, rtsp, port, gport;
    struct in_addr addr, group;
    int fixed_addr, fd;
} C;

enum { HTTP, RTSP, SERVICE_COUNT };
static const char *const SVC[SERVICE_COUNT] = {[HTTP] = "_http._tcp.local", [RTSP] = "_rtsp._tcp.local"};
static const char *META = "_services._dns-sd._udp.local";

static time_t now_s(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec;
}

/* ---------------------------------------------------------------- names */
/* decode a (possibly compressed) name at *off into dotted text; -1 on malformed. *off advances past it. */
static int get_name(const uint8_t *p, size_t len, size_t *off, char *out, size_t cap)
{
    size_t o = *off, n = 0;
    int jumped = 0, hops = 0;
    for (;;) {
        if (o >= len)
            return -1;
        uint8_t l = p[o];
        if ((l & 0xc0) == 0xc0) {
            if (o + 1 >= len || ++hops > 16)
                return -1;
            if (!jumped)
                *off = o + 2;
            jumped = 1;
            o = ((size_t)(l & 0x3f) << 8) | p[o + 1];
            continue;
        }
        if (l & 0xc0)
            return -1;
        o++;
        if (!l)
            break;
        if (o + l > len || n + l + 2 > cap)
            return -1;
        if (n)
            out[n++] = '.';
        memcpy(out + n, p + o, l);
        n += l;
        o += l;
    }
    if (!jumped)
        *off = o;
    out[n] = 0;
    return 0;
}

static int put_name(uint8_t *p, size_t *off, const char *name)
{
    size_t o = *off;
    while (*name) {
        const char *dot = strchr(name, '.');
        size_t l = dot ? (size_t)(dot - name) : strlen(name);
        if (!l || l > 63 || o + l + 2 > PKT_MAX)
            return -1;
        p[o++] = (uint8_t)l;
        memcpy(p + o, name, l);
        o += l;
        name += l + (dot ? 1 : 0);
    }
    if (o + 1 > PKT_MAX)
        return -1;
    p[o++] = 0;
    *off = o;
    return 0;
}

/* ---------------------------------------------------------------- records */
typedef struct {
    uint8_t buf[PKT_MAX];
    size_t len;
    int an, ar, err;
} pkt;

static void put16(pkt *k, unsigned v)
{
    if (k->len + 2 > PKT_MAX) { k->err = 1; return; }
    k->buf[k->len++] = (uint8_t)(v >> 8), k->buf[k->len++] = (uint8_t)v;
}

static void put32(pkt *k, uint32_t v) { put16(k, v >> 16), put16(k, v & 0xffff); }

/* one resource record; rdata built by kind. flush: cache-flush bit (unique records, multicast only) */
static void rr(pkt *k, const char *owner, int type, int ttl, int flush, int svc)
{
    if (put_name(k->buf, &k->len, owner) < 0) { k->err = 1; return; }
    put16(k, (unsigned)type);
    put16(k, 1 | (flush ? 0x8000 : 0));
    put32(k, (uint32_t)ttl);
    size_t lenpos = k->len;
    put16(k, 0);
    if (k->err)
        return;
    char inst[160];
    switch (type) {
    case T_A:
        if (k->len + 4 > PKT_MAX) { k->err = 1; return; }
        memcpy(k->buf + k->len, &C.addr, 4);
        k->len += 4;
        break;
    case T_PTR:
        if (svc < 0) { /* meta: the service type */
            if (put_name(k->buf, &k->len, SVC[-svc - 1]) < 0) k->err = 1;
        } else {
            snprintf(inst, sizeof inst, "%s.%s", C.name, SVC[svc]);
            if (put_name(k->buf, &k->len, inst) < 0) k->err = 1;
        }
        break;
    case T_SRV:
        put16(k, 0), put16(k, 0), put16(k, svc == RTSP ? C.rtsp : C.http);
        if (put_name(k->buf, &k->len, C.host) < 0) k->err = 1;
        break;
    case T_TXT: {
        const char *path = svc == RTSP ? "path=/ch0" : "path=/";
        size_t len = strlen(path);
        if (k->len + len + 1 > PKT_MAX) { k->err = 1; return; }
        k->buf[k->len++] = (uint8_t)len;
        memcpy(k->buf + k->len, path, len);
        k->len += len;
        break;
    }
    }
    if (k->err)
        return;
    size_t rl = k->len - lenpos - 2;
    k->buf[lenpos] = (uint8_t)(rl >> 8), k->buf[lenpos + 1] = (uint8_t)rl;
}

/* the instance records of service svc (SRV + TXT), as answers or additionals */
static void inst_rrs(pkt *k, int svc, int ttl, int flush, int *count)
{
    char inst[160];
    snprintf(inst, sizeof inst, "%s.%s", C.name, SVC[svc]);
    rr(k, inst, T_SRV, ttl, flush, svc), (*count)++;
    rr(k, inst, T_TXT, ttl, flush, svc), (*count)++;
}

static void hdr(pkt *k, unsigned id)
{
    memset(k, 0, sizeof *k);
    put16(k, id), put16(k, 0x8400), put16(k, 0), put16(k, 0), put16(k, 0), put16(k, 0);
}

static void counts(pkt *k, int qd)
{
    k->buf[4] = 0, k->buf[5] = (uint8_t)qd;
    k->buf[6] = (uint8_t)(k->an >> 8), k->buf[7] = (uint8_t)k->an;
    k->buf[10] = (uint8_t)(k->ar >> 8), k->buf[11] = (uint8_t)k->ar;
}

static void send_to(const pkt *k, struct in_addr a, unsigned port)
{
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port), .sin_addr = a};
    if (!k->err && sendto(C.fd, k->buf, k->len, 0, (struct sockaddr *)&to, sizeof to) < 0)
        fprintf(stderr, "mdns: send: %s\n", strerror(errno));
}

/* everything we own, multicast: an announcement, or a goodbye with ttl 0 */
static void announce(int goodbye)
{
    pkt k;
    hdr(&k, 0);
    int t = goodbye ? 0 : 1;
    rr(&k, C.host, T_A, t * TTL_HOST, 1, 0), k.an++;
    for (int s = 0; s < SERVICE_COUNT; s++) {
        rr(&k, SVC[s], T_PTR, t * TTL_OTHER, 0, s), k.an++;
        inst_rrs(&k, s, t * TTL_OTHER, 1, &k.an);
        rr(&k, META, T_PTR, t * TTL_OTHER, 0, -s - 1), k.an++;
    }
    counts(&k, 0);
    send_to(&k, C.group, C.gport);
}

/* ---------------------------------------------------------------- queries */
static void handle(const uint8_t *p, size_t len, const struct sockaddr_in *from)
{
    if (len < 12)
        return;
    unsigned id = (unsigned)(p[0] << 8 | p[1]), flags = (unsigned)(p[2] << 8 | p[3]);
    if (flags & 0xf800) /* only standard queries */
        return;
    int qd = p[4] << 8 | p[5];
    size_t off = 12;
    int legacy = ntohs(from->sin_port) != MDNS_PORT, unicast = legacy;
    int want_a = 0, want_meta = 0, want_ptr[SERVICE_COUNT] = {0}, want_inst[SERVICE_COUNT] = {0};
    size_t q0 = off, q1 = off;
    for (int i = 0; i < qd; i++) {
        char q[256];
        if (get_name(p, len, &off, q, sizeof q) < 0 || off + 4 > len)
            return;
        unsigned type = (unsigned)(p[off] << 8 | p[off + 1]), cls = (unsigned)(p[off + 2] << 8 | p[off + 3]);
        off += 4;
        if (i == 0)
            q1 = off;
        if ((cls & 0x7fff) != 1 && (cls & 0x7fff) != 255)
            continue;
        if (cls & 0x8000)
            unicast = 1;
        if (!strcasecmp(q, C.host) && (type == T_A || type == T_ANY))
            want_a = 1;
        if (!strcasecmp(q, META) && (type == T_PTR || type == T_ANY))
            want_meta = 1;
        for (int s = 0; s < SERVICE_COUNT; s++) {
            char inst[160];
            snprintf(inst, sizeof inst, "%s.%s", C.name, SVC[s]);
            if (!strcasecmp(q, SVC[s]) && (type == T_PTR || type == T_ANY))
                want_ptr[s] = 1;
            if (!strcasecmp(q, inst) && (type == T_SRV || type == T_TXT || type == T_ANY))
                want_inst[s] = 1;
        }
    }
    int wanted = want_a || want_meta;
    for (int s = 0; s < SERVICE_COUNT; s++)
        wanted |= want_ptr[s] | want_inst[s];
    if (!wanted || !C.addr.s_addr)
        return;
    pkt k;
    hdr(&k, legacy ? id : 0);
    int qecho = legacy && qd >= 1;
    if (qecho) { /* legacy unicast: echo the first question */
        if (q1 - q0 > PKT_MAX - k.len)
            return;
        /* the question may use compression pointers into the query: re-encode it */
        char q[256];
        size_t o = q0;
        if (get_name(p, len, &o, q, sizeof q) < 0 || put_name(k.buf, &k.len, q) < 0)
            return;
        memcpy(k.buf + k.len, p + o, 4);
        k.len += 4;
    }
    int ttl_h = legacy ? 10 : TTL_HOST, ttl_o = legacy ? 10 : TTL_OTHER, fl = !legacy;
    int add_a = 0;
    if (want_meta)
        for (int s = 0; s < SERVICE_COUNT; s++)
            rr(&k, META, T_PTR, ttl_o, 0, -s - 1), k.an++;
    for (int s = 0; s < SERVICE_COUNT; s++) {
        if (want_ptr[s])
            rr(&k, SVC[s], T_PTR, ttl_o, 0, s), k.an++;
        if (want_inst[s])
            inst_rrs(&k, s, ttl_o, fl, &k.an), add_a = 1;
    }
    if (want_a)
        rr(&k, C.host, T_A, ttl_h, fl, 0), k.an++;
    for (int s = 0; s < SERVICE_COUNT; s++) /* additionals: what a browser needs next */
        if (want_ptr[s] && !want_inst[s])
            inst_rrs(&k, s, ttl_o, fl, &k.ar), add_a = 1;
    if (add_a && !want_a)
        rr(&k, C.host, T_A, ttl_h, fl, 0), k.ar++;
    counts(&k, qecho ? 1 : 0);
    if (unicast)
        send_to(&k, from->sin_addr, ntohs(from->sin_port));
    else
        send_to(&k, C.group, C.gport);
}

/* ---------------------------------------------------------------- interface */
static int if_addr(struct in_addr *a)
{
    if (C.fixed_addr) {
        *a = C.addr;
        return 0;
    }
    struct ifreq r;
    memset(&r, 0, sizeof r);
    snprintf(r.ifr_name, sizeof r.ifr_name, "%s", C.ifname);
    if (ioctl(C.fd, SIOCGIFADDR, &r) < 0)
        return -1;
    *a = ((struct sockaddr_in *)&r.ifr_addr)->sin_addr;
    return 0;
}

static void join(void)
{
    struct ip_mreq m = {.imr_multiaddr = C.group, .imr_interface = C.addr};
    if (!IN_MULTICAST(ntohl(C.group.s_addr)))
        return;
    setsockopt(C.fd, IPPROTO_IP, IP_DROP_MEMBERSHIP, &m, sizeof m);
    if (setsockopt(C.fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m) < 0)
        fprintf(stderr, "mdns: join %s: %s\n", inet_ntoa(C.group), strerror(errno));
    setsockopt(C.fd, IPPROTO_IP, IP_MULTICAST_IF, &C.addr, sizeof C.addr);
}

static int valid_name(const char *s)
{
    size_t n = strlen(s);
    if (!n || n > 63 || s[0] == '-' || s[n - 1] == '-')
        return 0;
    for (; *s; s++)
        if (!(isalnum((unsigned char)*s) || *s == '-'))
            return 0;
    return 1;
}

int main(int argc, char **argv)
{
    int o;
    C.http = 80, C.rtsp = 554, C.port = MDNS_PORT, C.gport = MDNS_PORT;
    inet_pton(AF_INET, "224.0.0.251", &C.group);
    while ((o = getopt(argc, argv, "n:i:a:H:R:p:g:G:")) != -1) {
        switch (o) {
        case 'n': C.name = optarg; break;
        case 'i': C.ifname = optarg; break;
        case 'a': C.fixed_addr = inet_pton(AF_INET, optarg, &C.addr) == 1; if (!C.fixed_addr) goto usage; break;
        case 'H': C.http = (unsigned)atoi(optarg); break;
        case 'R': C.rtsp = (unsigned)atoi(optarg); break;
        case 'p': C.port = (unsigned)atoi(optarg); break;
        case 'g': if (inet_pton(AF_INET, optarg, &C.group) != 1) goto usage; break;
        case 'G': C.gport = (unsigned)atoi(optarg); break;
        default: goto usage;
        }
    }
    if (!C.name || (!C.ifname && !C.fixed_addr) || !valid_name(C.name) || !C.http || C.http > 65535 || !C.rtsp ||
        C.rtsp > 65535 || !C.port || C.port > 65535 || !C.gport || C.gport > 65535)
        goto usage;
    snprintf(C.host, sizeof C.host, "%s.local", C.name);
    for (char *c = C.host; *c; c++)
        *c = (char)tolower((unsigned char)*c);
    C.fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    int one = 1, ttl = 255;
    setsockopt(C.fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    setsockopt(C.fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof ttl);
    struct sockaddr_in b = {.sin_family = AF_INET, .sin_port = htons((uint16_t)C.port)};
    if (C.fixed_addr && !IN_MULTICAST(ntohl(C.group.s_addr)))
        b.sin_addr = C.addr; /* tests: no multicast, listen on the given address only */
    if (bind(C.fd, (struct sockaddr *)&b, sizeof b) < 0) {
        fprintf(stderr, "mdns: bind %u: %s\n", C.port, strerror(errno));
        return 1;
    }
    struct sigaction sa = {.sa_handler = on_sig};
    sigaction(SIGTERM, &sa, NULL), sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
    struct in_addr cur = {0};
    if (if_addr(&cur) == 0 && !C.fixed_addr)
        C.addr = cur;
    time_t t_addr = now_s(), t_ann = 0;
    int announced = 0;
    if (C.addr.s_addr)
        join();
    fprintf(stderr, "mdns: %s on %s (%s)\n", C.host, C.ifname ? C.ifname : "-", inet_ntoa(C.addr));
    while (!g_stop) {
        time_t t = now_s();
        if (t - t_addr >= 5) { /* a new DHCP lease: re-join and announce again */
            t_addr = t;
            if (if_addr(&cur) == 0 && cur.s_addr && cur.s_addr != C.addr.s_addr) {
                C.addr = cur, announced = 0;
                fprintf(stderr, "mdns: address now %s\n", inet_ntoa(C.addr));
                join();
            }
        }
        if (C.addr.s_addr && announced < 2 && t - t_ann >= 1) {
            announce(0), announced++, t_ann = t;
        }
        struct pollfd pf = {.fd = C.fd, .events = POLLIN};
        if (poll(&pf, 1, 1000) <= 0)
            continue;
        uint8_t buf[9000];
        struct sockaddr_in from;
        socklen_t fl = sizeof from;
        ssize_t n = recvfrom(C.fd, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl);
        if (n > 0 && !(from.sin_addr.s_addr == C.addr.s_addr && ntohs(from.sin_port) == C.port))
            handle(buf, (size_t)n, &from);
    }
    if (C.addr.s_addr)
        announce(1);
    fprintf(stderr, "mdns: goodbye sent, exiting\n");
    return 0;
usage:
    fprintf(stderr, "usage: parapet-mdns -n NAME -i IFNAME [-a ADDR] [-H HTTP_PORT] [-R RTSP_PORT]\n"
                    "                    [-p PORT] [-g GROUP] [-G GROUP_PORT]\n");
    return 2;
}
