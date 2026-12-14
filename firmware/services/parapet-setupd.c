/* parapet-setupd: web server of the camera's setup hotspot.
 *
 *   parapet-setupd serve ADDR PORT PAGEFILE
 *       Step 1 (radio experiment): every GET/HEAD for ADDR, whatever the path, gets PAGEFILE (other Hosts: the
 *       captive-portal redirect and DNS below); other methods get 405.
 *   parapet-setupd setup ADDR PORT SAVED OUT MAC [NOTEFILE [SCANFILE]]
 *       Captive portal (v4): a DNS server on ADDR:53/udp answers every name with ADDR, and a GET whose Host is not
 *       ADDR (a phone's connectivity check) is redirected (302) to http://ADDR/, so phones open the page by
 *       themselves and stay on the hotspot. Every other GET/HEAD gets the setup form: the Wi-Fi network (networks
 *       in range from SCANFILE, `wpa_cli scan_results` taken by setup.sh before the hotspot opened, or "Other" and a
 *       typed name), the Wi-Fi password (visible with a Hide button), the camera name (DHCP host name;
 *       saved, else parapet-xxxx), the camera password (masked by default, for the dashboard and the
 *       root login; required unless one is saved, empty keeps it) and the time zone (filled in from the phone).
 *       The SSH key (optional), flags, host key and RNG seed stay as saved in SAVED (setup.sh keeps those files).
 *       NOTEFILE (optional) holds the reason the previous attempt failed.
 *       One screen: Save & Connect posts the form straight to /save (no review step, so the whole setup fits
 *       in one visit; phones may leave a hotspot without internet within minutes). SETUPD_LIMIT (setup.sh, a saved
 *       profile): seconds until the hotspot closes, shown on the page with a countdown. /favicon.ico gets 204 (the
 *       icon is inline), /favicon.svg the icon. POST /save writes the candidate OUT/new/: wpa_supplicant.conf
 *       (0600, byte-identical to tests/fixtures/prepare_v0_settings.py's; the passphrase is turned into the WPA PSK here and
 *       not kept), camera.conf (NAME=, TIMEZONE=) when a name was sent, and password (SHADOW= root's $6$ crypt
 *       hash and separate generated stream credentials) when one was typed; answers and exits 0. Invalid input gets
 *       the form again with the reason (400). Test field keep=1 (not on the page): copy
 *       SAVED/wpa_supplicant.conf, so a test needs no Wi-Fi secret.
 *       POST /rescan creates OUT/rescan and exits 0: setup.sh scans again and reopens the hotspot.
 *       SETUPD_DNS_PORT (tests): another DNS port, or 0 for none.
 *
 * One client at a time, 5 s per request, requests capped at 8 KiB head + 8 KiB body. One log line per HTTP request
 * on stderr (DNS queries are not logged); Wi-Fi names and passwords are never logged.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "pwfile.h"

#define HEAD_MAX 8192
#define BODY_MAX 8192
#define PAGE_MAX 65536

static char page[PAGE_MAX];
static size_t page_len;

/* ---------------------------------------------------------------- SHA-1, HMAC-SHA1, PBKDF2 (WPA PSK) */
typedef struct {
    uint32_t h[5];
    uint64_t len;
    uint8_t buf[64];
    size_t n;
} sha1_ctx;

#define ROL(x, k) (((x) << (k)) | ((x) >> (32 - (k))))
static void sha1_block(sha1_ctx *c, const uint8_t *p)
{
    uint32_t w[80], a = c->h[0], b = c->h[1], d = c->h[3], e = c->h[4], cc = c->h[2];
    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
    for (int i = 16; i < 80; i++)
        w[i] = ROL(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20)
            f = (b & cc) | (~b & d), k = 0x5a827999;
        else if (i < 40)
            f = b ^ cc ^ d, k = 0x6ed9eba1;
        else if (i < 60)
            f = (b & cc) | (b & d) | (cc & d), k = 0x8f1bbcdc;
        else
            f = b ^ cc ^ d, k = 0xca62c1d6;
        uint32_t t = ROL(a, 5) + f + e + k + w[i];
        e = d, d = cc, cc = ROL(b, 30), b = a, a = t;
    }
    c->h[0] += a, c->h[1] += b, c->h[2] += cc, c->h[3] += d, c->h[4] += e;
}
static void sha1_init(sha1_ctx *c)
{
    static const uint32_t iv[5] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0};
    memcpy(c->h, iv, sizeof iv);
    c->len = 0, c->n = 0;
}
static void sha1_update(sha1_ctx *c, const void *data, size_t len)
{
    const uint8_t *p = data;
    c->len += len;
    while (len) {
        size_t k = 64 - c->n < len ? 64 - c->n : len;
        memcpy(c->buf + c->n, p, k);
        c->n += k, p += k, len -= k;
        if (c->n == 64)
            sha1_block(c, c->buf), c->n = 0;
    }
}
static void sha1_final(sha1_ctx *c, uint8_t out[20])
{
    uint64_t bits = c->len * 8;
    uint8_t pad = 0x80, z = 0, l[8];
    sha1_update(c, &pad, 1);
    while (c->n != 56)
        sha1_update(c, &z, 1);
    for (int i = 0; i < 8; i++)
        l[i] = (uint8_t)(bits >> (56 - 8 * i));
    sha1_update(c, l, 8);
    for (int i = 0; i < 20; i++)
        out[i] = (uint8_t)(c->h[i / 4] >> (24 - 8 * (i % 4)));
}
/* inner/outer contexts keyed once, reused for every PBKDF2 round */
static void hmac_keyed(const uint8_t *key, size_t klen, sha1_ctx *in, sha1_ctx *out)
{
    uint8_t k[64] = {0}, pad[64];
    if (klen > 64) {
        sha1_ctx t;
        sha1_init(&t), sha1_update(&t, key, klen), sha1_final(&t, k);
    } else
        memcpy(k, key, klen);
    for (int i = 0; i < 64; i++)
        pad[i] = k[i] ^ 0x36;
    sha1_init(in), sha1_update(in, pad, 64);
    for (int i = 0; i < 64; i++)
        pad[i] = k[i] ^ 0x5c;
    sha1_init(out), sha1_update(out, pad, 64);
}
static void hmac_run(const sha1_ctx *in, const sha1_ctx *out, const void *msg, size_t len, uint8_t mac[20])
{
    sha1_ctx c = *in;
    uint8_t t[20];
    sha1_update(&c, msg, len), sha1_final(&c, t);
    c = *out;
    sha1_update(&c, t, 20), sha1_final(&c, mac);
}
/* PBKDF2-HMAC-SHA1(passphrase, ssid, 4096, 32): the WPA/WPA2-Personal PSK */
static void wpa_psk(const char *pass, const uint8_t *ssid, size_t slen, uint8_t psk[32])
{
    sha1_ctx in, out;
    hmac_keyed((const uint8_t *)pass, strlen(pass), &in, &out);
    for (uint32_t blk = 1; blk <= 2; blk++) {
        uint8_t s[36], u[20], t[20];
        memcpy(s, ssid, slen);
        for (int i = 0; i < 4; i++)
            s[slen + i] = (uint8_t)(blk >> (24 - 8 * i));
        hmac_run(&in, &out, s, slen + 4, u);
        memcpy(t, u, 20);
        for (int r = 1; r < 4096; r++) {
            hmac_run(&in, &out, u, 20, u);
            for (int i = 0; i < 20; i++)
                t[i] ^= u[i];
        }
        memcpy(psk + 20 * (blk - 1), t, blk == 1 ? 20 : 12);
    }
}

/* ---------------------------------------------------------------- small helpers */
static int write_all(int fd, const char *p, size_t n)
{
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return -1;
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

/* whole file into buf (NUL-terminated); -1 if missing, unreadable or not under cap bytes */
static long read_file(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    size_t n = 0;
    for (;;) {
        ssize_t r = read(fd, buf + n, cap - 1 - n);
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0) {
            close(fd);
            return -1;
        }
        if (r == 0)
            break;
        n += (size_t)r;
        if (n == cap - 1) { /* too big: refuse rather than truncate */
            close(fd);
            return -1;
        }
    }
    close(fd);
    buf[n] = 0;
    return (long)n;
}

static int hexval(char c)
{
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

/* ---------------------------------------------------------------- the setup form */
#define NET_MAX 40
typedef struct {
    uint8_t ssid[32];
    size_t len;
    int signal, kind; /* kind 0: WPA2-Personal (CCMP), usable; 1: open; 2: other security (not supported) */
} net_t;

static struct {
    const char *saved, *out, *mac, *notefile, *scanfile, *addr;
    unsigned port;
    char suffix[5];
    int has_wifi, has_pw;
    char name[64], tz[48]; /* saved camera name (or the default from the MAC) and time zone */
    net_t nets[NET_MAX];
    int n_nets;
    long limit;  /* SETUPD_LIMIT: seconds until setup.sh closes the hotspot (saved profile); 0: no limit */
    time_t t0;   /* CLOCK_MONOTONIC at start */
} S;

typedef struct {
    char ssid[33], psk[65], net[72], name[64], tz[48], pw[64];
    int keep, mask_wifi, have_ssid, have_psk, have_name, have_tz, have_pw;
    size_t ssid_len;
} form;

/* what a valid form resolves to */
typedef struct {
    uint8_t ssid[32], psk[32];
    size_t sl;
    int keep;
} choice;

static char out_page[PAGE_MAX];
static size_t out_len;
static void put(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(out_page + out_len, sizeof out_page - out_len, fmt, ap);
    va_end(ap);
    if (n > 0)
        out_len += (size_t)n < sizeof out_page - out_len ? (size_t)n : sizeof out_page - out_len - 1;
}
static void put_esc_n(const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
        case '&': put("&amp;"); break;
        case '<': put("&lt;"); break;
        case '>': put("&gt;"); break;
        case '"': put("&quot;"); break;
        case '\'': put("&#39;"); break;
        default: put("%c", c < 0x20 || c == 0x7f ? '?' : c);
        }
    }
}
static void put_esc(const char *s) { put_esc_n(s, strlen(s)); }

/* wpa_cli scan_results escapes SSIDs like wpa_supplicant's printf_encode; -1 on anything else */
static int ssid_decode(const char *s, uint8_t *out, size_t *len)
{
    size_t o = 0;
    for (; *s; s++) {
        int c = (unsigned char)*s;
        if (c == '\\') {
            s++;
            switch (*s) {
            case '\\': c = '\\'; break;
            case '"': c = '"'; break;
            case 'n': c = '\n'; break;
            case 'r': c = '\r'; break;
            case 't': c = '\t'; break;
            case 'e': c = 0x1b; break;
            case 'x': {
                int hi = s[1] ? hexval(s[1]) : -1, lo = hi >= 0 && s[2] ? hexval(s[2]) : -1;
                if (hi < 0 || lo < 0)
                    return -1;
                c = hi << 4 | lo;
                s += 2;
                break;
            }
            default: return -1;
            }
        }
        if (o == 32 || c == 0)
            return -1;
        out[o++] = (uint8_t)c;
    }
    *len = o;
    return o ? 0 : -1;
}

/* a "[WPA2-...]" flag naming PSK and CCMP: what wpa_supplicant.conf here (proto=RSN, WPA-PSK, CCMP) can join */
static int net_kind(const char *flags)
{
    for (const char *p = strstr(flags, "[WPA2-"); p; p = strstr(p + 1, "[WPA2-")) {
        const char *e = strchr(p, ']');
        size_t n = e ? (size_t)(e - p) : strlen(p);
        if (memmem(p, n, "PSK", 3) && memmem(p, n, "CCMP", 4))
            return 0;
    }
    return strstr(flags, "WPA") || strstr(flags, "WEP") || strstr(flags, "RSN") || strstr(flags, "SAE") ||
                   strstr(flags, "EAP") || strstr(flags, "OWE") ? 2 : 1;
}

/* Prefer compatible access points, then the strongest signal in each group. */
static int ahead(const net_t *a, const net_t *b)
{
    if ((!a->kind) != (!b->kind))
        return !a->kind;
    return a->signal > b->signal;
}

static void load_scan(void)
{
    static char buf[32768];
    if (!S.scanfile || read_file(S.scanfile, buf, sizeof buf) < 0)
        return;
    char *save = NULL;
    for (char *line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        char *f[5], *p = line;
        int i;
        for (i = 0; i < 5 && p; i++) { /* bssid freq signal flags ssid; the SSID is last and has no raw tab */
            f[i] = p;
            p = i < 4 ? strchr(p, '\t') : NULL;
            if (p)
                *p++ = 0;
        }
        if (i < 5 || !f[4] || !strchr(f[0], ':'))
            continue; /* the header line, or not a result */
        int freq = atoi(f[1]);
        if (freq < 2400 || freq > 2500)
            continue; /* 5 GHz: the camera's radio is 2.4 GHz only */
        net_t n = {0};
        n.signal = atoi(f[2]);
        n.kind = net_kind(f[3]);
        if (ssid_decode(f[4], n.ssid, &n.len) < 0)
            continue; /* hidden network (empty name) or unexpected escaping */
        int j;
        for (j = 0; j < S.n_nets; j++)
            if (S.nets[j].len == n.len && !memcmp(S.nets[j].ssid, n.ssid, n.len))
                break;
        /* Insert now so a strong network at the end can displace a weaker one. */
        if (j < S.n_nets) {
            if (!ahead(&n, &S.nets[j]))
                continue;
        } else if (S.n_nets < NET_MAX) {
            S.n_nets++;
        } else {
            j--;
            if (!ahead(&n, &S.nets[j]))
                continue;
        }
        while (j && ahead(&n, &S.nets[j - 1])) {
            S.nets[j] = S.nets[j - 1];
            j--;
        }
        S.nets[j] = n;
    }
}

/* Parapet design system (branding/: tokens.css, logo.svg, favicon.svg): dark by default, light when the phone
 * prefers it; colour only for state. The favicon is inline, so browsers do not ask for /favicon.ico. */
static const char FAVICON_SVG[] = "<svg viewBox=\"0 0 32 32\" width=\"32\" height=\"32\" fill=\"none\" xmlns=\"http://www.w3.org/2000/svg\"><rect width=\"32\" height=\"32\" rx=\"5\" fill=\"#0E0E11\"/><g transform=\"translate(3.2,3.2) scale(0.8)\"><rect x=\"3\" y=\"4.5\" width=\"7\" height=\"6.5\" rx=\"0.8\" fill=\"#FAFAFA\"/><rect x=\"12.5\" y=\"4.5\" width=\"7\" height=\"6.5\" rx=\"0.8\" fill=\"#FAFAFA\"/><rect x=\"22\" y=\"4.5\" width=\"7\" height=\"6.5\" rx=\"0.8\" fill=\"#FAFAFA\"/><path fill-rule=\"evenodd\" clip-rule=\"evenodd\" d=\"M4 13.5h24a1 1 0 0 1 1 1v12a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-12a1 1 0 0 1 1-1Zm12 11.5a4.5 4.5 0 1 0 0-9 4.5 4.5 0 0 0 0 9Z\" fill=\"#FAFAFA\"/><circle cx=\"16\" cy=\"20.5\" r=\"2.2\" fill=\"#FAFAFA\"/></g></svg>";

static void page_head(void)
{
    out_len = 0;
    put("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<meta name=\"color-scheme\" content=\"dark light\">"
        "<link rel=\"icon\" href=\"data:image/svg+xml,%%3Csvg viewBox='0 0 32 32' width='32' height='32' fill='none' xmlns='http://www.w3.org/2000/svg'%%3E%%3Crect width='32' height='32' rx='5' fill='%%230E0E11'/%%3E%%3Cg transform='translate(3.2,3.2) scale(0.8)'%%3E%%3Crect x='3' y='4.5' width='7' height='6.5' rx='0.8' fill='%%23FAFAFA'/%%3E%%3Crect x='12.5' y='4.5' width='7' height='6.5' rx='0.8' fill='%%23FAFAFA'/%%3E%%3Crect x='22' y='4.5' width='7' height='6.5' rx='0.8' fill='%%23FAFAFA'/%%3E%%3Cpath fill-rule='evenodd' clip-rule='evenodd' d='M4 13.5h24a1 1 0 0 1 1 1v12a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-12a1 1 0 0 1 1-1Zm12 11.5a4.5 4.5 0 1 0 0-9 4.5 4.5 0 0 0 0 9Z' fill='%%23FAFAFA'/%%3E%%3Ccircle cx='16' cy='20.5' r='2.2' fill='%%23FAFAFA'/%%3E%%3C/g%%3E%%3C/svg%%3E\">"
        "<title>Parapet-Setup-%s</title><style>"
        ":root{--bg:#0A0A0B;--sf:#131316;--sf2:#1C1C21;--bd:#28282F;--bd2:#3E3E48;--tx:#FAFAFA;--mu:#8E8E99;"
        "--pr:#FAFAFA;--pf:#09090B;--cb:#0E0E11;--ok:#10B981;--wa:#F59E0B;--was:rgba(245,158,11,.14);"
        "--dn:#F43F5E;--dns:rgba(244,63,94,.14)}"
        "@media(prefers-color-scheme:light){:root{--bg:#FAFAFA;--sf:#FFF;--sf2:#F3F3F5;--bd:#E2E2E7;--bd2:#C5C5CE;"
        "--tx:#09090B;--mu:#62626E;--pr:#141417;--pf:#FAFAFA;--cb:#F4F4F6;--ok:#059669;--wa:#D97706;"
        "--was:rgba(217,119,6,.11);--dn:#E11D48;--dns:rgba(225,29,72,.1)}}"
        "*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--tx);"
        "font:16px/1.45 system-ui,-apple-system,\"Segoe UI\",Roboto,Helvetica,Arial,sans-serif}"
        "header{background:var(--sf);border-bottom:1px solid var(--bd)}"
        ".bar{max-width:32em;margin:0 auto;min-height:58px;padding:12px 16px;display:flex;align-items:center;gap:10px}"
        ".bar svg{fill:currentColor;flex:none}.bar b{font-size:18px;letter-spacing:-.02em}"
        ".bar span{color:var(--mu);font-size:15px;margin-left:auto}main{max-width:32em;margin:0 auto;padding:2px 16px 18px;overflow-wrap:anywhere}"
        ".card{background:var(--sf);border:1px solid var(--bd);border-radius:6px;padding:14px 16px;margin:12px 0}"
        "h1,h2{margin:0;letter-spacing:-.03em}h1{font-size:24px}h2{font-size:18px}"
        "fieldset{border:0;padding:0;margin:0;min-width:0}.lbl{display:block;font-size:15px;font-weight:600;margin:12px 0 5px}"
        ".lbl:first-child{margin-top:4px}"
        "#networks{max-height:216px;max-height:min(216px,32vh);overflow-y:auto;overscroll-behavior:contain;"
        "background:var(--cb);border:1px solid var(--bd2);border-radius:5px}"
        ".net,#choice{display:flex;align-items:center;gap:10px;min-height:48px;padding:10px 12px;cursor:pointer;font-size:15px}"
        ".net+.net{border-top:1px solid var(--bd)}.net:focus-within,.net.ok:hover,.net:has(input:checked){background:var(--sf2)}"
        ".net input,.manual input{margin:0;accent-color:var(--tx);flex:none;width:16px;height:16px}.n{flex:1;overflow-wrap:anywhere;text-align:left}"
        ".net .n small{display:block}.net.off{color:var(--mu);cursor:default}"
        ".sig{font-size:13px;white-space:nowrap;color:var(--mu);font-variant-numeric:tabular-nums}"
        ".sig i{display:inline-block;width:3px;background:var(--ok);margin-left:2px}.sig i.dim{background:var(--bd2)}"
        ".sig i:first-child{margin-left:8px}#q{margin-bottom:8px}#none{padding:10px 0;color:var(--mu)}"
        "#choice{margin:0;background:var(--cb);color:var(--tx);border-color:var(--bd2);font-weight:400}"
        "#choice b,.manual,summary{font-size:14px;font-weight:600;cursor:pointer}"
        ".manual,summary{display:flex;align-items:center;min-height:44px;gap:8px}"
        "summary::-webkit-details-marker{display:none}summary:before{content:'↻';font-size:18px}"
        ".net-head{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin:-6px 0 4px}"
        ".net-head h2{margin:0}.net-head details[open]{width:100%%;padding-bottom:12px}"
        "#manual .lbl{margin:10px 0 4px}#choice b:after{content:'⌄';margin-left:6px}"
        "input[type=text],input[type=password],input[type=search]{width:100%%;min-height:44px;font:inherit;font-size:16px;padding:9px 10px;"
        "background:var(--cb);color:var(--tx);border:1px solid var(--bd2);border-radius:4px}"
        "input:focus{outline:2px solid var(--tx);outline-offset:-1px}#ssid{margin-top:2px}"
        ".secret{position:relative}.secret input{padding-right:68px}.secret button{position:absolute;right:0;top:0;"
        "margin:0;width:auto;border:0;background:none;color:var(--tx);font-size:14px;padding:0 14px}"
        ":focus-visible{outline:2px solid var(--tx);outline-offset:2px}.secret button:focus-visible{outline-offset:-4px}"
        "small,.hint{color:var(--mu);font-size:14px}.hint{margin:6px 0 0}"
        ".addr{font:14px/1.5 ui-monospace,Menlo,Consolas,monospace;user-select:all;-webkit-user-select:all}"
        ".next p{margin:10px 0}.next .addr{display:block;font-size:16px;background:var(--cb);padding:10px 12px;"
        "border:1px solid var(--bd);border-radius:4px}.next h2{margin-top:18px}.next p:last-child{margin-bottom:0}"
        ".al{padding:10px 12px;border:1px solid var(--bd);border-radius:4px;margin:12px 0;font-size:15px;background:var(--sf2)}"
        ".al.err{background:var(--dns);border-color:var(--dn)}.al.wa{background:var(--was);border-color:var(--wa)}"
        "button{display:block;width:100%%;min-height:44px;margin-top:14px;padding:10px 16px;font:inherit;font-size:15px;"
        "font-weight:600;color:var(--pf);background:var(--pr);border:1px solid var(--pr);border-radius:5px;cursor:pointer}"
        "button.sec{color:var(--tx);background:var(--sf2);border-color:var(--bd);margin-top:8px}"
        "button:disabled{opacity:.6}.foot{color:var(--mu);font-size:13px;text-align:center;margin:18px 0 6px}"
        "[hidden]{display:none!important}</style></head><body><header><div class=\"bar\"><svg viewBox=\"0 0 32 32\" width=\"26\" height=\"26\" aria-hidden=\"true\"><rect x=\"3\" y=\"4.5\" width=\"7\" height=\"6.5\" rx=\".8\"/><rect x=\"12.5\" y=\"4.5\" width=\"7\" height=\"6.5\" rx=\".8\"/><rect x=\"22\" y=\"4.5\" width=\"7\" height=\"6.5\" rx=\".8\"/><path fill-rule=\"evenodd\" d=\"M4 13.5h24a1 1 0 0 1 1 1v12a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-12a1 1 0 0 1 1-1Zm12 11.5a4.5 4.5 0 1 0 0-9 4.5 4.5 0 0 0 0 9Z\"/><circle cx=\"16\" cy=\"20.5\" r=\"2.2\"/></svg>"
        "<b>Parapet</b><span>Camera setup</span></div></header><main>", S.suffix);
}

static void put_foot(void)
{
    put("<p class=\"foot\">Parapet-Setup-%s<br>Wi-Fi MAC ", S.suffix);
    put_esc(S.mac);
    put("</p></main></body></html>\n");
}

static void put_hex(const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++)
        put("%02x", b[i]);
}

/* seconds left before setup.sh closes the hotspot (setup mode with a saved profile, SETUPD_LIMIT); -1: no limit */
static long time_left(void)
{
    if (S.limit <= 0)
        return -1;
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    long left = S.limit - (long)(now.tv_sec - S.t0);
    return left > 0 ? left : 0;
}

/* the form; f (may be NULL) is a submission to show again (after an error), the password included: the page only
 * goes back to the phone that sent it. One screen: Save & Connect posts straight to /save, so the whole setup
 * fits in one visit (Android may leave a hotspot without internet within a minute or two). */
static void render_form(const char *error, const form *f)
{
    char note[512];
    const char *sel = f ? f->net : "";
    page_head();
    if (S.notefile && read_file(S.notefile, note, sizeof note) > 0) {
        for (char *c = note; *c; c++)
            if ((unsigned char)*c < 0x20)
                *c = ' ';
        put("<p class=\"al err\" role=\"alert\"><b>The last attempt failed:</b> ");
        put_esc(note);
        put("</p>");
    }
    if (error) {
        put("<p class=\"al err\" role=\"alert\"><b>Please check:</b> ");
        put_esc(error);
        put("</p>");
    }
    long left = time_left();
    if (left >= 0)
        put("<p class=\"al wa\" id=\"ttl\" data-s=\"%ld\"><b>This hotspot closes in about %ld min</b><span> if nothing "
            "is saved. The camera then goes back to its saved Wi-Fi settings.</span></p>", left, (left + 59) / 60);
    put("<p class=\"al\"><b>Stay on this hotspot</b> even if your phone says “No internet”.</p>");
    put("<form method=\"post\" action=\"/rescan\" id=\"rescan\"></form>"
        "<form method=\"post\" action=\"/save\" id=\"f\"><input type=\"hidden\" id=\"mask\" name=\"mask\" value=\"%d\">"
        "<div class=\"card\"><fieldset>"
        "<div class=\"net-head\"><h2>Wi-Fi network</h2><details><summary>Scan again</summary>"
        "<p class=\"hint\">Scanning closes this hotspot for about 30 seconds. Rejoin Parapet-Setup-%s afterwards. "
        "You’ll need to re-enter any unsaved details.</p>"
        "<button class=\"sec\" type=\"submit\" form=\"rescan\">Restart hotspot and scan</button></details></div>"
        "<button type=\"button\" hidden id=\"choice\" aria-controls=\"picker\"><span class=\"n\"></span><b>Change</b></button>"
        "<div id=\"picker\"><div id=\"qw\" hidden><input type=\"search\" id=\"q\" placeholder=\"Search %d networks\" "
        "autocomplete=\"off\" autocapitalize=\"none\" autocorrect=\"off\" spellcheck=\"false\" aria-label=\"Search networks\"></div>"
        "<div id=\"networks\" role=\"group\" aria-label=\"Nearby networks, strongest first\"%s>",
        f && f->mask_wifi, S.suffix, S.n_nets, S.n_nets ? "" : " hidden");
    int usable = 0;
    for (int i = 0; i < S.n_nets; i++) {
        net_t *n = &S.nets[i];
        int bars = n->signal >= -55 ? 4 : n->signal >= -65 ? 3 : n->signal >= -75 ? 2 : 1;
        put("<label class=\"net%s\">", n->kind ? " off" : " ok");
        if (n->kind == 0) {
            char hex[65] = "";
            for (size_t k = 0; k < n->len; k++)
                snprintf(hex + 2 * k, 3, "%02x", n->ssid[k]);
            put("<input type=\"radio\" name=\"net\" value=\"");
            put_hex(n->ssid, n->len);
            put("\"%s><span class=\"n\">", strcmp(sel, hex) ? "" : " checked");
            usable++;
        } else
            put("<input type=\"radio\" disabled><span class=\"n\">");
        put_esc_n((const char *)n->ssid, n->len);
        if (n->kind)
            put(" <small>(%s: not supported)</small>", n->kind == 1 ? "open network" : "needs WPA2-Personal");
        put("</span><span class=\"sig\">%d dBm", n->signal);
        for (int k = 0; k < 4; k++)
            put("<i style=\"height:%dpx\"%s></i>", 4 + 3 * k, k >= bars ? " class=\"dim\"" : "");
        put("</span></label>");
    }
    put("</div><div id=\"none\" role=\"status\" hidden>No matching networks</div>");
    if (!S.n_nets)
        put("<p class=\"hint\">No 2.4 GHz networks were found when this hotspot opened. Type the name below, or scan "
            "again.</p>");
    put("<label class=\"manual\"><input type=\"radio\" name=\"net\" value=\"other\" id=\"other\"%s>"
        "<span>Enter network name manually</span></label></div>",
        !usable || !strcmp(sel, "other") || (f && !sel[0] && f->have_ssid) ? " checked" : "");
    put("<div id=\"manual\"><label class=\"lbl\" for=\"ssid\">Network name</label>"
        "<input type=\"text\" name=\"ssid\" id=\"ssid\" maxlength=\"32\" autocomplete=\"off\" "
        "autocapitalize=\"none\" autocorrect=\"off\" spellcheck=\"false\" "
        "onfocus=\"document.getElementById('other').checked=true\" value=\"");
    if (f)
        put_esc_n(f->ssid, f->ssid_len);
    put("\"></div></fieldset><label class=\"lbl\" for=\"psk\">Wi-Fi password</label>"
        "<div class=\"secret\"><input type=\"%s\" name=\"psk\" id=\"psk\" autocomplete=\"off\" autocapitalize=\"none\" autocorrect=\"off\" "
        "spellcheck=\"false\" value=\"", f && f->mask_wifi ? "password" : "text");
    if (f)
        put_esc(f->psk);
    put("\" required minlength=\"8\" aria-describedby=\"wifi-hint\">"
        "<button type=\"button\" hidden aria-controls=\"psk\">Hide</button></div>"
        "<p class=\"hint\" id=\"wifi-hint\">2.4 GHz · WPA2-Personal</p></div>"
        "<div class=\"card\"><h2>Camera</h2><label class=\"lbl\" for=\"name\">Camera name</label>"
        "<input type=\"text\" name=\"name\" id=\"name\" autocomplete=\"off\" autocapitalize=\"none\" autocorrect=\"off\" "
        "spellcheck=\"false\" value=\"");
    put_esc(f && f->have_name ? f->name : S.name);
    put("\" required pattern=\"[A-Za-z0-9]([A-Za-z0-9\\x2d]{0,61}[A-Za-z0-9])?\" "
        "title=\"Use 1 to 63 letters, digits or dashes. Start and end with a letter or digit.\" aria-describedby=\"address\">"
        "<p class=\"hint\" id=\"address\">Use letters, digits and dashes.</p>"
        "<label class=\"lbl\" for=\"pw\">Camera password</label>"
        "<div class=\"secret\"><input type=\"password\" name=\"pw\" id=\"pw\" autocomplete=\"new-password\" autocapitalize=\"none\" "
        "autocorrect=\"off\" spellcheck=\"false\"%s value=\"", S.has_pw ? " placeholder=\"unchanged\"" : " required");
    if (f)
        put_esc(f->pw);
    put("\" minlength=\"8\" aria-describedby=\"pw-hint\">"
        "<button type=\"button\" hidden aria-controls=\"pw\">Show</button></div>"
        "<p class=\"hint\" id=\"pw-hint\">%s</p>", S.has_pw ?
        "Leave it empty to keep the current password." : "Use 8 to 63 characters for dashboard sign-in.");
    put("<label class=\"lbl\" for=\"tz\">Time zone</label>"
        "<input type=\"text\" name=\"tz\" id=\"tz\" placeholder=\"e.g. America/New_York\" autocomplete=\"off\" "
        "autocapitalize=\"none\" autocorrect=\"off\" spellcheck=\"false\" value=\"");
    put_esc(f && f->have_tz ? f->tz : S.tz);
    put("\"></div><button type=\"submit\" id=\"go\">Save &amp; Connect</button>"
        "<p class=\"hint\">The hotspot will close. Rejoin your Wi-Fi to open the dashboard. "
        "If the connection fails, Parapet-Setup-%s will return within about two minutes.</p></form>", S.suffix);
    /* phone niceties, all optional: time zone, network filter (long lists), hotspot countdown, no double submit */
    put("<script>(function(){var d=document,t=d.getElementById('tz');if(t&&!t.value)try{t.value="
        "Intl.DateTimeFormat().resolvedOptions().timeZone||''}catch(e){}"
        "function by(id){return d.getElementById(id)}"
        "function reveal(id){var field=by(id),btn=field.nextElementSibling,label=d.querySelector('label[for='+id+']').textContent;"
        "function update(){var show=field.type==='password';btn.textContent=show?'Show':'Hide';"
        "if(id==='psk')by('mask').value=show?'1':'0';btn.setAttribute('aria-label',btn.textContent+' '+label.toLowerCase())}"
        "btn.onclick=function(){field.type=field.type==='password'?'text':'password';update()};update();btn.hidden=false}"
        "reveal('psk');reveal('pw');"
        "var name=by('name'),addr=by('address');name.oninput=function(){"
        "addr.textContent=name.validity.valid?'Dashboard at http://'+name.value.toLowerCase()+'.local/':'Use letters, digits and dashes.'};name.oninput();"
        "var q=by('q'),L=d.querySelectorAll('.net'),list=by('networks'),picker=by('picker'),"
        "choice=by('choice'),other=by('other'),manual=by('manual'),ssid=by('ssid');"
        "function filter(){var v=q.value.toLowerCase(),n=0;"
        "for(var i=0;i<L.length;i++){L[i].hidden=L[i].querySelector('.n').firstChild.textContent.toLowerCase().indexOf(v)<0;if(!L[i].hidden)n++}"
        "list.hidden=!n;list.scrollTop=0;by('none').hidden=!!n}"
        "if(L.length>5){by('qw').hidden=false;q.oninput=filter;q.onkeydown=function(e){"
        "if(e.key==='Enter'||e.key==='ArrowDown'){e.preventDefault();var r=list.querySelector('.ok:not([hidden]) input');if(r)r.focus()}}}"
        "function select(r){var typed=r===other;manual.hidden=!typed;ssid.disabled=!typed;"
        "picker.hidden=!!L.length;choice.hidden=!L.length;"
        "choice.firstChild.textContent=typed?'Other network':r.parentNode.querySelector('.n').textContent}"
        "choice.onclick=function(){picker.hidden=false;choice.hidden=true;q.value='';filter();"
        "var r=picker.querySelector('input:checked');if(r)r.focus()};"
        "picker.onclick=function(e){var r=e.target;if(r.name==='net'){select(r);(r===other?ssid:choice).focus()}};"
        "if(!L.length)other.parentNode.hidden=true;"
        "picker.onkeydown=function(e){if(e.key==='Escape'){var r=picker.querySelector('input:checked');"
        "if(r){e.preventDefault();select(r);choice.focus()}}};"
        "var picked=picker.querySelector('input:checked');"
        "if(picked)select(picked);else{manual.hidden=true;ssid.disabled=true}"
        "var w=d.getElementById('ttl');if(w){var end=Date.now()+1000*w.getAttribute('data-s'),b=w.firstChild,"
        "r=b.nextSibling;(function u(){var s=Math.max(0,Math.round((end-Date.now())/1000));"
        "if(s>120)b.textContent='This hotspot closes in about '+Math.ceil(s/60)+' min';"
        "else if(s>0){b.textContent='This hotspot closes in '+s+' s.';r.textContent=' Tap Save & Connect now, or "
        "the camera goes back to its saved Wi-Fi settings.'}else{b.textContent='This hotspot has closed.';"
        "r.textContent=' The camera is back on its saved Wi-Fi settings.'}if(s>0)setTimeout(u,s>120?15000:1000)})()}"
        "by('f').onsubmit=function(){by('go').disabled=true;by('go').textContent='Connecting…'};"
        "window.addEventListener('pageshow',function(){by('go').disabled=false;by('go').textContent='Save & Connect'})})()</script>");
    put_foot();
}

/* application/x-www-form-urlencoded value decode into out (cap incl. NUL); -1 on bad escape, NUL or overflow */
static int url_decode(const char *s, size_t len, char *out, size_t cap, size_t *outlen)
{
    size_t o = 0;
    for (size_t i = 0; i < len; i++) {
        int ch = (unsigned char)s[i];
        if (ch == '+')
            ch = ' ';
        else if (ch == '%') {
            int hi = i + 2 < len ? hexval(s[i + 1]) : -1, lo = i + 2 < len ? hexval(s[i + 2]) : -1;
            if (hi < 0 || lo < 0)
                return -1;
            ch = hi << 4 | lo;
            i += 2;
        }
        if (ch == 0 || o + 1 >= cap)
            return -1;
        out[o++] = (char)ch;
    }
    out[o] = 0;
    if (outlen)
        *outlen = o;
    return 0;
}

static const char *parse_form(const char *body, size_t len, form *f)
{
    memset(f, 0, sizeof *f);
    const char *p = body, *end = body + len;
    while (p < end) {
        const char *amp = memchr(p, '&', (size_t)(end - p));
        const char *e = amp ? amp : end, *eq = memchr(p, '=', (size_t)(e - p));
        if (eq) {
            size_t kl = (size_t)(eq - p), vl = (size_t)(e - eq - 1), n = 0;
            const char *v = eq + 1;
            if (kl == 4 && !memcmp(p, "mask", 4)) {
                f->mask_wifi = vl == 1 && *v == '1';
            } else if (kl == 4 && !memcmp(p, "ssid", 4)) {
                if (url_decode(v, vl, f->ssid, sizeof f->ssid, &f->ssid_len))
                    return "the Wi-Fi network name must be 1 to 32 bytes";
                f->have_ssid = f->ssid_len > 0;
            } else if (kl == 3 && !memcmp(p, "psk", 3)) {
                if (url_decode(v, vl, f->psk, sizeof f->psk, &n))
                    return "the Wi-Fi password must be 8 to 63 printable characters or 64 hex digits";
                f->have_psk = n > 0;
            } else if (kl == 3 && !memcmp(p, "net", 3)) {
                if (url_decode(v, vl, f->net, sizeof f->net, NULL))
                    return "pick your Wi-Fi network from the list";
            } else if (kl == 4 && !memcmp(p, "name", 4)) {
                if (url_decode(v, vl, f->name, sizeof f->name, NULL))
                    return "the camera name must be 1 to 63 letters, digits or dashes";
                f->have_name = 1;
            } else if (kl == 2 && !memcmp(p, "tz", 2)) {
                if (url_decode(v, vl, f->tz, sizeof f->tz, NULL))
                    return "the time zone must look like America/New_York";
                f->have_tz = 1;
            } else if (kl == 2 && !memcmp(p, "pw", 2)) {
                if (url_decode(v, vl, f->pw, sizeof f->pw, &n))
                    return "the camera password must be 8 to 63 characters";
                f->have_pw = n > 0;
            } else if (kl == 4 && !memcmp(p, "keep", 4))
                f->keep = vl == 1 && *v == '1';
        }
        p = e + 1;
    }
    return NULL;
}

/* camera name: a DHCP host name label (RFC 1123), stored lower-case */
static const char *name_check(char *s)
{
    size_t n = strlen(s);
    if (n < 1 || n > 63 || s[0] == '-' || s[n - 1] == '-')
        return "the camera name must be 1 to 63 letters, digits or dashes (not starting or ending with a dash)";
    for (char *c = s; *c; c++) {
        if (*c >= 'A' && *c <= 'Z')
            *c = (char)(*c - 'A' + 'a');
        else if (!((*c >= 'a' && *c <= 'z') || (*c >= '0' && *c <= '9') || *c == '-'))
            return "the camera name must be 1 to 63 letters, digits or dashes (not starting or ending with a dash)";
    }
    return NULL;
}

/* IANA time zone name as browsers report it (Area/Location, UTC, Etc/GMT+5); empty: not set */
static const char *tz_check(const char *s)
{
    if (!*s)
        return NULL;
    if (strlen(s) > 47 || *s == '/' || strstr(s, "..") || strstr(s, "//"))
        return "the time zone must look like America/New_York";
    for (const char *c = s; *c; c++)
        if (!((*c >= 'A' && *c <= 'Z') || (*c >= 'a' && *c <= 'z') || (*c >= '0' && *c <= '9') || strchr("/_+-", *c)))
            return "the time zone must look like America/New_York";
    return NULL;
}

/* the whole submission checked; c gets the network and PSK. NULL if valid, else the reason to show */
static const char *validate(form *f, choice *c)
{
    memset(c, 0, sizeof *c);
    if (f->have_name) {
        const char *e = name_check(f->name);
        if (e)
            return e;
    }
    if (f->have_tz) {
        const char *e = tz_check(f->tz);
        if (e)
            return e;
    }
    if (!f->have_pw && !S.has_pw)
        return "choose a camera password (8 to 63 characters)";
    if (f->have_pw) {
        size_t n = strlen(f->pw);
        if (n < 8 || n > 63)
            return "the camera password must be 8 to 63 characters";
        for (size_t i = 0; i < n; i++)
            if (f->pw[i] < ' ' || f->pw[i] > '~')
                return "the camera password must be 8 to 63 characters (letters, digits, spaces and symbols on a "
                       "standard keyboard)";
    }
    int picked = f->net[0] && strcmp(f->net, "other");
    if (f->keep) {
        if (!S.has_wifi)
            return "there is no saved Wi-Fi network to keep";
        if (f->have_ssid || f->have_psk || picked)
            return "either keep the saved Wi-Fi network or enter a new name and password, not both";
        c->keep = 1;
        return NULL;
    }
    if (picked) { /* a listed network: its name as hex bytes */
        size_t hl = strlen(f->net);
        if (hl < 2 || hl > 64 || hl % 2)
            return "pick your Wi-Fi network from the list";
        for (size_t i = 0; i < hl; i += 2) {
            int hi = hexval(f->net[i]), lo = hexval(f->net[i + 1]);
            if (hi < 0 || lo < 0)
                return "pick your Wi-Fi network from the list";
            c->ssid[i / 2] = (uint8_t)(hi << 4 | lo);
        }
        c->sl = hl / 2;
    } else {
        if (!f->have_ssid)
            return f->net[0] ? "type the name of your Wi-Fi network"
                             : "pick your Wi-Fi network from the list or enter its name manually";
        if (f->ssid_len > 32)
            return "the Wi-Fi network name must be 1 to 32 bytes";
        memcpy(c->ssid, f->ssid, f->ssid_len);
        c->sl = f->ssid_len;
    }
    size_t pl = strlen(f->psk);
    int hex = pl == 64;
    for (size_t i = 0; hex && i < 64; i++)
        hex = hexval(f->psk[i]) >= 0;
    if (hex) {
        for (int i = 0; i < 32; i++)
            c->psk[i] = (uint8_t)(hexval(f->psk[2 * i]) << 4 | hexval(f->psk[2 * i + 1]));
        return NULL;
    }
    if (pl < 8 || pl > 63)
        return "the Wi-Fi password must be 8 to 63 printable characters or 64 hex digits";
    for (size_t i = 0; i < pl; i++)
        if (f->psk[i] < ' ' || f->psk[i] > '~')
            return "the Wi-Fi password must be 8 to 63 printable characters or 64 hex digits";
    return NULL; /* the PSK itself is derived only when saving (4096 SHA-1 rounds) */
}

static int write_new(const char *dir, const char *name, const char *data)
{
    char path[512];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    int r = write_all(fd, data, strlen(data));
    if (close(fd) < 0)
        r = -1;
    return r;
}

/* write the candidate OUT/new: wpa_supplicant.conf (unless the saved one is kept) and camera.conf (when a name was
 * submitted); setup.sh keeps every other saved file. NULL on success, else the error to show */
/* SD import: a camera.conf to store instead of NAME/TIMEZONE only, and further files for the candidate */
static const char *import_cam;
#define EXTRA_MAX 3
static struct {
    const char *name;
    char data[2048];
} extra[EXTRA_MAX];
static int n_extra;

static const char *save(form *f, const choice *c)
{
    static char wpa[1024], cam[160], path[512];
    if (c->keep) {
        snprintf(path, sizeof path, "%s/wpa_supplicant.conf", S.saved);
        if (read_file(path, wpa, sizeof wpa) <= 0)
            return "the saved Wi-Fi settings cannot be read";
    } else {
        uint8_t psk[32];
        memcpy(psk, c->psk, sizeof psk);
        if (strlen(f->psk) != 64)
            wpa_psk(f->psk, c->ssid, c->sl, psk);
        char sh[65], ph[65];
        for (size_t i = 0; i < c->sl; i++)
            snprintf(sh + 2 * i, 3, "%02x", c->ssid[i]);
        for (int i = 0; i < 32; i++)
            snprintf(ph + 2 * i, 3, "%02x", psk[i]);
        snprintf(wpa, sizeof wpa,
                 "ctrl_interface=/tmp/parapet/wpa\nnetwork={\n    ssid=%s\n    psk=%s\n    proto=RSN\n"
                 "    key_mgmt=WPA-PSK\n    pairwise=CCMP\n}\n", sh, ph);
        memset(psk, 0, sizeof psk), memset(ph, 0, sizeof ph);
    }
    memset(f->psk, 0, sizeof f->psk);
    cam[0] = 0;
    if (f->have_name)
        snprintf(cam, sizeof cam, "NAME=%s\nTIMEZONE=%s\n", f->name, f->have_tz ? f->tz : S.tz);
    static char pwfile[512];
    pwfile[0] = 0;
    if (f->have_pw && password_file(f->pw, pwfile, sizeof pwfile))
        return "the camera could not store the password";
    memset(f->pw, 0, sizeof f->pw);

    /* OUT/new.tmp -> OUT/new: the shell sees the complete candidate or none */
    char tmp[256], fin[256];
    snprintf(tmp, sizeof tmp, "%s/new.tmp", S.out);
    snprintf(fin, sizeof fin, "%s/new", S.out);
    static const char *names[3] = {"wpa_supplicant.conf", "camera.conf", "password"};
    for (int i = 0; i < 3 + n_extra; i++) {
        snprintf(path, sizeof path, "%s/%s", tmp, i < 3 ? names[i] : extra[i - 3].name);
        unlink(path);
    }
    rmdir(tmp);
    if (mkdir(tmp, 0700) < 0)
        return "the camera could not store the settings (temporary directory)";
    const char *camdata = import_cam ? import_cam : cam;
    if (write_new(tmp, names[0], wpa) < 0 || (camdata[0] && write_new(tmp, names[1], camdata) < 0) ||
        (pwfile[0] && write_new(tmp, names[2], pwfile) < 0))
        return "the camera could not store the settings (write)";
    for (int i = 0; i < n_extra; i++)
        if (write_new(tmp, extra[i].name, extra[i].data) < 0)
            return "the camera could not store the settings (write)";
    memset(wpa, 0, sizeof wpa), memset(pwfile, 0, sizeof pwfile);
    if (rename(tmp, fin) < 0)
        return "the camera could not store the settings (rename)";
    return NULL;
}

/* what is saved already: Wi-Fi, password, name. v5: the page asks for everything a camera needs (the SSH key is
 * optional, the stream needs no receiver any more), so no saved profile is "not ready". */
static void load_saved(void)
{
    char buf[1024], path[512];
    snprintf(path, sizeof path, "%s/wpa_supplicant.conf", S.saved);
    S.has_wifi = access(path, R_OK) == 0;
    snprintf(path, sizeof path, "%s/password", S.saved);
    struct rtsp_credentials stream;
    S.has_pw = read_file(path, buf, sizeof buf) > 0 && !strncmp(buf, "SHADOW=$6$", 10) && rtsp_credentials_read(buf, &stream);
    /* camera name: saved, else parapet-xxxx from the MAC; time zone: saved, else empty (the page asks the phone) */
    snprintf(S.name, sizeof S.name, "parapet-%c%c%c%c", S.mac[12], S.mac[13], S.mac[15], S.mac[16]);
    name_check(S.name);
    snprintf(path, sizeof path, "%s/camera.conf", S.saved);
    if (read_file(path, buf, sizeof buf) > 0) {
        char v[64];
        for (char *l = strtok(buf, "\n"); l; l = strtok(NULL, "\n")) {
            if (!strncmp(l, "NAME=", 5) && strlen(l + 5) < sizeof v) {
                snprintf(v, sizeof v, "%s", l + 5);
                if (!name_check(v))
                    snprintf(S.name, sizeof S.name, "%s", v);
            } else if (!strncmp(l, "TIMEZONE=", 9) && strlen(l + 9) < sizeof S.tz && !tz_check(l + 9))
                snprintf(S.tz, sizeof S.tz, "%s", l + 9);
        }
    }
}

/* ---------------------------------------------------------------- one-shot profile import from a microSD card */
/* A settings file (KEY=VALUE lines) from the card: CR/LF line ends, an optional UTF-8 BOM, # comments. Copies the
 * lines into out as "KEY=VALUE\n" after checking each key against keys (NULL: any [A-Z0-9_] key); dup: a key twice
 * is an error. NULL when valid, else why (into err). */
static const char *card_lines(const char *file, const char *text, const char *const *keys, char *out, size_t cap, char *err,
                              size_t errcap)
{
    size_t o = 0;
    int line = 0;
    const char *p = text;
    if (!strncmp(p, "\xef\xbb\xbf", 3))
        p += 3;
    out[0] = 0;
    while (*p) {
        const char *e = strchr(p, '\n');
        size_t n = e ? (size_t)(e - p) : strlen(p);
        line++;
        while (n && (p[n - 1] == '\r'))
            n--;
        if (n && p[0] != '#') {
            const char *eq = memchr(p, '=', n);
            size_t kl = eq ? (size_t)(eq - p) : 0;
            int good = kl > 0 && kl < 32;
            for (size_t i = 0; good && i < kl; i++)
                good = (p[i] >= 'A' && p[i] <= 'Z') || (p[i] >= '0' && p[i] <= '9') || p[i] == '_';
            for (size_t i = 0; good && i < n; i++)
                good = (unsigned char)p[i] >= ' ' && p[i] != 0x7f;
            if (!good) {
                snprintf(err, errcap, "%s line %d: not a SETTING=value line", file, line);
                return err;
            }
            if (keys) {
                int known = 0;
                for (int k = 0; keys[k]; k++)
                    known |= strlen(keys[k]) == kl && !memcmp(keys[k], p, kl);
                if (!known) {
                    snprintf(err, errcap, "%s line %d: unknown setting %.*s", file, line, (int)kl, p);
                    return err;
                }
            }
            for (const char *q = out; *q; q = strchr(q, '\n') + 1)
                if (!strncmp(q, p, kl + 1)) {
                    snprintf(err, errcap, "%s line %d: %.*s given twice", file, line, (int)kl, p);
                    return err;
                }
            if (o + n + 2 > cap) {
                snprintf(err, errcap, "%s is too long", file);
                return err;
            }
            memcpy(out + o, p, n), o += n, out[o++] = '\n', out[o] = 0;
        }
        p = e ? e + 1 : p + strlen(p);
    }
    return NULL;
}

/* the value of KEY in card_lines() output, or NULL */
static const char *card_get(const char *lines, const char *key, char *buf, size_t cap)
{
    size_t kl = strlen(key);
    for (const char *q = lines; *q; q = strchr(q, '\n') + 1)
        if (!strncmp(q, key, kl) && q[kl] == '=') {
            size_t n = (size_t)(strchr(q, '\n') - q) - kl - 1;
            if (n >= cap)
                n = cap - 1;
            memcpy(buf, q + kl + 1, n), buf[n] = 0;
            return buf;
        }
    return NULL;
}

/* parapet-setupd import SAVED OUT MAC CARDDIR: CARDDIR/setup.txt (the setup page's fields) checked as the page checks
 * them, plus the dashboard's camera.conf, dashboard.conf, stream.conf and authorized_keys if the card has them, into
 * the candidate OUT/new as the page writes it. Exit 0: candidate ready; 1: the reason on stdout (one line). */
static int import_card(const char *dir)
{
    static char raw[4096], lines[4096], path[512], err[160], v[160];
    static const char *const SETUP_KEYS[] = {"WIFI_NAME", "WIFI_PASSWORD", "CAMERA_PASSWORD", "CAMERA_NAME", "TIMEZONE", NULL};
    static form f;
    choice c;
    const char *why = NULL;
    memset(&f, 0, sizeof f);
    snprintf(path, sizeof path, "%s/setup.txt", dir);
    long n = read_file(path, raw, sizeof raw);
    if (n < 0)
        why = "setup.txt is missing, unreadable or over 4 KB";
    else
        why = card_lines("setup.txt", raw, SETUP_KEYS, lines, sizeof lines, err, sizeof err);
    if (!why) {
        /* each value into its form field; one too long for the field is refused here (never cut short) */
        static const struct {
            const char *key, *why;
            size_t off, cap;
        } F[] = {
            {"WIFI_NAME", "WIFI_NAME: the Wi-Fi network name must be 1 to 32 bytes", offsetof(form, ssid), 33},
            {"WIFI_PASSWORD", "WIFI_PASSWORD: the Wi-Fi password must be 8 to 63 printable characters or 64 hex digits",
             offsetof(form, psk), sizeof f.psk},
            {"CAMERA_PASSWORD", "CAMERA_PASSWORD: the camera password must be 8 to 63 characters", offsetof(form, pw), sizeof f.pw},
            {"CAMERA_NAME", "CAMERA_NAME: the camera name must be 1 to 63 letters, digits or dashes", offsetof(form, name),
             sizeof f.name},
            {"TIMEZONE", "TIMEZONE: the time zone must look like America/New_York", offsetof(form, tz), sizeof f.tz},
        };
        int *have[] = {&f.have_ssid, &f.have_psk, &f.have_pw, &f.have_name, &f.have_tz};
        snprintf(f.net, sizeof f.net, "other");
        for (size_t i = 0; !why && i < sizeof F / sizeof F[0]; i++) {
            if (!card_get(lines, F[i].key, v, sizeof v))
                continue;
            size_t l = strlen(v);
            if (l >= F[i].cap || l + 1 >= sizeof v)
                why = F[i].why;
            else
                memcpy((char *)&f + F[i].off, v, l + 1), *have[i] = i >= 3 || l > 0;
        }
        f.ssid_len = strlen(f.ssid);
        if (!why && !f.have_ssid)
            why = "WIFI_NAME is missing";
    }
    if (!why)
        why = validate(&f, &c);
    memset(raw, 0, sizeof raw), memset(lines, 0, sizeof lines), memset(v, 0, sizeof v);
    /* the dashboard's own files, as they are on a camera (any keys: each daemon checks its own) */
    static char camconf[2048];
    static const char *const FILES[] = {"dashboard.conf", "stream.conf", "authorized_keys"};
    for (int i = 0; !why && i < 3; i++) {
        snprintf(path, sizeof path, "%s/%s", dir, FILES[i]);
        if (access(path, F_OK))
            continue;
        if (read_file(path, raw, sizeof extra[0].data) < 0) {
            snprintf(err, sizeof err, "%s is unreadable or over 2 KB", FILES[i]);
            why = err;
        } else if (i < 2)
            why = card_lines(FILES[i], raw, NULL, extra[n_extra].data, sizeof extra[0].data, err, sizeof err);
        else { /* authorized_keys: ssh-ed25519 lines (the dashboard's rule), at most 8 */
            size_t o = 0;
            int keys = 0, line = 0;
            for (char *l = raw, *e; !why && *l; l = e ? e + 1 : l + strlen(l)) {
                e = strchr(l, '\n');
                if (e)
                    *e = 0;
                line++;
                size_t ll = strlen(l);
                while (ll && l[ll - 1] == '\r')
                    l[--ll] = 0;
                if (!ll || l[0] == '#')
                    continue;
                if (strncmp(l, "ssh-ed25519 AAAA", 16) || ++keys > 8 || o + ll + 2 > sizeof extra[0].data) {
                    snprintf(err, sizeof err, "authorized_keys line %d: not one of up to 8 ssh-ed25519 keys", line);
                    why = err;
                } else
                    memcpy(extra[n_extra].data + o, l, ll), o += ll, extra[n_extra].data[o++] = '\n';
            }
            extra[n_extra].data[o] = 0;
        }
        if (!why)
            extra[n_extra++].name = FILES[i];
    }
    if (!why) { /* camera.conf: the card's, with NAME/TIMEZONE from setup.txt (or the saved/default ones) */
        snprintf(path, sizeof path, "%s/camera.conf", dir);
        static char card_cam[2048];
        card_cam[0] = 0;
        if (!access(path, F_OK)) {
            if (read_file(path, raw, sizeof card_cam) < 0) {
                why = "camera.conf is unreadable or over 2 KB";
            } else if (!(why = card_lines("camera.conf", raw, NULL, card_cam, sizeof card_cam, err, sizeof err))) {
                char nm[64], tz[48];
                const char *cn = card_get(card_cam, "NAME", nm, sizeof nm), *ct = card_get(card_cam, "TIMEZONE", tz, sizeof tz);
                if (!f.have_name && cn) {
                    snprintf(f.name, sizeof f.name, "%s", cn), f.have_name = 1;
                    if (name_check(f.name))
                        why = "camera.conf: NAME must be 1 to 63 letters, digits or dashes";
                }
                if (!f.have_tz && ct) {
                    snprintf(f.tz, sizeof f.tz, "%s", ct), f.have_tz = 1;
                    if (tz_check(f.tz))
                        why = "camera.conf: TIMEZONE must look like America/New_York";
                }
                size_t o = 0;
                if (!why)
                    o = (size_t)snprintf(camconf, sizeof camconf, "NAME=%s\nTIMEZONE=%s\n", f.have_name ? f.name : S.name,
                                         f.have_tz ? f.tz : S.tz);
                for (const char *q = card_cam; !why && *q; q = strchr(q, '\n') + 1) {
                    size_t ll = (size_t)(strchr(q, '\n') - q) + 1;
                    if (!strncmp(q, "NAME=", 5) || !strncmp(q, "TIMEZONE=", 9))
                        continue;
                    if (o + ll >= sizeof camconf)
                        why = "camera.conf is too long";
                    else
                        memcpy(camconf + o, q, ll), o += ll, camconf[o] = 0;
                }
                if (!why)
                    import_cam = camconf;
            }
        }
    }
    memset(raw, 0, sizeof raw);
    if (!why)
        why = save(&f, &c);
    memset(&f, 0, sizeof f);
    if (why) {
        printf("%s\n", why);
        return 1;
    }
    printf("ok\n");
    return 0;
}

/* ---------------------------------------------------------------- captive-portal DNS */
/* Every A query is answered with the hotspot's own address (TTL 10 s), anything else with no records: phones'
 * connectivity checks then reach this server and open the page by themselves (and stay on the hotspot). */
static int dns_fd = -1;
static uint32_t dns_ip; /* network order */
static void dns_one(void)
{
    uint8_t q[512], r[600];
    struct sockaddr_in from;
    socklen_t fl = sizeof from;
    ssize_t got = recvfrom(dns_fd, q, sizeof q, 0, (struct sockaddr *)&from, &fl);
    if (got < 12)
        return;
    size_t n = (size_t)got, i = 12;
    if ((q[2] & 0x80) || (q[2] >> 3 & 0xf) || q[4] || q[5] != 1)
        return; /* not a standard query with one question */
    while (i < n && q[i]) {
        if (q[i] & 0xc0)
            return; /* no compression in a question */
        i += (size_t)q[i] + 1;
    }
    if (i + 5 > n)
        return;
    i++;
    unsigned qtype = (unsigned)q[i] << 8 | q[i + 1], qclass = (unsigned)q[i + 2] << 8 | q[i + 3];
    i += 4;
    memcpy(r, q, i);
    r[2] = (uint8_t)(0x84 | (q[2] & 0x01)); /* response, authoritative, RD as asked */
    r[3] = 0;
    int ans = (qtype == 1 || qtype == 255) && qclass == 1;
    r[6] = 0, r[7] = (uint8_t)ans, r[8] = r[9] = r[10] = r[11] = 0;
    if (ans) {
        static const uint8_t a[12] = {0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4};
        memcpy(r + i, a, sizeof a);
        memcpy(r + i + sizeof a, &dns_ip, 4);
        i += sizeof a + 4;
    }
    sendto(dns_fd, r, i, 0, (struct sockaddr *)&from, fl);
}

/* ---------------------------------------------------------------- HTTP */
static void respond_as(int fd, const char *status, const char *type, const char *body, size_t len, int head_only)
{
    char hdr[256];
    int h = snprintf(hdr, sizeof hdr,
                     "HTTP/1.0 %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
                     "Cache-Control: no-store\r\nConnection: close\r\n\r\n", status, type, len);
    if (write_all(fd, hdr, (size_t)h) == 0 && !head_only)
        write_all(fd, body, len);
}

static void respond(int fd, const char *status, const char *body, size_t len, int head_only)
{
    respond_as(fd, status, "text/html; charset=utf-8", body, len, head_only);
}

static int read_some(int fd, char *buf, size_t cap)
{
    for (;;) {
        ssize_t r = read(fd, buf, cap);
        if (r < 0 && errno == EINTR)
            continue;
        return (int)r;
    }
}

static int setup_mode;

/* the request's Host header names another server (a phone's connectivity check, resolved here by our DNS) */
static int foreign_host(const char *req, const char *body)
{
    for (const char *h = strchr(req, '\n'); h && h + 1 < body; h = strchr(h + 1, '\n')) {
        if (strncasecmp(h + 1, "Host:", 5))
            continue;
        const char *v = h + 6;
        while (*v == ' ' || *v == '\t')
            v++;
        size_t n = strcspn(v, ":\r\n"), al = strlen(S.addr);
        return !(n == al && !strncmp(v, S.addr, al));
    }
    return 0; /* HTTP/1.0 without Host: ours */
}

/* returns 1 when a valid setup was saved or a rescan asked for (the server then exits) */
static int serve_one(int fd, const struct sockaddr_in *peer)
{
    static char req[HEAD_MAX + BODY_MAX + 1];
    char ip[INET_ADDRSTRLEN] = "?";
    inet_ntop(AF_INET, &peer->sin_addr, ip, sizeof ip);
    struct timeval tv = {5, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    size_t n = 0;
    char *body = NULL;
    while (!body) {
        if (n >= HEAD_MAX - 1) {
            fprintf(stderr, "setupd: %s: no complete request (timeout, oversize or closed)\n", ip);
            return 0;
        }
        int r = read_some(fd, req + n, HEAD_MAX - 1 - n);
        if (r <= 0) {
            fprintf(stderr, "setupd: %s: no complete request (timeout, oversize or closed)\n", ip);
            return 0;
        }
        n += (size_t)r;
        req[n] = 0;
        char *e = strstr(req, "\r\n\r\n");
        if (e)
            body = e + 4;
        else if ((e = strstr(req, "\n\n")))
            body = e + 2;
    }
    char method[8] = "", path[128] = "";
    if (sscanf(req, "%7s %127s", method, path) != 2) {
        respond(fd, "400 Bad Request", "bad request\n", 12, 0);
        fprintf(stderr, "setupd: %s: unparsable request\n", ip);
        return 0;
    }
    for (char *c = path; *c; c++) /* log-safe */
        if (*c < 0x21 || *c > 0x7e)
            *c = '?';
    int head = strcmp(method, "HEAD") == 0;
    if (strcmp(method, "GET") == 0 || head) {
        if (foreign_host(req, body)) { /* captive-portal check: send the phone to the page */
            char loc[96], hdr[256];
            snprintf(loc, sizeof loc, S.port == 80 ? "http://%s/" : "http://%s:%u/", S.addr, S.port);
            int h = snprintf(hdr, sizeof hdr, "HTTP/1.0 302 Found\r\nLocation: %s\r\nContent-Length: 0\r\n"
                                              "Cache-Control: no-store\r\nConnection: close\r\n\r\n", loc);
            write_all(fd, hdr, (size_t)h);
            fprintf(stderr, "setupd: %s %s %s 302\n", ip, method, path);
            return 0;
        }
        /* the icon is inline in the page; a browser asking anyway gets no second copy of the form */
        if (!strcmp(path, "/favicon.ico")) {
            respond_as(fd, "204 No Content", "image/x-icon", "", 0, 1);
            fprintf(stderr, "setupd: %s %s %s 204\n", ip, method, path);
            return 0;
        }
        if (!strcmp(path, "/favicon.svg")) {
            respond_as(fd, "200 OK", "image/svg+xml", FAVICON_SVG, sizeof FAVICON_SVG - 1, head);
            fprintf(stderr, "setupd: %s %s %s 200\n", ip, method, path);
            return 0;
        }
        if (setup_mode) {
            render_form(NULL, NULL);
            respond(fd, "200 OK", out_page, out_len, head);
        } else
            respond(fd, "200 OK", page, page_len, head);
        fprintf(stderr, "setupd: %s %s %s 200\n", ip, method, path);
        return 0;
    }
    enum { SAVE, RESCAN, NONE } act = NONE;
    if (setup_mode && !strcmp(method, "POST"))
        act = !strcmp(path, "/save") ? SAVE : !strcmp(path, "/rescan") ? RESCAN : NONE;
    if (act == NONE) {
        respond(fd, "405 Method Not Allowed", "method not allowed\n", 19, 0);
        fprintf(stderr, "setupd: %s %s %s 405\n", ip, method, path);
        return 0;
    }
    /* POST: Content-Length body, at most BODY_MAX */
    long clen = -1;
    for (char *h = strchr(req, '\n'); h && h + 1 < body; h = strchr(h + 1, '\n'))
        if (!strncasecmp(h + 1, "Content-Length:", 15))
            clen = strtol(h + 16, NULL, 10);
    if (clen < 0 || clen > BODY_MAX) {
        respond(fd, "413 Payload Too Large", "form missing or too large\n", 26, 0);
        fprintf(stderr, "setupd: %s POST %s 413\n", ip, path);
        return 0;
    }
    size_t have = n - (size_t)(body - req);
    while (have < (size_t)clen) {
        int r = read_some(fd, body + have, (size_t)clen - have);
        if (r <= 0) {
            fprintf(stderr, "setupd: %s POST %s: incomplete form\n", ip, path);
            return 0;
        }
        have += (size_t)r;
    }
    body[clen] = 0;
    if (act == RESCAN) {
        char rp[256];
        snprintf(rp, sizeof rp, "%s/rescan", S.out);
        int rfd = open(rp, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
        if (rfd < 0 || close(rfd) < 0) {
            render_form("the camera could not start a new scan", NULL);
            respond(fd, "500 Internal Server Error", out_page, out_len, 0);
            fprintf(stderr, "setupd: %s POST /rescan 500\n", ip);
            return 0;
        }
        page_head();
        put("<section class=\"card next\"><h1>Scanning for networks</h1>"
            "<p>The hotspot will close for about 30 seconds.</p>"
            "<p>Rejoin <b>Parapet-Setup-%s</b>. If setup doesn’t open, visit</p>"
            "<code class=\"addr\">http://%s/</code></section>", S.suffix, S.addr);
        put_foot();
        respond(fd, "200 OK", out_page, out_len, 0);
        fprintf(stderr, "setupd: %s POST /rescan 200\n", ip);
        return 1;
    }
    static form f;
    choice c;
    const char *err = parse_form(body, (size_t)clen, &f);
    memset(body, 0, (size_t)clen);
    if (!err)
        err = validate(&f, &c);
    if (!err)
        err = save(&f, &c);
    if (err) {
        render_form(err, &f);
        respond(fd, "400 Bad Request", out_page, out_len, 0);
        fprintf(stderr, "setupd: %s POST %s 400: %s\n", ip, path, err);
        memset(&f, 0, sizeof f), memset(&c, 0, sizeof c), memset(out_page, 0, out_len);
        return 0;
    }
    page_head();
    const char *name = f.have_name ? f.name : S.name;
    put("<section class=\"card next\" id=\"connecting\"><h1>Connecting to Wi-Fi</h1>"
        "<p>This hotspot will close while the camera tries ");
    if (!c.keep) {
        put("<b>");
        put_esc_n((const char *)c.ssid, c.sl);
        put("</b>");
    } else
        put("its saved network");
    put(". Settings are saved only if it connects.</p>"
        "<h2>Open the dashboard</h2><p>Join the same Wi-Fi on your phone, then open this address in your browser.</p>"
        "<code class=\"addr\">http://");
    put_esc(name);
    put(".local/</code><p>Sign in with your camera password. You’ll find the stream login under <b>Streams</b>.</p>"
        "<p class=\"hint\">If the address doesn’t work, look for <b>");
    put_esc(name);
    put("</b> in your router’s device list and open its IP address.</p></section>"
        "<section class=\"card\"><h2>If the hotspot returns</h2>"
        "<p class=\"hint\">If the camera can’t connect, <b>Parapet-Setup-%s</b> returns within about two minutes. "
        "Rejoin it and open <b>http://%s/</b> to see what happened and try again.</p></section>", S.suffix, S.addr);
    put_foot();
    respond(fd, "200 OK", out_page, out_len, 0);
    fprintf(stderr, "setupd: %s POST /save 200: candidate saved (%s Wi-Fi%s%s)\n", ip, c.keep ? "kept" : "new",
            f.have_name ? ", camera name" : "", f.have_pw ? ", password" : "");
    memset(&f, 0, sizeof f), memset(&c, 0, sizeof c);
    return 1;
}

static int listen_on(const char *addr, const char *port_s, int type)
{
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    char *end;
    long port = strtol(port_s, &end, 10);
    if (inet_pton(AF_INET, addr, &a.sin_addr) != 1 || *end || port < 1 || port > 65535) {
        fprintf(stderr, "setupd: bad address or port\n");
        exit(2);
    }
    a.sin_port = htons((unsigned short)port);
    int s = socket(AF_INET, type | SOCK_CLOEXEC, 0), one = 1;
    if (s >= 0)
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (s < 0 || bind(s, (struct sockaddr *)&a, sizeof a) < 0 || (type == SOCK_STREAM && listen(s, 8) < 0)) {
        fprintf(stderr, "setupd: cannot listen on %s:%ld%s: %s\n", addr, port, type == SOCK_STREAM ? "" : "/udp",
                strerror(errno));
        if (s >= 0)
            close(s);
        return -1;
    }
    return s;
}

int main(int argc, char **argv)
{
    int s;
    if (argc == 5 && !strcmp(argv[1], "serve")) {
        long n = read_file(argv[4], page, sizeof page);
        if (n < 0) {
            fprintf(stderr, "setupd: cannot load page %s (missing or over %d bytes)\n", argv[4], PAGE_MAX - 2);
            return 1;
        }
        if ((s = listen_on(argv[2], argv[3], SOCK_STREAM)) < 0)
            return 1;
        page_len = (size_t)n;
        S.addr = argv[2], S.port = (unsigned)atoi(argv[3]);
        fprintf(stderr, "setupd: serving %zu-byte page on %s:%s\n", page_len, argv[2], argv[3]);
    } else if (argc >= 7 && argc <= 9 && !strcmp(argv[1], "setup")) {
        S.addr = argv[2], S.saved = argv[4], S.out = argv[5], S.mac = argv[6], S.notefile = argc >= 8 ? argv[7] : NULL;
        S.scanfile = argc == 9 ? argv[8] : NULL;
        S.port = (unsigned)atoi(argv[3]);
        if (strlen(S.saved) > 200 || strlen(S.out) > 200 || strlen(S.addr) > 15) {
            fprintf(stderr, "setupd: directory paths over 200 characters\n");
            return 2;
        }
        size_t ml = strlen(S.mac);
        if (ml != 17) {
            fprintf(stderr, "setupd: MAC must look like 02:00:00:00:ab:cd\n");
            return 2;
        }
        snprintf(S.suffix, sizeof S.suffix, "%c%c%c%c", S.mac[12], S.mac[13], S.mac[15], S.mac[16]);
        for (char *c = S.suffix; *c; c++)
            if (*c >= 'a' && *c <= 'f')
                *c = (char)(*c - 32);
        struct stat st;
        if (stat(S.out, &st) < 0 || !S_ISDIR(st.st_mode)) {
            fprintf(stderr, "setupd: output directory %s missing\n", S.out);
            return 2;
        }
        load_saved();
        load_scan();
        const char *lim = getenv("SETUPD_LIMIT");
        S.limit = lim ? strtol(lim, NULL, 10) : 0;
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        S.t0 = now.tv_sec;
        if ((s = listen_on(argv[2], argv[3], SOCK_STREAM)) < 0)
            return 1;
        setup_mode = 1;
        fprintf(stderr, "setupd: setup form on %s:%s (saved: %s, %s; %d networks in range)\n", argv[2], argv[3],
                S.has_wifi ? "Wi-Fi" : "no Wi-Fi", S.has_pw ? "password" : "no password", S.n_nets);
    } else if (argc == 6 && !strcmp(argv[1], "import")) {
        S.saved = argv[2], S.out = argv[3], S.mac = argv[4];
        struct stat st;
        if (strlen(S.saved) > 200 || strlen(S.out) > 200 || strlen(argv[5]) > 200 || strlen(S.mac) != 17 ||
            stat(S.out, &st) < 0 || !S_ISDIR(st.st_mode)) {
            fprintf(stderr, "setupd: import: bad arguments\n");
            return 2;
        }
        load_saved();
        return import_card(argv[5]);
    } else {
        fprintf(stderr, "usage: parapet-setupd serve ADDR PORT PAGEFILE\n"
                        "       parapet-setupd setup ADDR PORT SAVED OUT MAC [NOTEFILE [SCANFILE]]\n"
                        "       parapet-setupd import SAVED OUT MAC CARDDIR\n");
        return 2;
    }
    /* captive-portal DNS on ADDR:53, both modes (SETUPD_DNS_PORT for tests; 0: none); the page works without it */
    const char *dp = getenv("SETUPD_DNS_PORT");
    if (!dp)
        dp = "53";
    if (strcmp(dp, "0") && (dns_fd = listen_on(argv[2], dp, SOCK_DGRAM)) >= 0)
        inet_pton(AF_INET, argv[2], &dns_ip);
    fprintf(stderr, "setupd: captive-portal DNS %s\n", dns_fd >= 0 ? "on" : "off");
    signal(SIGPIPE, SIG_IGN);
    struct pollfd pf[2] = {{.fd = s, .events = POLLIN}, {.fd = dns_fd, .events = POLLIN}};
    for (;;) {
        if (poll(pf, dns_fd >= 0 ? 2 : 1, -1) < 0)
            continue;
        if (dns_fd >= 0 && (pf[1].revents & POLLIN))
            dns_one();
        if (!(pf[0].revents & POLLIN))
            continue;
        struct sockaddr_in peer;
        socklen_t pl = sizeof peer;
        int c = accept4(s, (struct sockaddr *)&peer, &pl, SOCK_CLOEXEC);
        if (c < 0) {
            if (errno != EINTR)
                usleep(100000);
            continue;
        }
        int done = serve_one(c, &peer);
        shutdown(c, SHUT_WR);
        close(c);
        if (done)
            return 0;
    }
}
