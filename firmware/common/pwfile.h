/* Camera password file shared by setupd, webd and streamd.
 * Needs unistd/fcntl/stdio/string; crypt() is in musl's libc, glibc needs -lcrypt. */
#ifndef PARAPET_PWFILE_H
#define PARAPET_PWFILE_H
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "md5_core.h"
char *crypt(const char *key, const char *salt);

/* Single-line printable passwords, with a separate minimum for each account. */
static int printable_password(const char *pw, size_t minimum)
{
    size_t n = strlen(pw);
    if (n < minimum || n > 63)
        return 0;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)pw[i] < 0x20 || (unsigned char)pw[i] > 0x7e)
            return 0;
    return 1;
}

__attribute__((unused)) static int password_ok(const char *pw)
{
    return printable_password(pw, 8);
}

static int rtsp_password_ok(const char *pw)
{
    return printable_password(pw, 1);
}

/* a dedicated RTSP username: 1 to 32 URL-safe chars [A-Za-z0-9._-], never "root" */
__attribute__((unused)) static int rtsp_user_ok(const char *u)
{
    if (!u)
        return 0;
    size_t n = strlen(u);
    if (n < 1 || n > 32)
        return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)u[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok)
            return 0;
    }
    if (n == 4 &&
        (u[0] == 'r' || u[0] == 'R') && (u[1] == 'o' || u[1] == 'O') &&
        (u[2] == 'o' || u[2] == 'O') && (u[3] == 't' || u[3] == 'T'))
        return 0;
    return 1;
}

/* generate a 19-char URL-safe stream password (xxxx-xxxx-xxxx-xxxx, 80 bits from /dev/urandom) */
__attribute__((unused)) static int rtsp_pass_gen(char *out, size_t cap)
{
    static const char A[] = "abcdefghijklmnopqrstuvwxyz234567";
    _Static_assert(sizeof A == 33, "rtsp_pass_gen alphabet must be 32 chars");
    uint8_t r[16];
    if (!out || cap < 20)
        return -1;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0 || read(fd, r, sizeof r) != (ssize_t)sizeof r) {
        if (fd >= 0)
            close(fd);
        return -1;
    }
    close(fd);
    size_t j = 0;
    for (int i = 0; i < 16; i++) {
        if (i > 0 && (i % 4) == 0)
            out[j++] = '-';
        out[j++] = A[r[i] & 31];
    }
    out[j] = 0;
    return 0;
}

__attribute__((unused)) static int password_kv_get(const char *file, const char *key, char *out, size_t cap)
{
    if (!file || !key || !out || cap < 2)
        return 0;
    size_t kl = strlen(key);
    const char *p = file;
    while (*p) {
        if (!strncmp(p, key, kl) && p[kl] == '=') {
            const char *v = p + kl + 1;
            size_t n = strcspn(v, "\r\n");
            if (n >= cap)
                return 0;
            memcpy(out, v, n);
            out[n] = 0;
            return 1;
        }
        p += strcspn(p, "\n");
        if (*p == '\n')
            p++;
    }
    return 0;
}

__attribute__((unused)) static int password_shadow_hash(const char *pw, char *out, size_t cap)
{
    static const char A[] = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    uint8_t r[16];
    char salt[3 + 16 + 2] = "$6$";
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0 || read(fd, r, sizeof r) != (ssize_t)sizeof r) {
        if (fd >= 0)
            close(fd);
        return -1;
    }
    close(fd);
    for (int i = 0; i < 16; i++)
        salt[3 + i] = A[r[i] & 63];
    salt[19] = '$', salt[20] = 0;
    const char *h = crypt(pw, salt);
    if (!h || strncmp(h, salt, 20) || strlen(h) > 120 || strlen(h) + 1 > cap)
        return -1;
    strcpy(out, h);
    return 0;
}

#define RTSP_REALM "parapet"

/* One profile format for all services. The admin password is stored only as a
 * shadow hash. The stream password also appears in authenticated copy URLs. */
struct rtsp_credentials {
    char user[33], pass[64], ha1[33];
};

static int rtsp_credentials_read(const char *file, struct rtsp_credentials *r)
{
    char realm[sizeof RTSP_REALM], expected[33];
    if (!password_kv_get(file, "RTSP_USER", r->user, sizeof r->user) || !rtsp_user_ok(r->user) ||
        !password_kv_get(file, "RTSP_REALM", realm, sizeof realm) || strcmp(realm, RTSP_REALM) ||
        !password_kv_get(file, "RTSP_PASS", r->pass, sizeof r->pass) || !rtsp_password_ok(r->pass) ||
        !password_kv_get(file, "RTSP_HA1", r->ha1, sizeof r->ha1))
        return 0;
    const char *parts[] = {r->user, RTSP_REALM, r->pass};
    md5_hex_join(expected, parts, 3);
    return !strcmp(expected, r->ha1);
}

static int password_format(const char *shadow, const char *user, const char *pass, char *out, size_t cap)
{
    char ha1[33], gen[20];
    if (!rtsp_user_ok(user))
        return -1;
    if (!pass) {
        if (rtsp_pass_gen(gen, sizeof gen))
            return -1;
        pass = gen;
    }
    if (!rtsp_password_ok(pass))
        return -1;
    const char *parts[] = {user, RTSP_REALM, pass};
    md5_hex_join(ha1, parts, 3);
    int n = snprintf(out, cap, "SHADOW=%s\nRTSP_USER=%s\nRTSP_REALM=" RTSP_REALM "\nRTSP_HA1=%s\nRTSP_PASS=%s\n",
                     shadow, user, ha1, pass);
    return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

__attribute__((unused)) static int password_file(const char *pw, char *out, size_t cap)
{
    char hash[160];
    if (password_shadow_hash(pw, hash, sizeof hash))
        return -1;
    return password_format(hash, "parapet", NULL, out, cap);
}

__attribute__((unused)) static int password_update_admin(const char *old_file, const char *new_admin_pw,
                                                         char *out, size_t cap)
{
    struct rtsp_credentials r;
    char hash[160];
    if (!rtsp_credentials_read(old_file, &r) || password_shadow_hash(new_admin_pw, hash, sizeof hash))
        return -1;
    return password_format(hash, r.user, r.pass, out, cap);
}

__attribute__((unused)) static int password_update_rtsp(const char *old_file, const char *user, const char *pass,
                                                        char *out, size_t cap)
{
    char shadow[160], current[33];
    if (!password_kv_get(old_file, "SHADOW", shadow, sizeof shadow) ||
        strncmp(shadow, "$6$", 3) || strlen(shadow) < 20)
        return -1;
    if (!user) {
        if (!password_kv_get(old_file, "RTSP_USER", current, sizeof current))
            return -1;
        user = current;
    }
    return password_format(shadow, user, pass, out, cap);
}

/* does pw match the SHADOW= hash in a password file's contents? */
__attribute__((unused)) static int password_check(const char *file, const char *pw)
{
    const char *p = strstr(file, "SHADOW=");
    char hash[160];
    if (!p || (p != file && p[-1] != '\n'))
        return 0;
    p += 7;
    size_t n = strcspn(p, "\r\n");
    if (n < 20 || n >= sizeof hash || strncmp(p, "$6$", 3))
        return 0;
    memcpy(hash, p, n), hash[n] = 0;
    const char *h = crypt(pw, hash);
    if (!h || strlen(h) != n)
        return 0;
    unsigned char d = 0;   /* constant time over the hash */
    for (size_t i = 0; i < n; i++)
        d |= (unsigned char)(h[i] ^ hash[i]);
    return d == 0;
}
#endif
