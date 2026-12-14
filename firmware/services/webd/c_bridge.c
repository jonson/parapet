/*
 * Minimal C bridge for parapet-webd (Zig 0.15):
 * - Reuses firmware/common/pwfile.h (crypt() SHA-512 $6$ hashes + RTSP_HA1 MD5)
 * - Handles ABI/macro-sensitive POSIX glue: SCM_RIGHTS, getifaddrs, fork/exec hook, socket listen/accept4
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/klog.h>
#include <sys/socket.h>
#include <sys/statvfs.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

#include "../../common/pwfile.h"

int webd_pw_ok(const char *pw)
{
    return password_ok(pw);
}

int webd_rtsp_read(const char *file, struct rtsp_credentials *r)
{
    return rtsp_credentials_read(file, r);
}

int webd_rtsp_password_ok(const char *pw)
{
    return rtsp_password_ok(pw);
}

int webd_rtsp_user_ok(const char *u)
{
    return rtsp_user_ok(u);
}

int webd_pw_file(const char *pw, char *out, size_t cap)
{
    return password_file(pw, out, cap);
}

int webd_pw_update_admin(const char *old_file, const char *new_pw, char *out, size_t cap)
{
    return password_update_admin(old_file, new_pw, out, cap);
}

int webd_pw_update_rtsp(const char *old_file, const char *user, const char *pw, char *out, size_t cap)
{
    return password_update_rtsp(old_file, user, pw, out, cap);
}

int webd_pw_check(const char *file, const char *pw)
{
    return password_check(file, pw);
}

void webd_setup_signals(void)
{
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stderr, NULL, _IOLBF, 0);
}

int webd_get_ipv4(char *out, size_t cap)
{
    struct ifaddrs *ifa = NULL, *i;
    if (!out || cap == 0)
        return -1;
    out[0] = 0;
    if (getifaddrs(&ifa) != 0)
        return -1;
    int found = 0;
    for (i = ifa; i; i = i->ifa_next) {
        if (i->ifa_addr && i->ifa_addr->sa_family == AF_INET && strcmp(i->ifa_name, "lo")) {
            inet_ntop(AF_INET, &((struct sockaddr_in *)i->ifa_addr)->sin_addr, out, (socklen_t)cap);
            found = 1;
            if (!strcmp(i->ifa_name, "wlan0"))
                break;
        }
    }
    freeifaddrs(ifa);
    return found ? 0 : -1;
}

int webd_get_netmask(char *out, size_t cap)
{
    struct ifaddrs *ifa = NULL, *i;
    if (!out || cap == 0)
        return -1;
    out[0] = 0;
    if (getifaddrs(&ifa) != 0)
        return -1;
    int found = 0;
    for (i = ifa; i; i = i->ifa_next) {
        if (i->ifa_addr && i->ifa_addr->sa_family == AF_INET && i->ifa_netmask && strcmp(i->ifa_name, "lo")) {
            inet_ntop(AF_INET, &((struct sockaddr_in *)i->ifa_netmask)->sin_addr, out, (socklen_t)cap);
            found = 1;
            if (!strcmp(i->ifa_name, "wlan0"))
                break;
        }
    }
    freeifaddrs(ifa);
    return found ? 0 : -1;
}

int webd_live_send(const char *sock_path, int fd, const char *msg, size_t msg_len)
{
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    size_t plen = strlen(sock_path);
    if (plen >= sizeof sa.sun_path)
        return -1;
    memcpy(sa.sun_path, sock_path, plen + 1);
    int u = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (u < 0)
        return -1;
    if (connect(u, (struct sockaddr *)&sa, sizeof sa) != 0) {
        close(u);
        return -1;
    }
    union {
        struct cmsghdr h;
        char b[CMSG_SPACE(sizeof(int))];
    } cb;
    memset(&cb, 0, sizeof cb);
    struct iovec iov = {(void *)msg, msg_len};
    struct msghdr mh;
    memset(&mh, 0, sizeof mh);
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    if (fd >= 0) {
        mh.msg_control = cb.b;
        mh.msg_controllen = sizeof cb.b;
        struct cmsghdr *h = CMSG_FIRSTHDR(&mh);
        h->cmsg_level = SOL_SOCKET;
        h->cmsg_type = SCM_RIGHTS;
        h->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(h), &fd, sizeof fd);
    }
    ssize_t n = sendmsg(u, &mh, MSG_NOSIGNAL);
    close(u);
    return n == (ssize_t)msg_len ? 0 : -1;
}

int webd_hook(const char *hook_path, const char *action, const char *arg)
{
    pid_t p = fork();
    if (p < 0)
        return -1;
    if (p == 0) {
        for (int fd = 3; fd < 1024; fd++)
            close(fd);
        signal(SIGPIPE, SIG_DFL);
        execl(hook_path, hook_path, action, arg, (char *)NULL);
        _exit(127);
    }
    int st = 0;
    while (waitpid(p, &st, 0) < 0) {
        if (errno != EINTR)
            return -1;
    }
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
}

int webd_listen(const char *addr, int port)
{
    int ls = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (ls < 0)
        return -1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, addr, &sa.sin_addr) != 1) {
        close(ls);
        return -2;
    }
    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(ls, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(ls, 8) != 0) {
        int e = errno;
        close(ls);
        errno = e;
        return -1;
    }
    return ls;
}

int webd_accept(int ls, char ip_out[16])
{
    struct sockaddr_in peer;
    socklen_t pl = sizeof peer;
    int fd = accept4(ls, (struct sockaddr *)&peer, &pl, SOCK_CLOEXEC);
    if (fd < 0)
        return -1;
    struct timeval tv = {5, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    inet_ntop(AF_INET, &peer.sin_addr, ip_out, 16);
    return fd;
}

int webd_statvfs(const char *path, uint64_t *total_kb, uint64_t *used_kb)
{
    struct statvfs st;
    if (!path || statvfs(path, &st) != 0)
        return -1;
    uint64_t fr = st.f_frsize ? (uint64_t)st.f_frsize : (uint64_t)st.f_bsize;
    uint64_t tot = (uint64_t)st.f_blocks * fr;
    uint64_t freeb = (uint64_t)st.f_bfree * fr;
    uint64_t used = tot >= freeb ? (tot - freeb) : 0;
    if (total_kb)
        *total_kb = tot / 1024;
    if (used_kb)
        *used_kb = used / 1024;
    return 0;
}

long webd_read_tail(const char *path, char *out, size_t cap)
{
    if (!path || !out || cap < 2)
        return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    off_t sz = lseek(fd, 0, SEEK_END);
    int truncated = 0;
    if (sz < 0) {
        close(fd);
        return -1;
    }
    size_t want = cap - 1;
    off_t start = 0;
    if ((uint64_t)sz > (uint64_t)want) {
        start = sz - (off_t)want;
        truncated = 1;
    }
    if (lseek(fd, start, SEEK_SET) < 0) {
        close(fd);
        return -1;
    }
    size_t n = 0;
    while (n < want) {
        ssize_t r = read(fd, out + n, want - n);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            break;
        n += (size_t)r;
    }
    close(fd);
    out[n] = 0;
    if (truncated) {
        char *nl = memchr(out, '\n', n);
        if (nl && (size_t)(nl - out + 1) < n) {
            size_t skip = (size_t)(nl - out + 1);
            memmove(out, out + skip, n - skip);
            n -= skip;
            out[n] = 0;
        }
    }
    return (long)n;
}

long webd_dmesg(char *out, size_t cap)
{
    if (!out || cap < 2)
        return -1;
    int n = klogctl(3, out, (int)(cap - 1));
    if (n < 0)
        return -1;
    out[n] = 0;
    return (long)n;
}

void webd_time_fmt(char *utc_out, size_t utc_cap, char *local_out, size_t local_cap)
{
    time_t now = time(NULL);
    struct tm tm;
    if (utc_out && utc_cap > 0) {
        utc_out[0] = 0;
        if (gmtime_r(&now, &tm))
            strftime(utc_out, utc_cap, "%Y-%m-%d %H:%M:%S UTC", &tm);
    }
    if (local_out && local_cap > 0) {
        local_out[0] = 0;
        const char *tz_file = getenv("WEBD_TZ_FILE");
        if (!tz_file || !tz_file[0])
            tz_file = "/etc/TZ";
        FILE *f = fopen(tz_file, "r");
        if (f) {
            char tz[64];
            if (fgets(tz, sizeof tz, f)) {
                tz[strcspn(tz, "\r\n")] = 0;
                if (tz[0]) {
                    setenv("TZ", tz, 1);
                    tzset();
                }
            }
            fclose(f);
        }
        if (localtime_r(&now, &tm))
            strftime(local_out, local_cap, "%Y-%m-%d %H:%M:%S %Z", &tm);
    }
}
