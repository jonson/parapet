/*
 * parapet-wd: three-tier robustness supervisor for Parapet / Defender GO 2K.
 *
 *   parapet-wd [-r ROMDIR] [-t RUNDIR] [-x HOOK] [-w WDTDEV] [-T WDT_SEC]
 *               [-p RTSP_PORT] [-i CHECK_SEC] [-g GRACE_SEC] [-m MIN_REBOOT_UPTIME]
 *               [-O OTA_DIR] [-N]
 *
 * 1. Hardware watchdog (/dev/watchdog): sets timeout, reads back actual driver timeout
 *    (DesignWare WDT clamps to discrete periods), feeds every clamp(timeout/3, 2, 10) s.
 *    During OTA (/tmp/parapet-ota present), keeps feeding safely while pausing restarts.
 *    Runs from a RAM copy (/tmp/parapet/parapet-wd) so umount /ipc during OTA succeeds.
 * 2. Active stream-liveness watchdog (S32prudyntwd pattern): verifies RTSP OPTIONS on
 *    127.0.0.1:554, streamd.status freshness + encoder=running, and advancing FRAME= in
 *    replay.status; bounded streamd restarts with cooldown -> watchdog-backed reboot.
 * 3. Wi-Fi loss recovery + opt-in gateway-ping watchdog (S52netwatch pattern): detects
 *    dropped Wi-Fi/DHCP and reconnects via hook without falling back to setup mode; drives
 *    status LED blink while Wi-Fi is lost and restores saved LED on recovery; optional
 *    NETWATCH=on in network.conf pings target/gateway before rebooting after N failures.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/watchdog.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig)
{
    (void)sig;
    g_stop = 1;
}

static uint64_t mono_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec > 0 ? (uint64_t)ts.tv_sec : 0;
}

static uint64_t sys_uptime_sec(void)
{
    FILE *f = fopen("/proc/uptime", "r");
    if (!f)
        return mono_sec();
    double up = 0;
    int ok = fscanf(f, "%lf", &up) == 1;
    fclose(f);
    return (ok && up > 0) ? (uint64_t)up : mono_sec();
}

static int read_kv(const char *path, const char *key, char *out, size_t cap)
{
    out[0] = 0;
    FILE *f = fopen(path, "r");
    if (!f)
        return 0;
    size_t klen = strlen(key);
    char line[256];
    int found = 0;
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = 0;
        if (!strncmp(line, key, klen) && line[klen] == '=') {
            snprintf(out, cap, "%.*s", (int)(cap - 1), line + klen + 1);
            found = 1;
            break;
        }
    }
    fclose(f);
    return found;
}

static int write_atomic(const char *path, const char *content)
{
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

static int run_hook(const char *hook, const char *action, const char *arg)
{
    if (!hook || !hook[0])
        return -1;
    pid_t p = fork();
    if (p < 0)
        return -1;
    if (p == 0) {
        for (int fd = 3; fd < 128; fd++)
            close(fd);
        signal(SIGPIPE, SIG_DFL);
        execl(hook, hook, action, arg, (char *)NULL);
        _exit(127);
    }
    int st = 0;
    while (waitpid(p, &st, 0) < 0) {
        if (errno != EINTR)
            return -1;
    }
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
}

static int default_gateway(char *out, size_t cap)
{
    out[0] = 0;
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

static int rtsp_probe(int port)
{
    if (port <= 0)
        return 1;
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    int rc = connect(fd, (struct sockaddr *)&sa, sizeof sa);
    if (rc < 0 && errno != EINPROGRESS) {
        close(fd);
        return 0;
    }
    struct pollfd pfd = {.fd = fd, .events = POLLOUT};
    if (poll(&pfd, 1, 2000) <= 0) {
        close(fd);
        return 0;
    }
    int soerr = 0;
    socklen_t sl = sizeof soerr;
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) != 0 || soerr != 0) {
        close(fd);
        return 0;
    }

    static const char req[] = "OPTIONS rtsp://127.0.0.1/ch0 RTSP/1.0\r\nCSeq: 1\r\n\r\n";
    if (send(fd, req, sizeof req - 1, MSG_NOSIGNAL) != (ssize_t)(sizeof req - 1)) {
        close(fd);
        return 0;
    }

    pfd.events = POLLIN;
    if (poll(&pfd, 1, 2000) <= 0) {
        close(fd);
        return 0;
    }
    char resp[256];
    ssize_t n = recv(fd, resp, sizeof resp - 1, 0);
    close(fd);
    if (n < 12)
        return 0;
    resp[n] = 0;
    return strncmp(resp, "RTSP/1.0 200", 12) == 0;
}

static int streamd_status_ok(const char *run_dir, int max_age_s)
{
    char path[512];
    snprintf(path, sizeof path, "%s/streamd.status", run_dir);
    struct stat st;
    if (stat(path, &st) != 0)
        return 0;
    time_t now = time(NULL);
    if (now > st.st_mtime && (now - st.st_mtime) > max_age_s)
        return 0;
    char enc[32];
    if (!read_kv(path, "encoder", enc, sizeof enc))
        return 0;
    return strcmp(enc, "running") == 0;
}

static int replay_frame_read(const char *run_dir, uint64_t *frame_out)
{
    char path[512], val[32];
    snprintf(path, sizeof path, "%s/replay.status", run_dir);
    if (!read_kv(path, "FRAME", val, sizeof val) || !val[0])
        return 0;
    char *end = NULL;
    unsigned long long v = strtoull(val, &end, 10);
    if (end == val)
        return 0;
    *frame_out = (uint64_t)v;
    return 1;
}

static int wifi_apply_testing(const char *run_dir)
{
    char path[512];
    snprintf(path, sizeof path, "%s/wifi-apply.state", run_dir);
    FILE *f = fopen(path, "r");
    if (!f)
        return 0;
    char buf[32] = {0};
    int r = fgets(buf, sizeof buf, f) != NULL;
    fclose(f);
    return r && strncmp(buf, "testing", 7) == 0;
}

static void restore_saved_led(const char *rom_dir, const char *hook)
{
    char path[512], val[16];
    snprintf(path, sizeof path, "%s/dashboard.conf", rom_dir);
    if (!read_kv(path, "LED", val, sizeof val) || strcmp(val, "on") != 0)
        snprintf(val, sizeof val, "off");
    run_hook(hook, "led", val);
}

static void wdt_feed(int wfd)
{
    if (wfd < 0)
        return;
    int dummy = 0;
    if (ioctl(wfd, WDIOC_KEEPALIVE, &dummy) != 0) {
        char c = 0;
        ssize_t r = write(wfd, &c, 1);
        (void)r;
    }
}

static void wdt_close_magic(int *wfd)
{
    if (*wfd < 0)
        return;
    char v = 'V';
    ssize_t r = write(*wfd, &v, 1);
    (void)r;
    int opt = WDIOS_DISABLECARD;
    ioctl(*wfd, WDIOC_SETOPTIONS, &opt);
    close(*wfd);
    *wfd = -1;
}

static void write_wd_status(const char *path, const char *wdt_state, int act_wdt_to,
                            const char *stream_state, int rtsp_ok, uint64_t frame,
                            int stream_restarts, int wifi_lost, int wifi_recovers,
                            int nw_enabled, const char *nw_target, int nw_fails,
                            const char *reboot_reason)
{
    char stbuf[512];
    if (reboot_reason) {
        snprintf(stbuf, sizeof stbuf,
                 "WDT=%s\nWDT_TIMEOUT=%d\nSTREAM=%s\nRTSP_OK=%d\nFRAME=%llu\n"
                 "STREAM_RESTARTS=%d\nWIFI=%s\nWIFI_RECOVERS=%d\n"
                 "NETWATCH=%s\nNETWATCH_TARGET=%s\nNETWATCH_FAILS=%d\nREBOOT_REASON=%s\n",
                 wdt_state, act_wdt_to, stream_state, rtsp_ok, (unsigned long long)frame,
                 stream_restarts, wifi_lost ? "lost" : "ok", wifi_recovers,
                 nw_enabled ? "on" : "off", nw_target, nw_fails, reboot_reason);
    } else {
        snprintf(stbuf, sizeof stbuf,
                 "WDT=%s\nWDT_TIMEOUT=%d\nSTREAM=%s\nRTSP_OK=%d\nFRAME=%llu\n"
                 "STREAM_RESTARTS=%d\nWIFI=%s\nWIFI_RECOVERS=%d\n"
                 "NETWATCH=%s\nNETWATCH_TARGET=%s\nNETWATCH_FAILS=%d\nLAST_CHECK_UPTIME=%llu\n",
                 wdt_state, act_wdt_to, stream_state, rtsp_ok, (unsigned long long)frame,
                 stream_restarts, wifi_lost ? "lost" : "ok", wifi_recovers,
                 nw_enabled ? "on" : "off", nw_target, nw_fails, (unsigned long long)sys_uptime_sec());
    }
    write_atomic(path, stbuf);
}

int main(int argc, char **argv)
{
    const char *rom_dir = "/rom/parapet";
    const char *run_dir = "/tmp/parapet";
    const char *hook = "/ipc/parapet/webd-hook.sh";
    const char *wdt_dev = "/dev/watchdog";
    const char *ota_dir = "/tmp/parapet-ota";
    int req_wdt_to = 60;
    int rtsp_port = 554;
    int check_sec = 30;
    int grace_sec = 45;
    int min_reboot_uptime = 300;
    int dry_run = 0;

    int opt;
    while ((opt = getopt(argc, argv, "r:t:x:w:T:p:i:g:m:O:N")) != -1) {
        switch (opt) {
        case 'r': rom_dir = optarg; break;
        case 't': run_dir = optarg; break;
        case 'x': hook = optarg; break;
        case 'w': wdt_dev = optarg; break;
        case 'T': req_wdt_to = atoi(optarg); break;
        case 'p': rtsp_port = atoi(optarg); break;
        case 'i': check_sec = atoi(optarg); break;
        case 'g': grace_sec = atoi(optarg); break;
        case 'm': min_reboot_uptime = atoi(optarg); break;
        case 'O': ota_dir = optarg; break;
        case 'N': dry_run = 1; break;
        default:
            fprintf(stderr, "usage: parapet-wd [-r ROM] [-t RUN] [-x HOOK] [-w WDT|none] [-T SEC] [-p PORT] [-i SEC] [-g SEC] [-m SEC] [-O OTADIR] [-N]\n");
            return 2;
        }
    }
    if (check_sec < 1) check_sec = 1;
    if (grace_sec < 0) grace_sec = 0;
    if (req_wdt_to < 5) req_wdt_to = 5;

    setvbuf(stderr, NULL, _IOLBF, 0);
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);

    int wfd = -1;
    int act_wdt_to = 0;
    int feed_every = 5;
    const char *wdt_state = "disabled";
    if (wdt_dev && strcmp(wdt_dev, "none") != 0) {
        wfd = open(wdt_dev, O_RDWR | O_CLOEXEC);
        if (wfd < 0) {
            fprintf(stderr, "wd: cannot open %s (%s): software checks only\n", wdt_dev, strerror(errno));
            wdt_state = "unavailable";
        } else {
            int to = req_wdt_to;
            if (ioctl(wfd, WDIOC_SETTIMEOUT, &to) != 0)
                fprintf(stderr, "wd: WDIOC_SETTIMEOUT(%d) failed (%s)\n", req_wdt_to, strerror(errno));
            if (ioctl(wfd, WDIOC_GETTIMEOUT, &act_wdt_to) != 0 || act_wdt_to <= 0)
                act_wdt_to = (to > 0 && to <= 300) ? to : 15;
            feed_every = act_wdt_to / 3;
            if (feed_every < 2) feed_every = 2;
            if (feed_every > 10) feed_every = 10;
            wdt_feed(wfd);
            wdt_state = "active";
            fprintf(stderr, "wd: hardware watchdog %s active (timeout=%ds, feed=%ds)\n",
                    wdt_dev, act_wdt_to, feed_every);
        }
    }

    uint64_t start_t = mono_sec();
    uint64_t last_feed = start_t;
    uint64_t last_check = start_t;
    uint64_t last_nw = start_t;
    uint64_t ota_since = 0;

    int have_frame = 0;
    uint64_t last_frame = 0;
    int frame_stalls = 0;
    int stream_fails = 0;
    int stream_restarts = 0;
    int total_stream_restarts = 0;
    uint64_t restart_win_start = start_t;
    uint64_t last_stream_restart = 0;

    int wifi_lost = 0;
    int wifi_fails = 0;
    int total_wifi_recovers = 0;
    uint64_t next_wifi_recover = 0;

    int nw_enabled = 0;
    int nw_fails = 0;
    char nw_target_cur[64] = "";

    int last_rtsp_ok = 1;
    const char *stream_state = "starting";
    char status_path[512], reboot_path[512], netconf_path[512];
    snprintf(status_path, sizeof status_path, "%s/wd.status", run_dir);
    snprintf(reboot_path, sizeof reboot_path, "%s/wd.reboot", run_dir);
    snprintf(netconf_path, sizeof netconf_path, "%s/network.conf", rom_dir);

    write_wd_status(status_path, wdt_state, act_wdt_to, stream_state, last_rtsp_ok, last_frame,
                    total_stream_restarts, wifi_lost, total_wifi_recovers, nw_enabled, nw_target_cur, nw_fails, NULL);

    const char *reboot_reason = NULL;

    while (!g_stop) {
        sleep(1);
        if (g_stop)
            break;
        uint64_t now = mono_sec();

        /* 1. Hardware watchdog feed */
        int in_ota = (ota_dir && ota_dir[0] && access(ota_dir, F_OK) == 0);
        if (in_ota) {
            if (ota_since == 0) {
                ota_since = now;
                fprintf(stderr, "wd: OTA directory present; pausing liveness checks while feeding WDT\n");
            }
            if (now - ota_since < 180) {
                if (now - last_feed >= (uint64_t)feed_every) {
                    wdt_feed(wfd);
                    last_feed = now;
                }
            } else {
                fprintf(stderr, "wd: OTA exceeded 180 s safety cap; ceasing WDT feed\n");
            }
            continue;
        }
        if (ota_since != 0) {
            ota_since = 0;
            fprintf(stderr, "wd: OTA directory cleared; resuming liveness checks\n");
        }
        if (now - last_feed >= (uint64_t)feed_every) {
            wdt_feed(wfd);
            last_feed = now;
        }

        if (now - start_t < (uint64_t)grace_sec)
            continue;
        if (now - last_check < (uint64_t)check_sec)
            continue;
        last_check = now;

        if (wifi_apply_testing(run_dir)) {
            fprintf(stderr, "wd: Wi-Fi test in progress; skipping tick\n");
            continue;
        }

        /* 2. Active stream-liveness check (S32prudyntwd pattern) */
        int max_st_age = check_sec + 15;
        if (max_st_age < 35)
            max_st_age = 35;
        int rtsp_ok = rtsp_probe(rtsp_port);
        int st_ok = streamd_status_ok(run_dir, max_st_age);
        last_rtsp_ok = rtsp_ok;

        uint64_t cur_frame = 0;
        int got_frame = replay_frame_read(run_dir, &cur_frame);
        int frame_ok = 0;
        if (got_frame) {
            if (!have_frame) {
                have_frame = 1;
                last_frame = cur_frame;
                frame_ok = 1;
            } else if (cur_frame != last_frame) {
                last_frame = cur_frame;
                frame_ok = 1;
            }
        }

        if (!frame_ok) {
            frame_stalls++;
            stream_state = "stalled";
            fprintf(stderr, "wd: encoder frame stalled (count=%d, frame=%llu)\n",
                    frame_stalls, (unsigned long long)last_frame);
            if (frame_stalls >= 3) {
                reboot_reason = "encoder frame stall";
                break;
            }
        } else {
            frame_stalls = 0;
            if (!rtsp_ok || !st_ok) {
                stream_fails++;
                stream_state = "degraded";
                fprintf(stderr, "wd: streamd liveness failed (rtsp=%d status=%d count=%d)\n",
                        rtsp_ok, st_ok, stream_fails);
                uint64_t cooldown = (uint64_t)check_sec * 2;
                if (cooldown < 2) cooldown = 2;
                if (now - restart_win_start > 900) {
                    restart_win_start = now;
                    stream_restarts = 0;
                }
                if (stream_fails >= 2 && (last_stream_restart == 0 || now - last_stream_restart >= cooldown)) {
                    if (stream_restarts < 3) {
                        fprintf(stderr, "wd: restarting streamd (%d/3)\n", stream_restarts + 1);
                        run_hook(hook, "stream-restart", NULL);
                        stream_restarts++;
                        total_stream_restarts++;
                        last_stream_restart = now;
                        stream_fails = 0;
                    } else {
                        reboot_reason = "streamd restart budget exhausted";
                        break;
                    }
                }
            } else {
                stream_fails = 0;
                stream_state = "ok";
            }
        }

        /* 3. Wi-Fi loss recovery (always on; never falls back to setup mode) */
        int wrc = run_hook(hook, "wifi-check", NULL);
        if (wrc != 0) {
            if (!wifi_lost) {
                wifi_lost = 1;
                fprintf(stderr, "wd: Wi-Fi link or IPv4 lost (starting recovery)\n");
                run_hook(hook, "led-pattern", "wifi");
            }
            wifi_fails++;
            if (now >= next_wifi_recover) {
                total_wifi_recovers++;
                fprintf(stderr, "wd: running wifi-recover (attempt=%d)\n", total_wifi_recovers);
                run_hook(hook, "wifi-recover", NULL);
                int shift = wifi_fails - 1;
                if (shift > 2) shift = 2;
                uint64_t backoff = (uint64_t)check_sec * (uint64_t)(1U << shift);
                next_wifi_recover = now + backoff;
            }
        } else if (wifi_lost) {
            wifi_lost = 0;
            wifi_fails = 0;
            next_wifi_recover = 0;
            fprintf(stderr, "wd: Wi-Fi recovered\n");
            restore_saved_led(rom_dir, hook);
        }

        /* 4. Opt-in gateway-ping watchdog (S52netwatch pattern) */
        char nw_val[16] = "", nw_tgt[64] = "", nw_int_s[16] = "", nw_max_s[16] = "";
        read_kv(netconf_path, "NETWATCH", nw_val, sizeof nw_val);
        nw_enabled = (strcmp(nw_val, "on") == 0);
        if (nw_enabled) {
            read_kv(netconf_path, "NETWATCH_TARGET", nw_tgt, sizeof nw_tgt);
            read_kv(netconf_path, "NETWATCH_INTERVAL", nw_int_s, sizeof nw_int_s);
            read_kv(netconf_path, "NETWATCH_FAILS", nw_max_s, sizeof nw_max_s);
            int nw_int = atoi(nw_int_s);
            if (nw_int < 1) nw_int = 60;
            if (nw_int > 3600) nw_int = 3600;
            int nw_max = atoi(nw_max_s);
            if (nw_max < 2) nw_max = 5;
            if (nw_max > 30) nw_max = 30;
            if (!nw_tgt[0])
                default_gateway(nw_tgt, sizeof nw_tgt);
            snprintf(nw_target_cur, sizeof nw_target_cur, "%.*s", (int)(sizeof nw_target_cur - 1), nw_tgt);
            if (nw_tgt[0] && (now - last_nw >= (uint64_t)nw_int)) {
                last_nw = now;
                if (run_hook(hook, "netwatch-ping", nw_tgt) == 0) {
                    if (nw_fails > 0)
                        fprintf(stderr, "wd: netwatch ping %s recovered\n", nw_tgt);
                    nw_fails = 0;
                } else {
                    nw_fails++;
                    fprintf(stderr, "wd: netwatch ping %s failed (%d/%d)\n", nw_tgt, nw_fails, nw_max);
                    if (nw_fails == 2) {
                        total_wifi_recovers++;
                        run_hook(hook, "wifi-recover", NULL);
                    }
                    if (nw_fails >= nw_max) {
                        uint64_t up = sys_uptime_sec();
                        if (up >= (uint64_t)min_reboot_uptime) {
                            reboot_reason = "gateway ping watchdog";
                            break;
                        }
                        fprintf(stderr, "wd: netwatch threshold hit but uptime %llus < %ds floor (holding off)\n",
                                (unsigned long long)up, min_reboot_uptime);
                    }
                }
            }
        } else {
            nw_fails = 0;
            nw_target_cur[0] = 0;
        }

        write_wd_status(status_path, wdt_state, act_wdt_to, stream_state, last_rtsp_ok, last_frame,
                        total_stream_restarts, wifi_lost, total_wifi_recovers, nw_enabled, nw_target_cur, nw_fails, NULL);
    }

    if (reboot_reason) {
        fprintf(stderr, "wd: REBOOT triggered: %s\n", reboot_reason);
        write_wd_status(status_path, wdt_state, act_wdt_to, stream_state, last_rtsp_ok, last_frame,
                        total_stream_restarts, wifi_lost, total_wifi_recovers, nw_enabled, nw_target_cur, nw_fails, reboot_reason);
        if (dry_run) {
            write_atomic(reboot_path, reboot_reason);
            wdt_close_magic(&wfd);
            return 0;
        }
        /* Keep /dev/watchdog armed (no magic close) as guaranteed reset fallback if soft reboot wedges */
        sync();
        run_hook(hook, "reboot", NULL);
        sleep(5);
        reboot(RB_AUTOBOOT);
        for (;;)
            sleep(60);
    }

    wdt_close_magic(&wfd);
    fprintf(stderr, "wd: stopped cleanly\n");
    return 0;
}
