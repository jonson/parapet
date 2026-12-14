/*
 * parapet-seedrng: initialise the kernel RNG at boot from a stored seed (static ARM; core in seedrng_core.h).
 *
 *   parapet-seedrng boot    SEEDFILE   mix boot-time salt, credit SEEDFILE, store a fresh seed in its place
 *   parapet-seedrng refresh SEEDFILE   store a fresh seed if the kernel RNG is initialised (exit 1 if not yet)
 *   parapet-seedrng jitter-test        run the CPU-jitter collector once (nothing credited): timing, rc
 *
 * Why: kernel 4.9.129 on the FH8626V200 has no hardware RNG driver, and its getrandom() blocks until the
 * "crng init done" point. Dropbear calls getrandom(), so SSH hangs for minutes on a quiet boot. A seed written
 * at provisioning (and replaced on every boot, so no seed is ever credited twice) makes the RNG ready at once.
 * v9: without a usable seed (first boot, or a wiped profile: live measurements waited 6.5 min for the SSH host key)
 * CPU timing jitter (firmware/third_party/jitterentropy, its own start-up and health tests) is credited instead:
 * 64 bytes, credited as 256 bits.
 * Exit codes: 0 credited (or refreshed), 1 no seed / not ready / credit refused, 2 credited but the seed could not be replaced
 * (the old one was removed), 3 usage, 4 no seed: CPU timing jitter credited.
 */
#include <fcntl.h>
#include <linux/random.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "seedrng_core.h"
#include "../third_party/jitterentropy/jitterentropy.h"

static const char *seed_path;

static int d_read(void *c, uint8_t *b, unsigned max)
{
    (void)c;
    int fd = open(seed_path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, b, max);
    close(fd);
    return n < 0 ? -1 : (int)n;
}

static int d_add(void *c, const uint8_t *b, unsigned len, unsigned bits)
{
    int fd = *(int *)c;
    struct { int entropy_count, buf_size; uint8_t buf[512]; } p;
    if (len > sizeof p.buf) len = sizeof p.buf;
    p.entropy_count = (int)bits; p.buf_size = (int)len;
    memcpy(p.buf, b, len);
    int r = ioctl(fd, RNDADDENTROPY, &p);
    memset(&p, 0, sizeof p);
    return r ? -1 : 0;
}

static int d_getrandom(void *c, uint8_t *b, unsigned len)
{
    (void)c;
    return syscall(SYS_getrandom, b, len, 1 /* GRND_NONBLOCK */) == (long)len ? 0 : -1;
}

static int d_write(void *c, const uint8_t *b, unsigned len)
{
    (void)c;
    char tmp[256];
    snprintf(tmp, sizeof tmp, "%s.new", seed_path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    int ok = write(fd, b, len) == (ssize_t)len && !fsync(fd);
    close(fd);
    if (!ok || rename(tmp, seed_path)) { unlink(tmp); return -1; }
    char dir[256];
    snprintf(dir, sizeof dir, "%s", seed_path);
    char *slash = strrchr(dir, '/');
    if (slash) { *slash = 0; int dfd = open(*dir ? dir : "/", O_RDONLY); if (dfd >= 0) { fsync(dfd); close(dfd); } }
    return 0;
}

static int d_jitter(void *c, uint8_t *b, unsigned len)
{
    (void)c;
    int rc = jent_entropy_init_ex(0, 0);
    if (rc) { fprintf(stderr, "parapet-seedrng: jitter collector self-test failed (%d)\n", rc); return -1; }
    struct rand_data *ec = jent_entropy_collector_alloc(0, 0);
    if (!ec) return -1;
    ssize_t n = jent_read_entropy_safe(&ec, (char *)b, len);
    jent_entropy_collector_free(ec);
    if (n != (ssize_t)len) { fprintf(stderr, "parapet-seedrng: jitter collector failed (%zd)\n", n); return -1; }
    return 0;
}

static double mono(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static int d_unlink(void *c)
{
    (void)c;
    return unlink(seed_path);
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "jitter-test")) {
        uint8_t b[SR_JITTER_LEN];
        double t0 = mono();
        int r = d_jitter(NULL, b, sizeof b);
        memset(b, 0, sizeof b);
        printf("parapet-seedrng: jitter-test %s in %.2f s\n", r ? "FAILED" : "ok", mono() - t0);
        return r ? 1 : 0;
    }
    if (argc != 3 || (strcmp(argv[1], "boot") && strcmp(argv[1], "refresh"))) {
        fprintf(stderr, "usage: parapet-seedrng boot|refresh SEEDFILE | jitter-test\n");
        return 3;
    }
    seed_path = argv[2];
    int fd = open("/dev/urandom", O_RDWR);
    if (fd < 0) { perror("parapet-seedrng: /dev/urandom"); return 1; }
    struct sr_ops o = {&fd, d_read, d_add, d_getrandom, d_write, d_unlink, d_jitter};

    if (!strcmp(argv[1], "refresh")) {
        int r = seedrng_refresh(&o);
        printf("parapet-seedrng: refresh %s\n", r ? "not possible yet (RNG not initialised)" : "stored a fresh seed");
        return r ? 1 : 0;
    }
    /* salt: uncredited, differs per boot (clocks, interrupt counts); never weakens the pool */
    uint8_t salt[1024]; unsigned n = 0;
    struct timespec ts[3];
    clock_gettime(CLOCK_REALTIME, &ts[0]); clock_gettime(CLOCK_MONOTONIC, &ts[1]); clock_gettime(CLOCK_BOOTTIME, &ts[2]);
    memcpy(salt, ts, sizeof ts); n = sizeof ts;
    int ifd = open("/proc/interrupts", O_RDONLY);
    if (ifd >= 0) { ssize_t r = read(ifd, salt + n, sizeof salt - n); if (r > 0) n += (unsigned)r; close(ifd); }
    double t0 = mono();
    int r = seedrng_boot(&o, salt, n);
    const char *m[] = {"seed credited, fresh seed stored", "no usable seed: nothing credited",
                       "seed credited, but no fresh seed could be stored (old seed removed)",
                       "RNDADDENTROPY failed: nothing credited, seed kept",
                       "no usable seed: CPU timing jitter credited"};
    printf("parapet-seedrng: %s (%.1f s)\n", m[r], mono() - t0);
    return r == SR_CREDITED ? 0 : r == SR_CREDITED_NOT_REPLACED ? 2 : r == SR_JITTER ? 4 : 1;
}
