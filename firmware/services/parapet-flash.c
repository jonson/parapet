/*
 * parapet-flash: write or verify one MTD partition of the camera (static ARM binary; core in flash_core.h).
 *
 *   parapet-flash write  /dev/mtdN IMAGE [--force]   erase/write only blocks that differ (all with --force),
 *                                                     read back every written block, then verify the whole partition
 *   parapet-flash verify /dev/mtdN IMAGE             compare partition with IMAGE + 0xff fill, change nothing
 *
 * Refuses any partition whose name (/sys/class/mtd/mtdN/name) is not in ALLOWED (v0: "appfs" only: the bootstrap,
 * U-Boot, its env, kernel and rootfs are never written by this tool), a partition the kernel exposes read-only, and
 * an image larger than the partition. Exit 0 = flash holds exactly IMAGE + 0xff fill.
 *
 * -DPARAPET_FLASH_SIM builds the host simulator's variant (tests/integration/test_ota.py):
 * /dev/mtdN is a regular file holding the partition, geometry and the writeable flag come from
 * /sys/class/mtd/mtdN/{size,erasesize,flags}, erase sets 0xff and a write can only clear bits (NOR).
 * PARAPET_FLASH_SIM_STUCK=OFFSET makes bit 0 of that byte stuck at 0 (a failing chip). The camera never gets
 * this build: the release package carries firmware/out/parapet-flash (the same file as in the appfs image).
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <mtd/mtd-user.h>

#include "flash_core.h"

static const char *ALLOWED[] = {"appfs"};

/* An obsolete simulator build must never silently select the device writer. */
#ifdef DEFENDER_FLASH_SIM
#error "Use -DPARAPET_FLASH_SIM for file-backed flash tests"
#endif

#ifndef PARAPET_FLASH_SIM
static int d_erase(void *c, uint32_t off, uint32_t len)
{
    struct erase_info_user e = {off, len};
    return ioctl(*(int *)c, MEMERASE, &e) ? -1 : 0;
}
static int d_write(void *c, uint32_t off, const uint8_t *b, uint32_t len)
{
    return pwrite(*(int *)c, b, len, off) == (ssize_t)len ? 0 : -1;
}
static int d_info(int fd, unsigned idx, struct mtd_info_user *mi)
{
    (void)idx;
    return ioctl(fd, MEMGETINFO, mi);
}
#else
static uint8_t sim_buf[FLASH_MAX_ERASE];
static long sim_stuck = -1;
static int d_erase(void *c, uint32_t off, uint32_t len)
{
    if (len > FLASH_MAX_ERASE) return -1;
    memset(sim_buf, 0xff, len);
    return pwrite(*(int *)c, sim_buf, len, off) == (ssize_t)len ? 0 : -1;
}
static int d_write(void *c, uint32_t off, const uint8_t *b, uint32_t len)
{
    if (len > FLASH_MAX_ERASE || pread(*(int *)c, sim_buf, len, off) != (ssize_t)len) return -1;
    for (uint32_t i = 0; i < len; i++) sim_buf[i] &= b[i];                     /* NOR: program only clears bits */
    if (sim_stuck >= (long)off && sim_stuck < (long)off + (long)len) sim_buf[sim_stuck - off] &= 0xfe;
    return pwrite(*(int *)c, sim_buf, len, off) == (ssize_t)len ? 0 : -1;
}
static unsigned long sim_attr(unsigned idx, const char *attr)
{
    char p[64], v[32] = {0};
    snprintf(p, sizeof p, "/sys/class/mtd/mtd%u/%s", idx, attr);
    FILE *f = fopen(p, "r");
    if (!f || !fgets(v, sizeof v, f)) { if (f) fclose(f); return 0; }
    fclose(f);
    return strtoul(v, NULL, 0);
}
static int d_info(int fd, unsigned idx, struct mtd_info_user *mi)
{
    struct stat sb;
    const char *s = getenv("PARAPET_FLASH_SIM_STUCK");
    if (s) sim_stuck = strtol(s, NULL, 0);
    memset(mi, 0, sizeof *mi);
    mi->size = (uint32_t)sim_attr(idx, "size");
    mi->erasesize = (uint32_t)sim_attr(idx, "erasesize");
    mi->flags = (uint32_t)sim_attr(idx, "flags");
    if (fstat(fd, &sb) || !S_ISREG(sb.st_mode) || (uint64_t)sb.st_size != mi->size) { errno = EINVAL; return -1; }
    return 0;
}
#endif
static int d_read(void *c, uint32_t off, uint8_t *b, uint32_t len)
{
    return pread(*(int *)c, b, len, off) == (ssize_t)len ? 0 : -1;
}

static int die(const char *m)
{
    fprintf(stderr, "parapet-flash: %s%s%s\n", m, errno ? ": " : "", errno ? strerror(errno) : "");
    return 1;
}

int main(int argc, char **argv)
{
    if (argc < 4 || (strcmp(argv[1], "write") && strcmp(argv[1], "verify")) ||
        (argc == 5 && strcmp(argv[4], "--force")) || argc > 5) {
        fprintf(stderr, "usage: parapet-flash write|verify /dev/mtdN IMAGE [--force]\n");
        return 2;
    }
    int writing = !strcmp(argv[1], "write"), force = argc == 5;
    const char *dev = argv[2];
    unsigned idx;
    if (sscanf(dev, "/dev/mtd%u", &idx) != 1 || strchr(dev + 8, 'b')) { errno = 0; return die("device must be /dev/mtdN (char device)"); }
    char p[64], name[32] = {0};
    snprintf(p, sizeof p, "/sys/class/mtd/mtd%u/name", idx);
    FILE *nf = fopen(p, "r");
    if (!nf || !fgets(name, sizeof name, nf)) return die("cannot read partition name");
    fclose(nf);
    name[strcspn(name, "\n")] = 0;
    int ok = 0;
    for (unsigned i = 0; i < sizeof ALLOWED / sizeof *ALLOWED; i++) ok |= !strcmp(name, ALLOWED[i]);
    if (!ok) { errno = 0; fprintf(stderr, "parapet-flash: partition %s is \"%s\": not allowed\n", dev, name); return 1; }

    int fd = open(dev, writing ? O_RDWR : O_RDONLY);
    if (fd < 0) return die("open device");
    struct mtd_info_user mi;
    if (d_info(fd, idx, &mi)) return die("MEMGETINFO");
    if (writing && !(mi.flags & MTD_WRITEABLE)) { errno = 0; return die("partition is read-only (mtdparts ro)"); }

    int ifd = open(argv[3], O_RDONLY);
    struct stat sb;
    if (ifd < 0 || fstat(ifd, &sb)) return die("open image");
    size_t n = (size_t)sb.st_size;
    uint8_t *img = malloc(n ? n : 1);
    if (!img) return die("malloc");
    for (size_t got = 0; got < n;) {
        ssize_t r = read(ifd, img + got, n - got);
        if (r <= 0) return die("read image");
        got += (size_t)r;
    }
    close(ifd);
    printf("parapet-flash: %s %s \"%s\" size 0x%x erase 0x%x image %zu bytes%s\n", argv[1], dev, name, mi.size,
           mi.erasesize, n, force ? " (force)" : "");

    struct fops f = {&fd, d_erase, d_write, d_read};
    int r;
    if (writing) {
        struct fstats st;
        r = flash_image(&f, mi.size, mi.erasesize, img, n, force, &st);
        printf("parapet-flash: blocks %u written %u skipped %u retried %u: %s\n", st.blocks, st.written, st.skipped,
               st.retried, flash_err(r));
        if (r) return 1;
    }
    uint32_t bad = 0;
    r = flash_verify(&f, mi.size, mi.erasesize, img, n, &bad);
    if (r) { printf("parapet-flash: VERIFY FAILED at 0x%x: %s\n", bad, flash_err(r)); return 1; }
    printf("parapet-flash: VERIFY OK (partition == image + 0xff fill)\n");
    close(fd);
    return 0;
}
