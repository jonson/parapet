/* Defender GO 2K, little endian ARM. Only the inactive slot may be erased.
 * The first install uses the existing whole-appfs writer after assembly.
 * Slot pages 0/1/2 = signed header, trial consumed, health confirmed. An
 * interrupted marker program is never a confirmation. No shared selector.
 */
#ifdef FILE_ASSEMBLY
#include <lzma.h>
#endif
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <mtd/mtd-user.h>
#include "../common/sha256_core.h"

#define BLOCK 65536
#define BASE (36 * BLOCK)
#define SLOT (18 * BLOCK)
#define PART (BASE + 2 * SLOT)
#define PAGE 256
#define START(i) (BASE + (i) * SLOT)
#define DEVICE "/dev/mtd5"
#define ACTIVE "/tmp/slot-active"
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "reuse: check failed at %d\n", __LINE__); exit(1); } } while (0)

extern int authentic(const uint8_t *, const uint8_t *, const void *, size_t);
static const uint8_t key[32] = PUBLIC_KEY;
static uint8_t buf[BLOCK];
static const uint8_t zero[PAGE];

typedef struct {
    uint8_t sig[64];
    char magic[8];
    uint32_t generation, len;
    uint8_t base[32], app[32];
} Header;

typedef struct {
    uint8_t sig[64];
    char magic[8];
    uint32_t size, len;
    uint8_t donor[32], image[32], body[32];
} Map;

typedef struct {
    char path[64];
    uint8_t hash[32];
    uint32_t size, offset, stored;
} File;
_Static_assert(sizeof(Header)==144 && sizeof(Map)==176 && sizeof(File)==108, "wire format");

/* Hash and optionally copy without an image-sized heap allocation. */
static void transfer(int fd, uint32_t offset, uint32_t size, int out, uint8_t *digest)
{
    sha256_ctx ctx;
    sha256_init(&ctx);
    while (size) {
        ssize_t n = size > sizeof buf ? sizeof buf : size;
        CHECK(pread(fd, buf, n, offset) == n);
        if (out >= 0) CHECK(write(out, buf, n) == n);
        if (digest) sha256_update(&ctx, buf, n);
        offset += n;
        size -= n;
    }
    if (digest) sha256_final(&ctx, digest);
}

static int matches(int fd, uint32_t offset, uint32_t size, const uint8_t *expected)
{
    uint8_t hash[32];
    transfer(fd, offset, size, -1, hash);
    return !memcmp(hash, expected, 32);
}

static int sized(int fd, uint32_t n)
{
    struct stat st;
    return !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size == n;
}

static int create(const char *name)
{
    int fd = open(name, O_CREAT|O_EXCL|O_RDWR|O_NOFOLLOW, 0600);
    CHECK(fd >= 0);
    return fd;
}

#ifdef FILE_ASSEMBLY
/* Match the base builder's no-fragments, 128 KiB XZ blocks. One-shot
 * encoding stores the sizes in each block header, unlike a stream encoder.
 * Never take compression parameters or byte ranges from the donor. */
static void encode_file(int src, int out, const File *f)
{
    static uint8_t raw[131072], packed[131072];
    if (f->size < sizeof raw) {
        CHECK(f->stored == f->size);
        transfer(src, 0, f->size, out, NULL);
        return;
    }
    lzma_options_lzma opts;
    CHECK(!lzma_lzma_preset(&opts, 6));
    opts.dict_size = sizeof raw;
    lzma_filter filters[] = {{LZMA_FILTER_LZMA2, &opts}, {LZMA_VLI_UNKNOWN, NULL}};
    uint32_t total = 0;
    for (uint32_t pos = 0; pos < f->size; pos += sizeof raw) {
        size_t n = f->size - pos, used = 0;
        if (n > sizeof raw) n = sizeof raw;
        CHECK(pread(src, raw, n, pos) == (ssize_t)n);
        lzma_ret rc = lzma_stream_buffer_encode(filters, LZMA_CHECK_CRC32, NULL,
                                                raw, n, packed, &used, sizeof packed);
        CHECK(rc == LZMA_OK || rc == LZMA_BUF_ERROR);
        int compressed = rc == LZMA_OK && used < n;
        size_t count = compressed ? used : n;
        CHECK(count <= f->stored - total);
        CHECK(write(out, compressed ? packed : raw, count) == (ssize_t)count);
        total += count;
    }
    CHECK(total == f->stored);
}

static Map read_map(int fd)
{
    Map m;
    CHECK(read(fd, &m, sizeof m) == sizeof m);
    CHECK(!memcmp(m.magic, "GO2KMAP2", 8) && !memcmp(m.donor, zero, 32));
    CHECK(authentic(key, m.sig, m.magic, sizeof m - 64));
    CHECK(m.size <= PART && m.len <= PART && m.len >= 24*sizeof(File) + 96);
    CHECK(sized(fd, sizeof m + m.len) && matches(fd, sizeof m, m.len, m.body));
    return m;
}

static void assemble(const char *map, const char *raw, const char *mount, const char *target)
{
    int fd = open(map, O_RDONLY|O_NOFOLLOW);
    int donor = open(raw, O_RDONLY|O_NOFOLLOW);
    int root = open(mount, O_DIRECTORY|O_RDONLY|O_NOFOLLOW);
    File files[24];
    CHECK(fd >= 0 && donor >= 0 && root >= 0);
    Map m = read_map(fd);
    CHECK(sized(donor, PART));
    CHECK(read(fd, files, sizeof files) == sizeof files);
    int out = create(target);
    transfer(fd, sizeof m + sizeof files, 96, out, NULL);
    uint32_t remaining = m.size;
    for (unsigned i=0; i<24; i++) {
        File *f = files+i;
        CHECK(!f->path[63] && f->path[0] != '/' && !strstr(f->path, ".."));
        CHECK(f->size && f->size <= PART && f->offset <= PART && f->stored <= PART-f->offset);
        CHECK(f->stored && f->stored <= remaining);
        remaining -= f->stored;
        int dir = root;
        char *name = f->path, *slash;
        while ((slash = strchr(name, '/'))) {
            *slash = 0;
            int child = openat(dir, name, O_DIRECTORY|O_RDONLY|O_NOFOLLOW);
            CHECK(child >= 0);
            if (dir != root) close(dir);
            dir = child;
            name = slash + 1;
        }
        int src = openat(dir, name, O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
        if (dir != root) close(dir);
        CHECK(src >= 0 && sized(src, f->size) && matches(src, 0, f->size, f->hash));
        CHECK(!f->offset);
        encode_file(src, out, f);
        close(src);
    }
    transfer(fd, sizeof m + sizeof files + 96, m.len - sizeof files - 96, out, NULL);
    CHECK(sized(out, m.size) && matches(out, 0, m.size, m.image) && !close(out));
}

#endif

static int device(int mode)
{
    int fd = open(DEVICE, mode|O_NOFOLLOW);
    CHECK(fd >= 0);
#ifdef REUSE_SIM
    CHECK(sized(fd, PART));
#else
    struct mtd_info_user mi;
    struct stat st;
    char name[32];
    FILE *nf = fopen("/sys/class/mtd/mtd5/name","r");
    CHECK(nf && fgets(name,sizeof name,nf) && !strcmp(name,"appfs\n"));
    fclose(nf);
    CHECK(!fstat(fd,&st) && S_ISCHR(st.st_mode) && !ioctl(fd,MEMGETINFO,&mi));
    CHECK(mi.type == MTD_NORFLASH && (mi.flags & MTD_WRITEABLE) && mi.size == PART && mi.erasesize == BLOCK);
#endif
    return fd;
}

#ifdef REUSE_SIM
/* Simulate power loss inside an erase/program, including marker pages. */
static unsigned operations;
static void change(int fd, uint32_t at, const uint8_t *p, size_t n, int erase)
{
    uint8_t old[BLOCK];
    CHECK(n <= BLOCK && pread(fd, old, n, at) == (ssize_t)n);
    if (!erase) for (size_t i=0; i<n; i++) CHECK((old[i] & p[i]) == p[i]);
    const char *cut = getenv("REUSE_CUT");
    if (cut && ++operations == strtoul(cut, NULL, 10)) {
        CHECK(pwrite(fd,p,n/2,at) == (ssize_t)(n/2));
        _exit(77);
    }
    CHECK(pwrite(fd,p,n,at) == (ssize_t)n);
}
#endif

static void program(int fd, uint32_t at, const uint8_t *data, uint32_t n)
{
    uint8_t verify[BLOCK];
    CHECK(at >= BASE && at < PART && n <= PART-at && n <= BLOCK);
#ifdef REUSE_SIM
    change(fd, at, data, n, 0);
#else
    CHECK(pwrite(fd,data,n,at) == (ssize_t)n);
#endif
    CHECK(pread(fd,verify,n,at) == (ssize_t)n && !memcmp(data,verify,n));
}

#include "policy.h"

static int valid(int fd, uint32_t start, int upload, const uint8_t *base, Header *h)
{
    CHECK(pread(fd,h,sizeof *h,start) == sizeof *h);
    uint32_t offset=start+(upload ? sizeof *h : 3*PAGE);
    uint8_t gzip[4];
    return h->generation && h->len>18 && h->len <= SLOT-3*PAGE &&
        !memcmp(h->base,base,32) && trusted(h,&policy) &&
        (!upload || sized(fd,sizeof *h+h->len)) &&
        pread(fd,gzip,sizeof gzip,offset)==sizeof gzip && !memcmp(gzip,"\x1f\x8b\x08",3) &&
        !(gzip[3]&0xe0) && matches(fd,offset,h->len,h->app);
}

enum state { INVALID, FRESH, TRIED, GOOD };

static enum state inspect(int fd, int index, const uint8_t *base, Header *h)
{
    uint32_t start = START(index);
    if (!valid(fd,start,0,base,h)) return INVALID;
    uint8_t marks[2*PAGE], blank[2*PAGE];
    memset(blank,0xff,sizeof blank);
    CHECK(pread(fd,marks,sizeof marks,start+PAGE) == sizeof marks);
    if (!memcmp(marks,blank,sizeof marks)) return FRESH;
    if (!memcmp(marks,zero,PAGE) && !memcmp(marks+PAGE,zero,PAGE)) return GOOD;
    return TRIED;
}

static void install(int fd, int index, int pkg, const Header *h)
{
    uint32_t start = START(index);
    for (uint32_t off=0; off<SLOT; off+=BLOCK) {
        memset(buf,0xff,BLOCK);
#ifdef REUSE_SIM
        change(fd,start+off,buf,BLOCK,1);
#else
        struct erase_info_user e = {start+off,BLOCK};
        CHECK(!ioctl(fd,MEMERASE,&e));
#endif
        uint8_t check[BLOCK];
        CHECK(pread(fd,check,BLOCK,start+off) == BLOCK && !memcmp(check,buf,BLOCK));
    }
    for (uint32_t off=0; off<h->len;) {
        uint32_t n = h->len-off > BLOCK ? BLOCK : h->len-off;
        CHECK(pread(pkg,buf,n,sizeof *h+off) == (ssize_t)n);
        program(fd,start+3*PAGE+off,buf,n);
        off += n;
    }
    CHECK(matches(fd,start+3*PAGE,h->len,h->app));
    program(fd,start,(const uint8_t *)h,sizeof *h);
    Header readback;
    CHECK(inspect(fd,index,h->base,&readback) == FRESH && !memcmp(h,&readback,sizeof *h));
}

int main(int argc, char **argv)
{
    CHECK(argc >= 2);
#ifdef TRUST_ONLY
    /* The application can update trust on existing bases. This variant
     * never opens flash for writing or offers selector/installer commands. */
    CHECK(argc==3 && !strcmp(argv[1],"trust"));
    const char *cmd = "trust";
#else
    const char *cmd = argv[1];
#endif
#ifdef FILE_ASSEMBLY
    if (!strcmp(cmd,"assemble") && argc == 6) {
        assemble(argv[2],argv[3],argv[4],argv[5]);
        return 0;
    }
    if ((!strcmp(cmd,"verify") || !strcmp(cmd,"readback")) && argc == 4) {
        int fd = open(argv[2],O_RDONLY|O_NOFOLLOW);
        Map m = read_map(fd);
        int img = open(argv[3],O_RDONLY|O_NOFOLLOW);
        CHECK(matches(img,0,m.size,m.image));
        if (!strcmp(cmd,"verify")) CHECK(sized(img,m.size));
        else {
            for (uint32_t off=m.size; off<PART;) {
                uint32_t n = PART-off > BLOCK ? BLOCK : PART-off;
                CHECK(pread(img,buf,n,off)==(ssize_t)n);
                for (uint32_t i=0;i<n;i++) CHECK(buf[i]==0xff);
                off+=n;
            }
        }
        return 0;
    }
    return 1; /* The SD assembler has no selector or flash-writing commands. */
#endif
    int lock=open("/tmp/slot-lock",O_RDWR|O_CREAT|O_NOFOLLOW,0600);
    if (lock<0 || flock(lock,LOCK_EX|LOCK_NB) || !access(RESET,F_OK)) return 12;
    int fd = device(!strcmp(cmd,"trust") ? O_RDONLY : O_RDWR);
    Header h[2];
    uint8_t base[32];
    transfer(fd,0,BASE,-1,base);
    load_policy(base);
    enum state state[2];
    int good = -1, selected = -1;
    for (int i=0; i<2; i++) {
        state[i] = inspect(fd,i,base,&h[i]);
        if (state[i]==GOOD && (good<0 || h[i].generation>h[good].generation)) good=i;
        if ((state[i]==GOOD || state[i]==FRESH) &&
            (selected<0 || h[i].generation>h[selected].generation)) selected=i;
    }
    CHECK(good >= 0);
    if (!strcmp(cmd,"boot") && argc==2) {
        publish(&h[selected]);
        int id = create(ACTIVE);
        int out = create("/tmp/application.tgz");
        if (state[selected]==FRESH) program(fd,START(selected)+PAGE,zero,PAGE);
        uint8_t digest[32];
        transfer(fd,START(selected)+3*PAGE,h[selected].len,out,digest);
        CHECK(!memcmp(digest,h[selected].app,32) && !close(out));
        CHECK(write(id,&h[selected],sizeof(Header))==sizeof(Header) && !close(id));
        printf("%s %d %u\n",selected==good ? "good" : "trial",selected,h[selected].generation);
        return 0;
    }
    int id = open(ACTIVE,O_RDONLY|O_NOFOLLOW);
    Header running;
    CHECK(read(id,&running,sizeof running)==sizeof running);
    if (!strcmp(cmd,"confirm") && argc==2) {
        int i = 1-good;
        CHECK(state[i]==TRIED && h[i].generation>h[good].generation && !memcmp(&running,&h[i],sizeof running));
        program(fd,START(i)+2*PAGE,zero,PAGE);
        CHECK(inspect(fd,i,base,&running)==GOOD);
        return 0;
    }
    if (memcmp(&running,&h[good],sizeof running) || selected!=good) return 13;
    if ((!strcmp(cmd,"trust") && argc==3) || (!strcmp(cmd,"reset") && argc==2)) {
        if (!access("/tmp/parapet-ota",F_OK)) return 12;
        Policy next=policy;
        int reset=!strcmp(cmd,"reset");
        if (reset) next=(Policy){0};
        else if (!propose(&next,argv[2])) return 11;
        if (!trusted(&running,&next)) return 13;
        /* Do not resurrect a newer dormant trial or confirmed fork by
         * expanding trust. Replace it with a trusted update first. */
        Policy before=policy;
        policy=next;
        Header other;
        enum state fallback=inspect(fd,1-good,base,&other);
        policy=before;
        if ((fallback==FRESH || fallback==GOOD) && other.generation>=running.generation) return 13;
        if (reset) {
            close(create(RESET));
            CHECK(!unlink(POLICY) || errno==ENOENT);
            unlink(POLICY ".new");
            sync();
            return 0;
        }
        if (!save_policy(&next)) return 14;
        publish(&running);
        return 0;
    }
    CHECK(argc==3 && (!strcmp(cmd,"check") || !strcmp(cmd,"update")));
    int pkg = open(argv[2],O_RDONLY|O_NOFOLLOW);
    Header next;
    if (pkg<0 || !valid(pkg,0,1,base,&next)) {
        fputs("Invalid package, base or signature. Enroll the signer or explicitly build and allow unsigned firmware.\n",stderr);
        return 1;
    }
    if (!memcmp(&next,&running,sizeof next)) { puts("ALREADY"); return 0; }
    if (next.generation<=running.generation) {
        fputs("A newer firmware generation is required.\n",stderr);
        return 1;
    }
    if (!strcmp(cmd,"check")) { puts("READY"); return 0; }
    install(fd,1-good,pkg,&next);
    CHECK(matches(fd,0,BASE,base) && inspect(fd,good,base,&next)==GOOD && !memcmp(&next,&running,sizeof next));
    puts("STAGED");
    return 0;
}
