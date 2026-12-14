/* Host test for flash_core.h against a NOR model: erase sets 0xff, write can only clear bits (AND), like the
 * GD25Q64. A missing erase therefore leaves wrong bytes. Run tools/build/build-tools.sh host */
#include <stdio.h>
#include <stdlib.h>
#include "flash_core.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %s:%d: ", __func__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

struct nor { uint8_t *m; uint32_t size, erase; unsigned erases, writes; int bad_off; int flaky; };

static int n_erase(void *c, uint32_t off, uint32_t len)
{
    struct nor *n = c;
    if (off % n->erase || len % n->erase || off + len > n->size) return -1;
    memset(n->m + off, 0xff, len); n->erases++;
    return 0;
}
static int n_write(void *c, uint32_t off, const uint8_t *b, uint32_t len)
{
    struct nor *n = c;
    if (off + len > n->size) return -1;
    for (uint32_t i = 0; i < len; i++) n->m[off + i] &= b[i];      /* NOR: program only clears bits */
    if (n->flaky > 0 && (int)off == n->bad_off) { n->m[off] ^= 1; n->flaky--; }   /* transient bit error */
    if (n->flaky < 0 && (int)off == n->bad_off) n->m[off] ^= 1;                   /* stuck */
    n->writes++;
    return 0;
}
static int n_read(void *c, uint32_t off, uint8_t *b, uint32_t len)
{
    struct nor *n = c;
    if (off + len > n->size) return -1;
    memcpy(b, n->m + off, len);
    return 0;
}

static struct nor mk(uint32_t size, uint32_t erase, unsigned seed)
{
    struct nor n = {malloc(size), size, erase, 0, 0, -1, 0};
    srand(seed);
    for (uint32_t i = 0; i < size; i++) n.m[i] = (uint8_t)rand();     /* old, unrelated content */
    return n;
}
static uint8_t *img(size_t len, unsigned seed)
{
    uint8_t *p = malloc(len); srand(seed);
    for (size_t i = 0; i < len; i++) p[i] = (uint8_t)rand();
    return p;
}

static void test_writes_image_and_pads_with_ff(void)
{
    struct nor n = mk(0x480000, 0x10000, 1); struct fops f = {&n, n_erase, n_write, n_read}; struct fstats st;
    size_t len = 0x2f1234; uint8_t *p = img(len, 2);
    int r = flash_image(&f, n.size, n.erase, p, len, 0, &st);
    CHECK(r == FLASH_OK, "rc %s", flash_err(r));
    CHECK(!memcmp(n.m, p, len), "image bytes differ");
    int ff = 1; for (uint32_t i = len; i < n.size; i++) if (n.m[i] != 0xff) { ff = 0; break; }
    CHECK(ff, "tail not 0xff");
    uint32_t bad; CHECK(flash_verify(&f, n.size, n.erase, p, len, &bad) == FLASH_OK, "verify after write");
    CHECK(st.blocks == 72 && st.written == 72, "blocks %u written %u", st.blocks, st.written);
}

static void test_skips_identical_blocks_unless_forced(void)
{
    struct nor n = mk(0x80000, 0x10000, 3); struct fops f = {&n, n_erase, n_write, n_read}; struct fstats st;
    uint8_t *p = img(0x80000, 4);
    flash_image(&f, n.size, n.erase, p, 0x80000, 0, &st);
    p[0x31234] ^= 0x5a;                                           /* one block changes */
    unsigned e0 = n.erases;
    CHECK(flash_image(&f, n.size, n.erase, p, 0x80000, 0, &st) == FLASH_OK && st.written == 1 && st.skipped == 7,
          "incremental: written %u skipped %u", st.written, st.skipped);
    CHECK(n.erases - e0 == 1, "erases %u", n.erases - e0);
    CHECK(flash_image(&f, n.size, n.erase, p, 0x80000, 1, &st) == FLASH_OK && st.written == 8 && st.skipped == 0,
          "force: written %u", st.written);
}

static void test_refuses_oversize_and_bad_geometry(void)
{
    struct nor n = mk(0x40000, 0x10000, 5); struct fops f = {&n, n_erase, n_write, n_read}; struct fstats st;
    uint8_t *p = img(0x40001, 6); uint8_t before[64]; memcpy(before, n.m, 64);
    CHECK(flash_image(&f, n.size, n.erase, p, 0x40001, 0, &st) == FLASH_E_SIZE, "oversize accepted");
    CHECK(n.erases == 0 && n.writes == 0 && !memcmp(before, n.m, 64), "touched flash on refusal");
    CHECK(flash_image(&f, n.size, 0x3000, p, 16, 0, &st) == FLASH_E_GEOM, "size not a multiple of erase size");
    CHECK(flash_image(&f, n.size, 0, p, 16, 0, &st) == FLASH_E_GEOM, "erase size 0");
}

static void test_retry_then_fail(void)
{
    struct nor n = mk(0x40000, 0x10000, 7); struct fops f = {&n, n_erase, n_write, n_read}; struct fstats st;
    uint8_t *p = img(0x40000, 8);
    n.bad_off = 0x20000; n.flaky = 1;                             /* one transient error: retried, then ok */
    CHECK(flash_image(&f, n.size, n.erase, p, 0x40000, 0, &st) == FLASH_OK && st.retried == 1, "transient: retried %u", st.retried);
    uint32_t bad; CHECK(flash_verify(&f, n.size, n.erase, p, 0x40000, &bad) == FLASH_OK, "verify after retry");
    struct nor m = mk(0x40000, 0x10000, 9); struct fops g = {&m, n_erase, n_write, n_read};
    m.bad_off = 0x10000; m.flaky = -1;                            /* stuck bit: must fail, not claim success */
    CHECK(flash_image(&g, m.size, m.erase, p, 0x40000, 0, &st) == FLASH_E_VERIFY, "stuck bit not reported");
    CHECK(flash_verify(&g, m.size, m.erase, p, 0x40000, &bad) == FLASH_E_VERIFY && bad == 0x10000, "verify bad at %x", bad);
}

int main(void)
{
    test_writes_image_and_pads_with_ff();
    test_skips_identical_blocks_unless_forced();
    test_refuses_oversize_and_bad_geometry();
    test_retry_then_fail();
    if (fails) { printf("FLASH-TEST FAIL (%d)\n", fails); return 1; }
    printf("FLASH-TEST OK\n");
    return 0;
}
