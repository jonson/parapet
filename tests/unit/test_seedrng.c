/* Host test for seedrng_core.h (boot-time RNG seeding for kernel 4.9, no hardware RNG).
 * Run tools/build/build-tools.sh host -> SEEDRNG-TEST OK */
#include <stdio.h>
#include <string.h>
#include "seedrng_core.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %s:%d: ", __func__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

/* fake system: a seed file, the kernel pool (credited bits + mixed bytes), getrandom */
struct fake {
    uint8_t file[64]; int file_len;          /* -1 = no file */
    int write_fails, unlinked, writes;
    unsigned credited_bits, mixed_bytes;
    uint8_t mixed[256];
    int crng_ready, add_fails;                           /* getrandom works once >= 128 bits are credited */
    unsigned counter;
    int jitter_ok, jitter_calls;                         /* the CPU-jitter collector: works / was asked */
};

static int f_read(void *c, uint8_t *b, unsigned max)
{
    struct fake *f = c;
    if (f->file_len < 0) return -1;
    unsigned n = (unsigned)f->file_len < max ? (unsigned)f->file_len : max;
    memcpy(b, f->file, n);
    return (int)n;
}
static int f_add(void *c, const uint8_t *b, unsigned len, unsigned bits)
{
    struct fake *f = c;
    if (f->add_fails) return -1;
    memcpy(f->mixed + f->mixed_bytes, b, len); f->mixed_bytes += len;
    f->credited_bits += bits;
    if (f->credited_bits >= 128) f->crng_ready = 1;
    return 0;
}
static int f_getrandom(void *c, uint8_t *b, unsigned len)
{
    struct fake *f = c;
    if (!f->crng_ready) return -1;            /* GRND_NONBLOCK: EAGAIN */
    for (unsigned i = 0; i < len; i++) b[i] = (uint8_t)(0xa5 ^ (f->counter++ * 37));
    return 0;
}
static int f_write(void *c, const uint8_t *b, unsigned len)
{
    struct fake *f = c;
    if (f->write_fails) return -1;
    memcpy(f->file, b, len); f->file_len = (int)len; f->writes++;
    return 0;
}
static int f_unlink(void *c)
{
    struct fake *f = c;
    f->file_len = -1; f->unlinked++;
    return 0;
}
static int f_jitter(void *c, uint8_t *b, unsigned len)
{
    struct fake *f = c;
    f->jitter_calls++;
    if (!f->jitter_ok) return -1;
    for (unsigned i = 0; i < len; i++) b[i] = (uint8_t)(0x3c + i);
    return 0;
}
static struct sr_ops ops(struct fake *f) { return (struct sr_ops){f, f_read, f_add, f_getrandom, f_write, f_unlink, f_jitter}; }

static void test_no_seed_uses_jitter_and_stores_a_seed(void)
{
    struct fake f = {.file_len = -1, .jitter_ok = 1};
    struct sr_ops o = ops(&f);
    int r = seedrng_boot(&o, (const uint8_t *)"x", 1);
    CHECK(r == SR_JITTER, "rc %d", r);
    CHECK(f.credited_bits == SR_JITTER_CREDIT && f.crng_ready, "credited %u", f.credited_bits);
    CHECK(f.file_len == SR_SEED_LEN && f.writes == 1, "no seed stored for the next boot");
}

static void test_seed_present_does_not_use_jitter(void)
{
    struct fake f = {.file_len = 32, .jitter_ok = 1};
    struct sr_ops o = ops(&f);
    CHECK(seedrng_boot(&o, (const uint8_t *)"x", 1) == SR_CREDITED && f.jitter_calls == 0, "jitter used with a seed");
}

static void test_short_seed_then_jitter(void)
{
    struct fake f = {.file_len = 8, .jitter_ok = 1};
    struct sr_ops o = ops(&f);
    int r = seedrng_boot(&o, (const uint8_t *)"x", 1);
    CHECK(r == SR_JITTER && f.unlinked == 1 && f.credited_bits == SR_JITTER_CREDIT, "rc %d credited %u", r, f.credited_bits);
}

static void test_jitter_failure_credits_nothing(void)
{
    struct fake f = {.file_len = -1, .jitter_ok = 0};
    struct sr_ops o = ops(&f);
    int r = seedrng_boot(&o, (const uint8_t *)"x", 1);
    CHECK(r == SR_NO_SEED && f.credited_bits == 0 && f.writes == 0 && f.jitter_calls == 1, "rc %d", r);
    struct sr_ops n = ops(&f); n.jitter = 0;
    CHECK(seedrng_boot(&n, (const uint8_t *)"x", 1) == SR_NO_SEED, "no collector: not SR_NO_SEED");
}

static void test_jitter_without_profile_dir(void)
{
    /* fresh camera: no /rom/parapet yet, so the seed cannot be stored; the credit still counts */
    struct fake f = {.file_len = -1, .jitter_ok = 1, .write_fails = 1};
    struct sr_ops o = ops(&f);
    int r = seedrng_boot(&o, (const uint8_t *)"x", 1);
    CHECK(r == SR_JITTER && f.crng_ready && f.file_len == -1, "rc %d", r);
}

static void test_seed_is_credited_and_replaced(void)
{
    struct fake f = {.file_len = 32};
    for (int i = 0; i < 32; i++) f.file[i] = (uint8_t)i;
    uint8_t old[32]; memcpy(old, f.file, 32);
    struct sr_ops o = ops(&f);
    int r = seedrng_boot(&o, (const uint8_t *)"boot-time-salt", 14);
    CHECK(r == SR_CREDITED, "rc %d", r);
    CHECK(f.credited_bits == 256, "credited %u bits", f.credited_bits);
    CHECK(f.crng_ready, "crng not ready after credit");
    CHECK(f.file_len == SR_SEED_LEN && memcmp(f.file, old, 32), "seed not replaced");
    CHECK(f.writes == 1, "writes %d", f.writes);
}

static void test_salt_is_mixed_without_credit(void)
{
    struct fake f = {.file_len = 32};
    struct sr_ops o = ops(&f);
    seedrng_boot(&o, (const uint8_t *)"SALT", 4);
    int found = 0;
    for (unsigned i = 0; i + 4 <= f.mixed_bytes; i++) found |= !memcmp(f.mixed + i, "SALT", 4);
    CHECK(found, "salt not mixed in");
    CHECK(f.credited_bits == 256, "salt changed the credit: %u", f.credited_bits);
}

static void test_missing_seed_credits_nothing(void)   /* without a jitter collector */
{
    struct fake f = {.file_len = -1};
    struct sr_ops o = ops(&f);
    int r = seedrng_boot(&o, (const uint8_t *)"x", 1);
    CHECK(r == SR_NO_SEED, "rc %d", r);
    CHECK(f.credited_bits == 0, "credited %u without a seed", f.credited_bits);
    CHECK(f.writes == 0, "wrote a seed from an uninitialised RNG");
}

static void test_short_seed_is_mixed_not_credited(void)
{
    struct fake f = {.file_len = 8};
    struct sr_ops o = ops(&f);
    int r = seedrng_boot(&o, (const uint8_t *)"x", 1);
    CHECK(r == SR_NO_SEED, "rc %d", r);
    CHECK(f.credited_bits == 0, "short seed credited %u", f.credited_bits);
    CHECK(f.unlinked == 1, "short seed left in place");
}

static void test_write_failure_removes_old_seed(void)
{
    /* never credit the same seed on two boots: if the fresh seed cannot be stored, the old one must go */
    struct fake f = {.file_len = 32, .write_fails = 1};
    struct sr_ops o = ops(&f);
    int r = seedrng_boot(&o, (const uint8_t *)"x", 1);
    CHECK(r == SR_CREDITED_NOT_REPLACED, "rc %d", r);
    CHECK(f.file_len == -1 && f.unlinked == 1, "old seed still on flash");
}

static void test_refresh_writes_seed_once_rng_is_ready(void)
{
    struct fake f = {.file_len = -1, .crng_ready = 1};
    struct sr_ops o = ops(&f);
    CHECK(seedrng_refresh(&o) == 0 && f.file_len == SR_SEED_LEN, "refresh did not store a seed");
    struct fake g = {.file_len = -1};
    struct sr_ops p = ops(&g);
    CHECK(seedrng_refresh(&p) != 0 && g.file_len == -1, "refresh stored a seed from an uninitialised RNG");
}

static void test_credit_failure_keeps_seed(void)
{
    struct fake f = {.file_len = 32, .add_fails = 1};
    for (int i = 0; i < 32; i++) f.file[i] = (uint8_t)(i * 7);
    uint8_t old[32]; memcpy(old, f.file, 32);
    struct sr_ops o = ops(&f);
    int r = seedrng_boot(&o, (const uint8_t *)"x", 1);
    CHECK(r == SR_ADD_FAILED, "rc %d", r);
    CHECK(f.file_len == 32 && !memcmp(f.file, old, 32) && !f.unlinked && !f.writes, "seed touched after failed credit");
}

int main(void)
{
    test_credit_failure_keeps_seed();
    test_seed_is_credited_and_replaced();
    test_salt_is_mixed_without_credit();
    test_missing_seed_credits_nothing();
    test_no_seed_uses_jitter_and_stores_a_seed();
    test_seed_present_does_not_use_jitter();
    test_short_seed_then_jitter();
    test_jitter_failure_credits_nothing();
    test_jitter_without_profile_dir();
    test_short_seed_is_mixed_not_credited();
    test_write_failure_removes_old_seed();
    test_refresh_writes_seed_once_rng_is_ready();
    if (fails) { printf("SEEDRNG-TEST FAIL (%d)\n", fails); return 1; }
    printf("SEEDRNG-TEST OK\n");
    return 0;
}
