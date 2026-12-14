/* seedrng_core.h: pure logic of parapet-seedrng (no syscalls; ops injected; host-tested by test_seedrng.c). */
#pragma once
#include <stdint.h>

enum { SR_SEED_LEN = 32, SR_MIN_CREDIT = 16, SR_JITTER_LEN = 64, SR_JITTER_CREDIT = 256 };
enum { SR_CREDITED = 0, SR_NO_SEED = 1, SR_CREDITED_NOT_REPLACED = 2, SR_ADD_FAILED = 3, SR_JITTER = 4 };

struct sr_ops {
    void *ctx;
    int (*read_seed)(void *, uint8_t *, unsigned max);         /* bytes read, -1 = no seed */
    int (*add)(void *, const uint8_t *, unsigned len, unsigned credit_bits);   /* RNDADDENTROPY */
    int (*getrandom)(void *, uint8_t *, unsigned len);         /* non-blocking; -1 until crng is ready */
    int (*write_seed)(void *, const uint8_t *, unsigned len);  /* atomic replace + fsync */
    int (*unlink_seed)(void *);
    /* CPU timing jitter (jitterentropy, its own health tests): 0 = len bytes of full-entropy output; may be NULL */
    int (*jitter)(void *, uint8_t *, unsigned len);
};

/* Store a fresh seed; only from an initialised RNG. 0 = stored. */
static int seedrng_refresh(const struct sr_ops *o)
{
    uint8_t s[SR_SEED_LEN];
    if (o->getrandom(o->ctx, s, sizeof s)) return -1;
    return o->write_seed(o->ctx, s, sizeof s);
}

/* No usable seed (first boot, or the profile was wiped): credit CPU timing jitter instead, half of what the
 * collector claims (SR_JITTER_LEN bytes, SR_JITTER_CREDIT bits), and store a seed for the next boot. */
static int seedrng_jitter(const struct sr_ops *o)
{
    uint8_t j[SR_JITTER_LEN];
    if (!o->jitter || o->jitter(o->ctx, j, sizeof j)) return SR_NO_SEED;
    int r = o->add(o->ctx, j, sizeof j, SR_JITTER_CREDIT);
    for (unsigned i = 0; i < sizeof j; i++) ((volatile uint8_t *)j)[i] = 0;
    if (r) return SR_ADD_FAILED;
    seedrng_refresh(o);   /* no profile directory yet: nothing stored, the next boot uses jitter again */
    return SR_JITTER;
}

/* Boot: mix the salt (uncredited), then credit the stored seed and replace it at once so no seed is credited
 * on two boots. A seed shorter than SR_MIN_CREDIT is mixed but not credited, and removed. Without a usable seed:
 * CPU timing jitter (seedrng_jitter). */
static int seedrng_boot(const struct sr_ops *o, const uint8_t *salt, unsigned salt_len)
{
    uint8_t s[64];
    o->add(o->ctx, salt, salt_len, 0);
    int n = o->read_seed(o->ctx, s, sizeof s);
    if (n < 0) return seedrng_jitter(o);
    if (n < SR_MIN_CREDIT) {
        o->add(o->ctx, s, (unsigned)n, 0);
        o->unlink_seed(o->ctx);
        return seedrng_jitter(o);
    }
    if (o->add(o->ctx, s, (unsigned)n, 8u * (unsigned)n)) return SR_ADD_FAILED;   /* keep the seed for the next boot */
    if (seedrng_refresh(o)) {
        o->unlink_seed(o->ctx);
        return SR_CREDITED_NOT_REPLACED;
    }
    return SR_CREDITED;
}
