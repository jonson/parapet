/*
 * parapet-flash core (pure: all device access through struct fops; host test test_flash.c with a NOR model).
 *
 * Writes an image to one MTD partition, erase block by erase block: read the block, skip it if it already holds the
 * wanted bytes (unless force), else erase + write + read back and compare. The image is padded with 0xff to the
 * whole partition, so the partition ends up byte-identical to "image + 0xff fill" and a later md5sum of /dev/mtdN
 * can be checked on the host. Refuses images larger than the partition and erase sizes it cannot handle.
 */
#ifndef PARAPET_FLASH_CORE_H
#define PARAPET_FLASH_CORE_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define FLASH_MAX_ERASE (256u * 1024u)

struct fops {
    void *ctx;
    int (*erase)(void *ctx, uint32_t off, uint32_t len);
    int (*write)(void *ctx, uint32_t off, const uint8_t *buf, uint32_t len);
    int (*read)(void *ctx, uint32_t off, uint8_t *buf, uint32_t len);
};

struct fstats { unsigned blocks, skipped, written, retried; };

enum { FLASH_OK = 0, FLASH_E_SIZE = 2, FLASH_E_GEOM, FLASH_E_IO, FLASH_E_VERIFY };

static const char *flash_err(int e)
{
    switch (e) {
    case FLASH_OK: return "ok";
    case FLASH_E_SIZE: return "image larger than the partition";
    case FLASH_E_GEOM: return "bad partition geometry";
    case FLASH_E_IO: return "erase/write/read failed";
    case FLASH_E_VERIFY: return "read-back differs after retry";
    }
    return "?";
}

/* wanted bytes for [off, off+len): the image, then 0xff */
static void flash_want(const uint8_t *img, size_t n, uint32_t off, uint8_t *out, uint32_t len)
{
    for (uint32_t i = 0; i < len; i++) out[i] = (size_t)off + i < n ? img[off + i] : 0xff;
}

static int flash_image(const struct fops *f, uint32_t part_size, uint32_t erase_size, const uint8_t *img, size_t n,
                       int force, struct fstats *st)
{
    static uint8_t want[FLASH_MAX_ERASE], have[FLASH_MAX_ERASE];
    memset(st, 0, sizeof *st);
    if (!erase_size || erase_size > FLASH_MAX_ERASE || part_size % erase_size) return FLASH_E_GEOM;
    if (n > part_size) return FLASH_E_SIZE;
    for (uint32_t off = 0; off < part_size; off += erase_size) {
        st->blocks++;
        flash_want(img, n, off, want, erase_size);
        if (f->read(f->ctx, off, have, erase_size)) return FLASH_E_IO;
        if (!force && !memcmp(have, want, erase_size)) { st->skipped++; continue; }
        int ok = 0;
        for (int attempt = 0; attempt < 2 && !ok; attempt++) {
            if (attempt) st->retried++;
            if (f->erase(f->ctx, off, erase_size)) return FLASH_E_IO;
            if (f->write(f->ctx, off, want, erase_size)) return FLASH_E_IO;
            if (f->read(f->ctx, off, have, erase_size)) return FLASH_E_IO;
            ok = !memcmp(have, want, erase_size);
        }
        if (!ok) return FLASH_E_VERIFY;
        st->written++;
    }
    return FLASH_OK;
}

/* compare the whole partition with image + 0xff fill (verify-only mode) */
static int flash_verify(const struct fops *f, uint32_t part_size, uint32_t erase_size, const uint8_t *img, size_t n,
                        uint32_t *first_bad)
{
    static uint8_t want[FLASH_MAX_ERASE], have[FLASH_MAX_ERASE];
    if (!erase_size || erase_size > FLASH_MAX_ERASE || part_size % erase_size) return FLASH_E_GEOM;
    if (n > part_size) return FLASH_E_SIZE;
    for (uint32_t off = 0; off < part_size; off += erase_size) {
        flash_want(img, n, off, want, erase_size);
        if (f->read(f->ctx, off, have, erase_size)) return FLASH_E_IO;
        if (memcmp(have, want, erase_size)) { *first_bad = off; return FLASH_E_VERIFY; }
    }
    return FLASH_OK;
}

#endif
