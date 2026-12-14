/* Fragmented MP4 (ISO BMFF) for one H.264 track, for the dashboard's live view (browser Media Source playback).
 * An init segment (ftyp + moov with avcC), then one moof + mdat per frame. Timescale 90 kHz. Header-only; the
 * caller owns the buffers. Used by parapet-streamd; tests/unit/test_streamd.py checks the result with ffmpeg and tests/unit/test_live.py
 * with Chromium.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef struct {
    uint8_t *p;
    size_t n, cap;
    int bad;   /* ran out of room: the result must not be used */
} mb_t;

static void mb_put(mb_t *b, const void *d, size_t n)
{
    if (b->bad || b->n + n > b->cap) {
        b->bad = 1;
        return;
    }
    memcpy(b->p + b->n, d, n);
    b->n += n;
}
static void mb_u8(mb_t *b, unsigned v) { uint8_t x = (uint8_t)v; mb_put(b, &x, 1); }
static void mb_u16(mb_t *b, unsigned v) { mb_u8(b, v >> 8), mb_u8(b, v); }
static void mb_u32(mb_t *b, uint32_t v) { mb_u16(b, v >> 16), mb_u16(b, v & 0xffff); }
static void mb_u64(mb_t *b, uint64_t v) { mb_u32(b, (uint32_t)(v >> 32)), mb_u32(b, (uint32_t)v); }
static void mb_zero(mb_t *b, size_t n) { while (n--) mb_u8(b, 0); }
static size_t mb_open(mb_t *b, const char *type)
{
    size_t at = b->n;
    mb_u32(b, 0), mb_put(b, type, 4);
    return at;
}
static size_t mb_openf(mb_t *b, const char *type, unsigned ver, uint32_t flags)
{
    size_t at = mb_open(b, type);
    mb_u32(b, (uint32_t)ver << 24 | (flags & 0xffffff));
    return at;
}
static void mb_close(mb_t *b, size_t at)
{
    if (b->bad)
        return;
    uint32_t l = (uint32_t)(b->n - at);
    b->p[at] = (uint8_t)(l >> 24), b->p[at + 1] = (uint8_t)(l >> 16), b->p[at + 2] = (uint8_t)(l >> 8), b->p[at + 3] = (uint8_t)l;
}
static void mb_matrix(mb_t *b)
{
    static const uint32_t m[9] = {0x10000, 0, 0, 0, 0x10000, 0, 0, 0, 0x40000000};
    for (int i = 0; i < 9; i++)
        mb_u32(b, m[i]);
}

/* ---------------------------------------------------------------- SPS: the picture size */
typedef struct {
    uint8_t d[256];
    size_t n, bit;
    int bad;
} br_t;
static unsigned br_u(br_t *r, int k)
{
    unsigned v = 0;
    while (k--) {
        if (r->bit >= r->n * 8) {
            r->bad = 1;
            return 0;
        }
        v = v << 1 | ((r->d[r->bit >> 3] >> (7 - (r->bit & 7))) & 1);
        r->bit++;
    }
    return v;
}
static unsigned br_ue(br_t *r)
{
    int z = 0;
    while (!r->bad && !br_u(r, 1))
        if (++z > 31) {
            r->bad = 1;
            return 0;
        }
    return z ? ((1u << z) - 1 + br_u(r, z)) : 0;
}
static int br_se(br_t *r)
{
    unsigned v = br_ue(r);
    return v & 1 ? (int)((v + 1) / 2) : -(int)(v / 2);
}

/* sps: the NAL without start code (header byte first). 0 and the size, or -1 */
static int sps_size(const uint8_t *sps, size_t len, unsigned *w, unsigned *h)
{
    br_t r;
    memset(&r, 0, sizeof r);
    for (size_t i = 1, z = 0; i < len && r.n < sizeof r.d; i++) {   /* drop emulation prevention bytes */
        if (z >= 2 && sps[i] == 3) {
            z = 0;
            continue;
        }
        z = sps[i] ? 0 : z + 1;
        r.d[r.n++] = sps[i];
    }
    unsigned profile = br_u(&r, 8), chroma = 1;
    br_u(&r, 16), br_ue(&r);
    if (profile == 100 || profile == 110 || profile == 122 || profile == 244 || profile == 44 || profile == 83 ||
        profile == 86 || profile == 118 || profile == 128 || profile == 138 || profile == 139 || profile == 134 || profile == 135) {
        chroma = br_ue(&r);
        if (chroma == 3)
            br_u(&r, 1);
        br_ue(&r), br_ue(&r), br_u(&r, 1);
        if (br_u(&r, 1))
            for (int i = 0; i < (chroma != 3 ? 8 : 12); i++)
                if (br_u(&r, 1)) {
                    int last = 8, next = 8;
                    for (int j = 0; j < (i < 6 ? 16 : 64) && !r.bad; j++) {
                        if (next)
                            next = (last + br_se(&r) + 256) % 256;
                        last = next ? next : last;
                    }
                }
    }
    br_ue(&r);   /* log2_max_frame_num_minus4 */
    unsigned poc = br_ue(&r);
    if (poc == 0)
        br_ue(&r);
    else if (poc == 1) {
        br_u(&r, 1), br_se(&r), br_se(&r);
        for (unsigned n = br_ue(&r), i = 0; i < n && i < 256 && !r.bad; i++)
            br_se(&r);
    }
    br_ue(&r), br_u(&r, 1);
    unsigned wm = br_ue(&r), hm = br_ue(&r), fmo = br_u(&r, 1);
    if (!fmo)
        br_u(&r, 1);
    br_u(&r, 1);
    unsigned cl = 0, cr = 0, ct = 0, cb = 0;
    if (br_u(&r, 1))
        cl = br_ue(&r), cr = br_ue(&r), ct = br_ue(&r), cb = br_ue(&r);
    if (r.bad || wm > 1000 || hm > 1000)
        return -1;
    unsigned ux = chroma == 1 || chroma == 2 ? 2 : 1, uy = (chroma == 1 ? 2 : 1) * (2 - fmo);
    long ww = (long)(wm + 1) * 16 - (long)(cl + cr) * ux, hh = (long)(2 - fmo) * (hm + 1) * 16 - (long)(ct + cb) * uy;
    if (ww <= 0 || hh <= 0)
        return -1;
    *w = (unsigned)ww, *h = (unsigned)hh;
    return 0;
}

/* ---------------------------------------------------------------- init segment */
static void fmp4_init(mb_t *b, const uint8_t *sps, size_t sps_len, const uint8_t *pps, size_t pps_len, unsigned w, unsigned h)
{
    size_t f = mb_open(b, "ftyp");
    mb_put(b, "isom", 4), mb_u32(b, 0x200), mb_put(b, "isomiso6avc1mp41", 16);
    mb_close(b, f);
    size_t moov = mb_open(b, "moov");
    size_t x = mb_openf(b, "mvhd", 0, 0);
    mb_u32(b, 0), mb_u32(b, 0), mb_u32(b, 1000), mb_u32(b, 0), mb_u32(b, 0x10000), mb_u16(b, 0x100), mb_zero(b, 10);
    mb_matrix(b), mb_zero(b, 24), mb_u32(b, 2);
    mb_close(b, x);
    size_t trak = mb_open(b, "trak");
    x = mb_openf(b, "tkhd", 0, 3);
    mb_u32(b, 0), mb_u32(b, 0), mb_u32(b, 1), mb_u32(b, 0), mb_u32(b, 0), mb_zero(b, 8), mb_u16(b, 0), mb_u16(b, 0);
    mb_u16(b, 0), mb_u16(b, 0), mb_matrix(b), mb_u32(b, w << 16), mb_u32(b, h << 16);
    mb_close(b, x);
    size_t mdia = mb_open(b, "mdia");
    x = mb_openf(b, "mdhd", 0, 0);
    mb_u32(b, 0), mb_u32(b, 0), mb_u32(b, 90000), mb_u32(b, 0), mb_u16(b, 0x55c4), mb_u16(b, 0);   /* "und" */
    mb_close(b, x);
    x = mb_openf(b, "hdlr", 0, 0);
    mb_u32(b, 0), mb_put(b, "vide", 4), mb_zero(b, 12), mb_put(b, "VideoHandler", 13);
    mb_close(b, x);
    size_t minf = mb_open(b, "minf");
    x = mb_openf(b, "vmhd", 0, 1);
    mb_zero(b, 8);
    mb_close(b, x);
    size_t dinf = mb_open(b, "dinf");
    x = mb_openf(b, "dref", 0, 0);
    mb_u32(b, 1);
    size_t u = mb_openf(b, "url ", 0, 1);
    mb_close(b, u), mb_close(b, x), mb_close(b, dinf);
    size_t stbl = mb_open(b, "stbl");
    x = mb_openf(b, "stsd", 0, 0);
    mb_u32(b, 1);
    size_t avc1 = mb_open(b, "avc1");
    mb_zero(b, 6), mb_u16(b, 1), mb_zero(b, 16), mb_u16(b, w), mb_u16(b, h), mb_u32(b, 0x480000), mb_u32(b, 0x480000);
    mb_u32(b, 0), mb_u16(b, 1), mb_zero(b, 32), mb_u16(b, 0x18), mb_u16(b, 0xffff);
    size_t avcc = mb_open(b, "avcC");
    mb_u8(b, 1), mb_u8(b, sps_len > 1 ? sps[1] : 0x4d), mb_u8(b, sps_len > 2 ? sps[2] : 0), mb_u8(b, sps_len > 3 ? sps[3] : 0x28);
    mb_u8(b, 0xff), mb_u8(b, 0xe1), mb_u16(b, (unsigned)sps_len), mb_put(b, sps, sps_len);
    mb_u8(b, 1), mb_u16(b, (unsigned)pps_len), mb_put(b, pps, pps_len);
    mb_close(b, avcc), mb_close(b, avc1), mb_close(b, x);
    static const char *empty[] = {"stts", "stsc", "stco"};
    for (int i = 0; i < 3; i++) {
        x = mb_openf(b, empty[i], 0, 0);
        mb_u32(b, 0);
        mb_close(b, x);
    }
    x = mb_openf(b, "stsz", 0, 0);
    mb_u32(b, 0), mb_u32(b, 0);
    mb_close(b, x);
    mb_close(b, stbl), mb_close(b, minf), mb_close(b, mdia), mb_close(b, trak);
    size_t mvex = mb_open(b, "mvex");
    x = mb_openf(b, "trex", 0, 0);
    mb_u32(b, 1), mb_u32(b, 1), mb_u32(b, 0), mb_u32(b, 0), mb_u32(b, 0);
    mb_close(b, x), mb_close(b, mvex), mb_close(b, moov);
}

/* ---------------------------------------------------------------- one frame: moof + the mdat header
 * (the caller appends `size` bytes of length-prefixed NALs after it) */
static void fmp4_frag(mb_t *b, uint32_t seq, uint64_t dts, uint32_t dur, uint32_t size, int key)
{
    size_t moof = mb_open(b, "moof");
    size_t x = mb_openf(b, "mfhd", 0, 0);
    mb_u32(b, seq);
    mb_close(b, x);
    size_t traf = mb_open(b, "traf");
    x = mb_openf(b, "tfhd", 0, 0x020000);   /* default-base-is-moof */
    mb_u32(b, 1);
    mb_close(b, x);
    x = mb_openf(b, "tfdt", 1, 0);
    mb_u64(b, dts);
    mb_close(b, x);
    x = mb_openf(b, "trun", 0, 0x000701);   /* data offset; per-sample duration, size, flags */
    mb_u32(b, 1);
    size_t off_at = b->n;
    mb_u32(b, 0), mb_u32(b, dur), mb_u32(b, size), mb_u32(b, key ? 0x02000000 : 0x01010000);
    mb_close(b, x), mb_close(b, traf), mb_close(b, moof);
    if (!b->bad) {   /* the sample starts right after the mdat header */
        uint32_t off = (uint32_t)(b->n - moof + 8);
        b->p[off_at] = (uint8_t)(off >> 24), b->p[off_at + 1] = (uint8_t)(off >> 16), b->p[off_at + 2] = (uint8_t)(off >> 8),
        b->p[off_at + 3] = (uint8_t)off;
    }
    mb_u32(b, size + 8), mb_put(b, "mdat", 4);
}
