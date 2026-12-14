/*
 * Minimal AE for the app-free replay (pure: no I/O; host test test_ae.c).
 *
 * Input: the mean of the VPU ycmean grid (8-bit luma means of 16x16 blocks, 144 x 81 for 2304x1296: the
 * buffer ipc reads via vpu_get_ycmean_frame 0xc01c6980). Output: SC3336P exposure and gain, the only sensor
 * registers ipc's AE writes:
 *   exposure 3e00/3e01/3e02 = lines << 4 (ipc: 00 53 30 = 0x533 lines, VTS 0x53b at 15 fps; ipc never changes it
 *            indoors, so the ladder uses exposure first, up to that value, then gain)
 *   gain     3e09 = coarse analog code, 3e07 = fine gain (0x80 = 1x, ipc used 0x80-0xf0), 3e06 = 0 (unchanged).
 * Coarse codes: the thermometer codes ipc wrote (0x00, 0x40, 0x48, 0x4b, 0x4f; 0x49 sits between 0x48 and 0x4b).
 * Multipliers are SC3336P's exact 1/64-unit bases from stock /ipc FUN_00089110 (0x40/64, 0x61/64, 0xc2/64,
 * 0x185/64, 0x30a/64, 0x614/64; 0x5f at 0xc28/64 is omitted so AE_TOTAL_MAX stays at ~47.9x beside stock's
 * 48.8x SmartIR day->night threshold). */
#ifndef PARAPET_AE_H
#define PARAPET_AE_H
#include <math.h>
#include <stdint.h>
#include <stdlib.h>

#define AE_MIN_LINES 2u
#define AE_MAX_LINES 0x533u
#define AE_FINE_MAX 0xfcu
#define AE_BAND 1.06          /* deadband at rest: no change while target/BAND <= mean <= target*BAND (ipc holds +-3 %) */
#define AE_SETTLE 1.025       /* hysteresis: a correction started outside AE_BAND carries on to within this */
#define AE_GRID_W 144u        /* 2304 / 16 */
#define AE_GRID_STRIDE 144u   /* align8(144) */
#define AE_GRID_ROWS 81u      /* 1296 / 16 */

/* Anti-flicker: lamps on 60 Hz (50 Hz) mains pulse at 120 Hz (100 Hz). One period in sensor lines at 15 fps with
 * VTS 0x53b (line time = 1 / (15 * 0x53b) s). With s.flicker set, exposure is a whole number of periods whenever
 * the total allows; below one period it is free (a scene that bright is daylight). */
#define AE_FLICKER_60 (0x53b * 15 / 120.0)
#define AE_FLICKER_50 (0x53b * 15 / 100.0)

#define AE_SETTLE_STEPS 8u    /* at most this many steps inside AE_BAND per correction (no hunting on noise) */

struct ae { unsigned lines, again, fine; double flicker; unsigned settle; };

static const struct { unsigned char code; double mult; } AE_COARSE[] = {
    {0x00, 1.0}, {0x40, 97.0 / 64}, {0x48, 194.0 / 64}, {0x49, 389.0 / 64},
    {0x4b, 778.0 / 64}, {0x4f, 1556.0 / 64},
};
#define AE_NCOARSE (sizeof AE_COARSE / sizeof AE_COARSE[0])

/* the replay's sensor init (ipc's init table): 0x533 lines, 3e09 = 0x00, 3e07 = 0x80 */
static void ae_init(struct ae *s) { s->lines = AE_MAX_LINES; s->again = 0x00; s->fine = 0x80; s->flicker = 0; s->settle = AE_SETTLE_STEPS; }   /* start-up: converge tightly */

static void ae_exposure_regs(unsigned lines, unsigned char r[3])
{
    unsigned v = lines << 4;
    r[0] = (v >> 16) & 0x0f; r[1] = (v >> 8) & 0xff; r[2] = v & 0xf0;
}

static double ae_coarse_mult(unsigned code)
{
    for (unsigned i = 0; i < AE_NCOARSE; i++) if (AE_COARSE[i].code == code) return AE_COARSE[i].mult;
    return 1.0;
}

/* exposure x gain, in lines at 1x */
static double ae_total(const struct ae *s) { return s->lines * ae_coarse_mult(s->again) * s->fine / 128.0; }

static void ae_from_total(struct ae *s, double t)
{
    unsigned lines = AE_MAX_LINES;
    if (s->flicker > 0 && t >= s->flicker) {
        double n = floor(((t < AE_MAX_LINES ? t : AE_MAX_LINES) + 0.5) / s->flicker);   /* whole periods that fit */
        if (n * s->flicker > AE_MAX_LINES + 0.5) n -= 1;
        lines = (unsigned)floor(n * s->flicker + 0.5);
    } else if (t <= AE_MAX_LINES) {
        double l = floor(t + 0.5);
        s->lines = l < AE_MIN_LINES ? AE_MIN_LINES : (unsigned)l;
        s->again = 0x00; s->fine = 0x80;
        return;
    }
    double g = t / lines;
    unsigned i = 0;
    while (i + 1 < AE_NCOARSE && AE_COARSE[i + 1].mult <= g) i++;
    double f = floor(128.0 * g / AE_COARSE[i].mult + 0.5);
    s->lines = lines; s->again = AE_COARSE[i].code;
    s->fine = f < 0x80 ? 0x80 : f > AE_FINE_MAX ? AE_FINE_MAX : (unsigned)f;
}

/* One AE period. Returns 1 if the sensor setting changed. The damped step (ratio^0.8) plus rounding keeps
 * adjacent quantised settings from bouncing (test: quantisation trap). */
/* a band is never narrower than the exposure's own resolution: at 1x gain one line is a 1/lines step (bright
 * scenes run on a few lines, where +-6 % cannot be hit) */
static double ae_band(const struct ae *s, double base)
{
    double q = s->again == 0x00 && s->fine == 0x80 && s->lines ? 1.0 + 1.0 / s->lines : 1.0;
    return q > base ? q : base;
}

static int ae_step(struct ae *s, unsigned mean, unsigned target)
{
    double m = mean ? mean : 1, r = target / m, band = ae_band(s, AE_BAND), settle = ae_band(s, AE_SETTLE);
    int in_band = r >= 1 / band && r <= band;
    if (!in_band) s->settle = AE_SETTLE_STEPS;                 /* a correction starts: aim at the target */
    else if (s->settle && (r < 1 / settle || r > settle)) s->settle--, in_band = 0;   /* carry on */
    else s->settle = 0;
    if (in_band) {
        /* in band, but the exposure may predate anti-flicker (the init's 0x533 lines): same total, on the period */
        if (s->flicker <= 0 || s->lines < s->flicker) return 0;
        double k = floor(s->lines / s->flicker + 0.5);
        if (fabs(s->lines - k * s->flicker) <= 0.5) return 0;      /* already on the period */
        ae_from_total(s, ae_total(s));
        return 1;
    }
    double k = pow(r, 0.8);
    if (mean >= 250) k = 0.25;          /* saturated: the ratio understates how far off we are */
    else if (mean <= 2) k = 4;
    if (k < 0.25) k = 0.25;
    if (k > 4) k = 4;
    struct ae n = *s;
    ae_from_total(&n, ae_total(s) * k);
    if (n.lines == s->lines && n.again == s->again && n.fine == s->fine) { s->settle = 0; return 0; }
    *s = n;
    return 1;
}

static unsigned ae_grid_mean(const unsigned char *g)
{
    unsigned long sum = 0;
    for (unsigned y = 0; y < AE_GRID_ROWS; y++)
        for (unsigned x = 0; x < AE_GRID_W; x++) sum += g[y * AE_GRID_STRIDE + x];
    unsigned long n = (unsigned long)AE_GRID_W * AE_GRID_ROWS;
    return (unsigned)((sum + n / 2) / n);
}
/* C grid: 2 bytes per block (isp.ko vpu_create_grp: align8(2 * 144) = 288 per row; 0x5c00 allocated). Byte 0 = U
 * (Cb), byte 1 = V (Cr): measured grid means 140.2/117.5 vs the encoded frame's Cb/Cr 140.1/117.7. */
#define AE_CGRID_STRIDE 288u
static void ae_cgrid_means(const unsigned char *g, double *c0, double *c1)
{
    unsigned long s0 = 0, s1 = 0;
    for (unsigned y = 0; y < AE_GRID_ROWS; y++)
        for (unsigned x = 0; x < AE_GRID_W; x++) { s0 += g[y * AE_CGRID_STRIDE + 2 * x]; s1 += g[y * AE_CGRID_STRIDE + 2 * x + 1]; }
    double n = (double)AE_GRID_W * AE_GRID_ROWS;
    *c0 = s0 / n; *c1 = s1 / n;
}

/* Grey-block statistics for AWB: mean U/V over blocks that can tell the light's colour: mid luma (not clipped:
 * a blown window reads neutral whatever the gains; not dark: noise) and near neutral (|U-128| + |V-128| <=
 * AWB_GREY_R, so strongly coloured surfaces such as grass are left out). Returns the number of blocks used, or 0
 * after falling back to the plain grid mean when fewer than AWB_GREY_MIN qualify (e.g. a large start-up cast). */
#define AWB_Y_MIN 40u
#define AWB_Y_MAX 220u
#define AWB_GREY_R 20
#define AWB_GREY_MIN (AE_GRID_W * AE_GRID_ROWS / 20)
static unsigned awb_grey_means(const unsigned char *yg, const unsigned char *cg, double *u, double *v)
{
    unsigned long n = 0, su = 0, sv = 0;
    for (unsigned y = 0; y < AE_GRID_ROWS; y++)
        for (unsigned x = 0; x < AE_GRID_W; x++) {
            int l = yg[y * AE_GRID_STRIDE + x], cu = cg[y * AE_CGRID_STRIDE + 2 * x], cv = cg[y * AE_CGRID_STRIDE + 2 * x + 1];
            if (l < (int)AWB_Y_MIN || l > (int)AWB_Y_MAX || abs(cu - 128) + abs(cv - 128) > AWB_GREY_R) continue;
            n++; su += cu; sv += cv;
        }
    if (n < AWB_GREY_MIN) { ae_cgrid_means(cg, u, v); return 0; }
    *u = (double)su / n; *v = (double)sv / n;
    return (unsigned)n;
}

/* Grey-world AWB on the ISP white-balance gains: 0x570[15:0] = B, 0x574[31:16] = R (0x200 = 1x; G = 0x222).
 * Sensitivities measured by the calibration probe (gain x1.5 = +0.405 in ln): B: U +13.4, V +4.3; R: U -2.8,
 * V +8.3. Each step solves that 2x2 model for U/V = AWB_U0/AWB_V0 and moves a damped fraction of the way. */
#define AWB_DU_DLB (13.4 / 0.405)
#define AWB_DV_DLB (4.3 / 0.405)
#define AWB_DU_DLR (-2.8 / 0.405)
#define AWB_DV_DLR (8.3 / 0.405)
#define AWB_DEAD 1.5
#define AWB_SETTLE 0.5           /* hysteresis: a correction started outside AWB_DEAD carries on to within this */
#define AWB_SETTLE_STEPS 8u
/* white point = stock ipc's: grey-block U/V of its daylight frames (measurements: 126.35-126.59 /
 * 128.31-128.50), slightly warm; plain grey-world (128/128) rendered the cream wall cyan-grey */
#define AWB_U0 126.5
#define AWB_V0 128.4
#define AWB_DAMP 0.6
#define AWB_MAX_STEP 0.3          /* ln gain per step */
#define AWB_GAIN_MIN 0x180u       /* 0.75x */
#define AWB_GAIN_MAX 0x800u       /* 4x */
struct awb { double lb, lr; unsigned b, r, settle; };
static void awb_init(struct awb *s, unsigned b, unsigned r)
{
    s->b = b; s->r = r; s->settle = AWB_SETTLE_STEPS; s->lb = log(b / 512.0); s->lr = log(r / 512.0);
}
static double awb_clamp(double x, double lo, double hi) { return x < lo ? lo : x > hi ? hi : x; }
static int awb_step(struct awb *s, double u, double v)
{
    double du = u - AWB_U0, dv = v - AWB_V0;
    if (fabs(du) > AWB_DEAD || fabs(dv) > AWB_DEAD) s->settle = AWB_SETTLE_STEPS;   /* a correction starts */
    else if (s->settle && (fabs(du) > AWB_SETTLE || fabs(dv) > AWB_SETTLE)) s->settle--;   /* carry on */
    else { s->settle = 0; return 0; }
    double band = s->settle ? AWB_SETTLE : AWB_DEAD;
    double det = AWB_DU_DLB * AWB_DV_DLR - AWB_DU_DLR * AWB_DV_DLB;
    double x = (-du * AWB_DV_DLR + dv * AWB_DU_DLR) / det;     /* d ln B */
    double y = (-dv * AWB_DU_DLB + du * AWB_DV_DLB) / det;     /* d ln R */
    double lo = log(AWB_GAIN_MIN / 512.0), hi = log(AWB_GAIN_MAX / 512.0);
    /* a gain pinned at a limit and pushing past it: solve for the other gain alone (its own channel) */
    int pb = (s->lb <= lo && x < 0) || (s->lb >= hi && x > 0), pr = (s->lr <= lo && y < 0) || (s->lr >= hi && y > 0);
    if (pb && pr) return 0;
    if (pr) { if (fabs(du) <= band) return 0; y = 0; x = -du / AWB_DU_DLB; }
    if (pb) { if (fabs(dv) <= band) return 0; x = 0; y = -dv / AWB_DV_DLR; }
    x = awb_clamp(x * AWB_DAMP, -AWB_MAX_STEP, AWB_MAX_STEP);
    y = awb_clamp(y * AWB_DAMP, -AWB_MAX_STEP, AWB_MAX_STEP);
    s->lb = awb_clamp(s->lb + x, lo, hi); s->lr = awb_clamp(s->lr + y, lo, hi);
    unsigned b = (unsigned)floor(512.0 * exp(s->lb) + 0.5), r = (unsigned)floor(512.0 * exp(s->lr) + 0.5);
    b = b < AWB_GAIN_MIN ? AWB_GAIN_MIN : b > AWB_GAIN_MAX ? AWB_GAIN_MAX : b;
    r = r < AWB_GAIN_MIN ? AWB_GAIN_MIN : r > AWB_GAIN_MAX ? AWB_GAIN_MAX : r;
    int ch = b != s->b || r != s->r;
    s->b = b; s->r = r;
    return ch;
}

/* Select the ISP register state recorded at each sensor gain in gain_tables.h.
 * See docs/reverse-engineering.md for how the tables were derived.
 * g1000[] ascending, x1000. Step up to the highest step at or below the gain; step down only when the gain
 * falls below GT_DOWN x the current step, so AE wobble at a boundary cannot toggle tables. */
#define GT_DOWN 0.85
static unsigned gt_select(const unsigned *g1000, unsigned n, unsigned cur, double g)
{
    unsigned up = 0;
    for (unsigned i = 0; i < n; i++) if (g * 1000 >= g1000[i]) up = i;
    if (cur >= n) cur = 0;
    if (up >= cur) return up;
    return g * 1000 < g1000[cur] * GT_DOWN ? up : cur;
}
static double ae_sensor_gain(const struct ae *s) { return ae_coarse_mult(s->again) * s->fine / 128.0; }

/* CCM by colour temperature: t = 0 at ipc's daylight AWB gains (B/R 0x40c/0x3f4, measurements), 1 at its warm-lamp
 * gains (0x4d3/0x304, measurements), linear in ln(B/R), clamped. ccm_interp blends the 9 signed 13-bit coefficients
 * (2 per word, low half first; word 4 high half = 0) of two 0xa30-0xa40 matrices; rows keep their ~512 sums. */
static double ccm_t(unsigned b, unsigned r)
{
    double l = log((double)b / r), l0 = log(0x40c / (double)0x3f4), l1 = log(0x4d3 / (double)0x304);
    double t = (l - l0) / (l1 - l0);
    return t < 0 ? 0 : t > 1 ? 1 : t;
}
static void ccm_interp(const unsigned a[5], const unsigned b[5], double t, unsigned out[5])
{
    for (int w = 0; w < 5; w++) {
        unsigned v = 0;
        for (int h = 0; h < 2; h++) {
            if (w == 4 && h == 1) break;
            int ca = (a[w] >> (16 * h)) & 0x1fff, cb = (b[w] >> (16 * h)) & 0x1fff;
            if (ca >= 0x1000) ca -= 0x2000;
            if (cb >= 0x1000) cb -= 0x2000;
            int c = (int)floor(ca + (cb - ca) * t + 0.5);
            v |= ((unsigned)c & 0x1fffu) << (16 * h);
        }
        out[w] = v;
    }
}

/* Day/night from the AE state, like stock ipc: GPIO44 is the reset button (S02GwellInit RESET_GPIO=44), not a
 * light sensor. At dawn (measurements) ipc held 1331 lines x ~44x gain (0x4f/0xe8, 92 % of the maximum exposure) for ~7.5 s,
 * then switched to night. One sample per second: dn_step(s, ae_total(), AE_TOTAL_MAX); returns 1 on a switch.
 *  day -> night: AE total >= DN_NIGHT_FRAC of the maximum for DN_TO_NIGHT consecutive seconds.
 *  night -> day: after DN_HOLD s (AE converging on the IR-lit scene) the darkest IR-only total is the baseline;
 *                DN_TO_DAY consecutive seconds at <= baseline / ratio (ratio DN_DAY_RATIO: real light is back).
 *  flap guard:   a day that falls back to night within DN_FLAP s doubles the ratio (<= DN_RATIO_MAX);
 *                a day that lasts DN_FLAP s resets it. Invalid totals never switch and break a run. */
#define AE_TOTAL_MAX (AE_MAX_LINES * (1556.0 / 64) * AE_FINE_MAX / 128.0)
#define DN_NIGHT_FRAC 0.85
#define DN_TO_NIGHT 8u
#define DN_TO_DAY 20u
#define DN_HOLD 5u
#define DN_DAY_RATIO 4.0
#define DN_RATIO_MAX 64.0
#define DN_FLAP 120u
struct dn { int night, flapped_in; unsigned run, hold, dwell; double base, ratio, night_frac, base_ratio; };
static void dn_init(struct dn *s)
{
    s->night = 0; s->flapped_in = 0; s->run = 0; s->hold = 0; s->dwell = DN_FLAP;
    s->base = 0; s->ratio = DN_DAY_RATIO; s->night_frac = DN_NIGHT_FRAC; s->base_ratio = DN_DAY_RATIO;
}
static void dn_set_params(struct dn *s, double night_frac, double base_ratio)
{
    if (night_frac >= 0.50 && night_frac <= 0.99) s->night_frac = night_frac;
    if (base_ratio >= 1.5 && base_ratio <= DN_RATIO_MAX) {
        if (!s->flapped_in) s->ratio = base_ratio;
        else if (s->ratio < base_ratio) s->ratio = base_ratio;
        s->base_ratio = base_ratio;
    }
}
static int dn_step(struct dn *s, double total, double max)
{
    if (!(total >= 0) || !(max > 0)) { s->run = 0; return 0; }          /* also catches NaN */
    if (s->dwell < 0xffffffffu) s->dwell++;
    if (!s->night && s->flapped_in && s->dwell >= DN_FLAP) { s->ratio = s->base_ratio; s->flapped_in = 0; }
    if (s->hold) { s->hold--; s->run = 0; return 0; }
    int toward;
    if (!s->night) toward = total >= s->night_frac * max;
    else {
        if (total > s->base) s->base = total;
        toward = total <= s->base / s->ratio;
    }
    if (!toward) { s->run = 0; return 0; }
    if (++s->run < (s->night ? DN_TO_DAY : DN_TO_NIGHT)) return 0;
    if (!s->night && s->flapped_in && s->dwell < DN_FLAP) {           /* day did not hold: need more light */
        s->ratio = s->ratio * 2 > DN_RATIO_MAX ? DN_RATIO_MAX : s->ratio * 2;
    }
    s->flapped_in = s->night;                                         /* entering day from night */
    s->night = !s->night; s->run = 0; s->hold = DN_HOLD; s->dwell = 0; s->base = 0;
    return 1;
}

/* Stock SmartIR "soft photosensor" colour value (Ghidra audit A1: FUN_00060468, FUN_00065d28,
 * FUN_00065e04, FUN_000801b0, FUN_00080554). Reads 16x16 ISP global statistics (4 planes at 0x1000-byte
 * stride, 16-byte block records {sum, cnt, ...}; CFA table 0x45b6c0 row 2 for SC3336P = {3, 2, 0, 1},
 * mapped by FUN_00065e04 as R=cfa[0], Gr=cfa[1], Gb=cfa[3], B=cfa[2]). With stock SC3336P coefficients
 * (1000/1000/1000), value = avr + avb - stage: IR-only reads ~1024 (R ~ G ~ B), visible light pulls it
 * down (stock night -> day threshold: gain <= 4.5x and value <= 1024). Pure math; no I/O. */
#define SMARTIR_BLOCKS 256u
#define SMARTIR_PLANE_WORDS 1024u   /* 0x1000 bytes = 256 blocks * 4 u32 */
#define SMARTIR_GLOBE_BYTES 0x4000u
#define SMARTIR_SLOT_STRIDE 0x60c8u
#define SMARTIR_GLOBE_OFF   0x2030u
#define SMARTIR_SLOTS       3u
static const unsigned char SMARTIR_CFA_ROW2[4] = {3, 2, 0, 1};   /* SC3336P: (reg[0x28] & 7) >> 1 == 2 */

struct smartir_stat {
    int val;        /* avr + avb - stage (stock threshold <= 0x400 = 1024) */
    int avr;        /* mean(R/G * 512) */
    int avb;        /* mean(B/G * 512) */
    int stage;      /* (botb * 4096) / diverge */
    int botb;       /* avb - min(B/G) */
    int diverge;    /* max |190*rg - 100*bg - ref| */
    unsigned nonzero; /* blocks with non-zero green mean */
};

static void smartir_compute(const uint32_t *planes, const unsigned char cfa[4], struct smartir_stat *out)
{
    const uint32_t *pr  = planes + (unsigned)cfa[0] * SMARTIR_PLANE_WORDS;
    const uint32_t *pgr = planes + (unsigned)cfa[1] * SMARTIR_PLANE_WORDS;
    const uint32_t *pgb = planes + (unsigned)cfa[3] * SMARTIR_PLANE_WORDS;
    const uint32_t *pb  = planes + (unsigned)cfa[2] * SMARTIR_PLANE_WORDS;
    int rg[SMARTIR_BLOCKS], bg[SMARTIR_BLOCKS];
    unsigned nz = 0;

    for (unsigned i = 0; i < SMARTIR_BLOCKS; i++) {
        unsigned o = 4u * i;
        uint32_t rc = pr[o + 1], r = rc ? pr[o] / rc : 0;
        uint32_t gc = (pgr[o + 1] + pgb[o + 1]) >> 1;
        uint32_t g  = gc ? ((pgr[o] + pgb[o]) >> 1) / gc : 0;
        uint32_t bc = pb[o + 1], b = bc ? pb[o] / bc : 0;
        if (g == 0) {
            rg[i] = 0; bg[i] = 0;
        } else {
            rg[i] = (int)((r << 9) / g);
            bg[i] = (int)((b << 9) / g);
            nz++;
        }
    }

    int max_bg = bg[0], min_bg = bg[0];
    unsigned idx = 0;
    for (unsigned i = 0; i < SMARTIR_BLOCKS; i++) {
        if (bg[i] > max_bg) { max_bg = bg[i]; idx = i; }
        else if (bg[i] == max_bg && rg[i] < rg[idx]) idx = i;
        if (bg[i] < min_bg) min_bg = bg[i];
    }

    int sum_rg = 0, sum_bg = 0, diverge = 0;
    int ref = rg[idx] * 190 - max_bg * 100;
    for (unsigned i = 0; i < SMARTIR_BLOCKS; i++) {
        sum_rg += rg[i];
        sum_bg += bg[i];
        int d = (rg[i] * 190 - bg[i] * 100) - ref;
        if (d < 0) d = -d;
        if (d > diverge) diverge = d;
    }

    int avr = sum_rg / 256;
    int avb = sum_bg / 256;
    int botb = avb - min_bg;
    int stage = diverge ? (botb * 4096) / diverge : 0;
    out->avr = avr;
    out->avb = avb;
    out->botb = botb;
    out->diverge = diverge;
    out->stage = stage;
    out->val = avr + avb - stage;
    out->nonzero = nz;
}
#endif
