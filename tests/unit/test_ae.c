/*
 * Host test for ae.h (the replay's minimal AE controller). Run tools/build/build-tools.sh host
 * A simulated SC3336P + scene: grid mean = clamp(scene * lines * gain), with the sensor applying a new
 * setting one AE period later (like the real 1-2 frame register latency inside a 4-frame period).
 */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ae.h"
#include "ctl.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %s:%d: ", __func__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static int code_allowed(unsigned c)
{
    for (unsigned i = 0; i < AE_NCOARSE; i++) if (AE_COARSE[i].code == c) return 1;
    return 0;
}
static int regs_valid(const struct ae *s)
{
    return s->lines >= AE_MIN_LINES && s->lines <= AE_MAX_LINES && code_allowed(s->again) &&
           s->fine >= 0x80 && s->fine <= AE_FINE_MAX;
}

/* scene: brightness per unit of (lines x gain); mean saturates at 255 like an 8-bit grid */
static unsigned sim_mean(double scene, const struct ae *s)
{
    double m = scene * ae_total(s);
    return m > 255 ? 255 : (unsigned)m;
}

static void test_init_matches_replay_sensor_init(void)
{
    struct ae s; ae_init(&s);
    CHECK(s.lines == 0x533 && s.again == 0x00 && s.fine == 0x80, "init %x %x %x", s.lines, s.again, s.fine);
    unsigned char r[3]; ae_exposure_regs(s.lines, r);
    CHECK(r[0] == 0x00 && r[1] == 0x53 && r[2] == 0x30, "exposure regs %02x %02x %02x (ipc: 00 53 30)", r[0], r[1], r[2]);
}

static void test_from_total_prefers_exposure_before_gain(void)
{
    struct ae s; ae_init(&s);
    ae_from_total(&s, 200);
    CHECK(s.lines == 200 && s.again == 0 && s.fine == 0x80, "200: %u %x %x", s.lines, s.again, s.fine);
    ae_from_total(&s, AE_MAX_LINES * 3.0);
    CHECK(s.lines == AE_MAX_LINES && s.again == 0x40, "3x: %u %x %x", s.lines, s.again, s.fine);
    CHECK(fabs(ae_total(&s) / (AE_MAX_LINES * 3.0) - 1) < 0.02, "3x total %f", ae_total(&s));
}

static void test_from_total_clamps_to_limits(void)
{
    struct ae s; ae_init(&s);
    ae_from_total(&s, 0.01);
    CHECK(regs_valid(&s) && s.lines == AE_MIN_LINES, "tiny: %u %x %x", s.lines, s.again, s.fine);
    ae_from_total(&s, 1e12);
    CHECK(regs_valid(&s) && s.again == 0x4f && s.fine == AE_FINE_MAX, "huge: %u %x %x", s.lines, s.again, s.fine);
}

static void test_total_is_monotonic_over_the_ladder(void)
{
    struct ae s; ae_init(&s); double last = 0;
    for (double t = 1; t < AE_MAX_LINES * 60.0; t *= 1.03) {
        ae_from_total(&s, t);
        CHECK(regs_valid(&s), "t %f invalid %u %x %x", t, s.lines, s.again, s.fine);
        CHECK(ae_total(&s) >= last * 0.999, "not monotonic at %f: %f < %f", t, ae_total(&s), last);
        last = ae_total(&s);
    }
}

static void test_deadband_leaves_sensor_alone(void)
{
    struct ae s; ae_init(&s); s.settle = 0; struct ae before = s;   /* at rest (after the start-up convergence) */
    CHECK(ae_step(&s, 105, 110) == 0, "changed inside deadband");
    CHECK(memcmp(&s, &before, sizeof s) == 0, "state moved");
}

static void test_zero_mean_does_not_crash_and_raises_exposure(void)
{
    struct ae s; ae_init(&s); ae_from_total(&s, 100); double t = ae_total(&s);
    CHECK(ae_step(&s, 0, 110) == 1 && ae_total(&s) > t, "mean 0: %f -> %f", t, ae_total(&s));
}

/* closed loop: converge into the deadband within 25 periods (~7 s at 4 frames/period) and then stay put */
static void run_scene(const char *name, double scene, int expect_converge)
{
    struct ae s; ae_init(&s); struct ae applied = s; int changes_late = 0, inband_at = -1;
    for (int k = 0; k < 120; k++) {
        unsigned m = sim_mean(scene, &applied);
        int ch = ae_step(&s, m, 110);
        CHECK(regs_valid(&s), "%s: invalid regs at %d", name, k);
        double bd = ae_band(&applied, AE_BAND);   /* never narrower than one exposure line */
        if (inband_at < 0 && m >= 110 / bd && m <= 110 * bd) inband_at = k;
        if (k >= 40 && ch) changes_late++;
        applied = s;   /* takes effect for the next measurement */
    }
    unsigned m = sim_mean(scene, &applied);
    if (expect_converge) {
        CHECK(inband_at >= 0 && inband_at <= 25, "%s: in band at period %d", name, inband_at);
        CHECK(m >= 110 / ae_band(&applied, AE_BAND) && m <= 110 * ae_band(&applied, AE_BAND), "%s: final mean %u", name, m);
        CHECK(changes_late == 0, "%s: still hunting (%d late changes)", name, changes_late);
    }
    printf("  %-10s scene %-8g -> lines %4u again %02x fine %02x mean %3u (in band at %d, late changes %d)\n",
           name, scene, applied.lines, applied.again, applied.fine, m, inband_at, changes_late);
}

static void test_closed_loop_scenes(void)
{
    double unit = 110.0 / AE_MAX_LINES;              /* scene that is exactly on target at the init setting */
    run_scene("on-target", unit, 1);
    run_scene("bright", unit * 40, 1);              /* needs ~1/40 of the init exposure */
    run_scene("daylight", unit * 400, 1);           /* ~3 lines */
    run_scene("dim", unit / 5, 1);                  /* ~5x gain */
    run_scene("dark", unit / 30, 1);                /* ~30x gain: inside the 0x4f range */
    /* quantisation trap: 2 lines -> 87, 3 lines -> 130, both outside the band: must settle, not bounce */
    {
        struct ae q; ae_init(&q); int late = 0;
        for (int k = 0; k < 120; k++) { int ch = ae_step(&q, sim_mean(43.4, &q), 110); if (k >= 40 && ch) late++; }
        CHECK(late == 0 && regs_valid(&q), "quantisation trap: %d late changes, lines %u", late, q.lines);
    }
    /* darker than max gain: must pin at max without hunting or leaving the ladder */
    struct ae s; ae_init(&s);
    for (int k = 0; k < 60; k++) ae_step(&s, sim_mean(unit / 1000, &s), 110);
    CHECK(s.again == 0x4f && s.fine == AE_FINE_MAX && s.lines == AE_MAX_LINES, "pitch dark: %u %x %x", s.lines, s.again, s.fine);
    /* blinding: min exposure, no gain */
    ae_init(&s);
    for (int k = 0; k < 60; k++) ae_step(&s, sim_mean(unit * 1e6, &s), 110);
    CHECK(s.lines == AE_MIN_LINES && s.again == 0 && s.fine == 0x80, "blinding: %u %x %x", s.lines, s.again, s.fine);
}

/* hysteresis: a correction that starts outside AE_BAND carries on until the mean is within AE_SETTLE of the target,
 * so the picture does not park anywhere in a +-12 % band (measurements: held at 102 and at 122 for target 110).
 * Scene model with a tone curve like ipc's (mean ~ exposure^0.45), plus anti-flicker. */
static unsigned sim_mean_gamma(double scene, const struct ae *s)
{
    double m = 255 * pow(scene * ae_total(s) / 255, 0.45);
    return m > 255 ? 255 : (unsigned)m;
}
static void test_settles_close_to_target(void)
{
    double unit = 255 * pow(110 / 255.0, 1 / 0.45) / AE_MAX_LINES;   /* on target (gamma) at the init setting */
    double scenes[] = {unit * 1.5, unit * 1.33, unit / 1.4, unit * 3.1, unit / 7, unit * 40};
    for (int fl = 0; fl < 2; fl++)
        for (unsigned i = 0; i < sizeof scenes / sizeof *scenes; i++) {
            struct ae s; ae_init(&s); if (fl) s.flicker = AE_FLICKER_60;
            struct ae applied = s; int late = 0;
            for (int k = 0; k < 120; k++) {
                int ch = ae_step(&s, sim_mean_gamma(scenes[i], &applied), 110);
                if (k >= 40 && ch) late++;
                applied = s;
            }
            unsigned m = sim_mean_gamma(scenes[i], &s);
            CHECK(late == 0 && m >= 110 / AE_SETTLE - 1 && m <= 110 * AE_SETTLE + 1,
                  "scene %u flicker %d: mean %u (lines %u fine %02x) late %d", i, fl, m, s.lines, s.fine, late);
        }
    /* start-up inside the band (measurements: init exposure gave 143 for target 134 and AE never moved): the first
     * convergence is tight too */
    {
        double sc = 255 * pow(143 / 255.0, 1 / 0.45) / ae_total(&(struct ae){AE_MAX_LINES, 0, 0x80, 0, 0});
        struct ae q; ae_init(&q); q.flicker = AE_FLICKER_60; struct ae applied = q;
        for (int k = 0; k < 60; k++) { ae_step(&q, sim_mean_gamma(sc, &applied), 134); applied = q; }
        unsigned m = sim_mean_gamma(sc, &q);
        CHECK(m >= 134 / AE_SETTLE - 1 && m <= 134 * AE_SETTLE + 1, "start-up in band: mean %u", m);
    }
    /* a stable scene inside the band is still left alone (no creeping from noise) */
    struct ae q; ae_init(&q); q.settle = 0; struct ae before = q;
    CHECK(ae_step(&q, 114, 110) == 0 && memcmp(&q, &before, sizeof q) == 0, "moved inside the band at rest");
}

static void test_grid_mean(void)
{
    static unsigned char g[AE_GRID_STRIDE * AE_GRID_ROWS];
    memset(g, 0xee, sizeof g);                      /* padding columns must be ignored */
    for (unsigned y = 0; y < AE_GRID_ROWS; y++)
        for (unsigned x = 0; x < AE_GRID_W; x++) g[y * AE_GRID_STRIDE + x] = (x + y) & 1 ? 200 : 100;
    unsigned m = ae_grid_mean(g);
    CHECK(m == 150, "grid mean %u", m);
}

/* C grid: 2 bytes per 16x16 block (0x5c00 = 288 x 81 rounded to 1 KiB): mean of even and of odd bytes */
static void test_cgrid_means(void)
{
    static unsigned char g[AE_CGRID_STRIDE * AE_GRID_ROWS];
    for (unsigned y = 0; y < AE_GRID_ROWS; y++)
        for (unsigned x = 0; x < AE_GRID_W; x++) { g[y * AE_CGRID_STRIDE + 2 * x] = 140; g[y * AE_CGRID_STRIDE + 2 * x + 1] = x & 1 ? 100 : 110; }
    double c0, c1; ae_cgrid_means(g, &c0, &c1);
    CHECK(fabs(c0 - 140) < 0.01 && fabs(c1 - 105) < 0.01, "c0 %f c1 %f", c0, c1);
}

/* AWB scene model: U/V offsets respond linearly to ln(gain) (the calibration probe), with a scene cast.
 * k scales the true sensitivity against the controller's assumption (model error). */
static void awb_sim(double u0, double v0, double k, unsigned *b, unsigned *r, double *u, double *v, unsigned b0, unsigned r0)
{
    double lb = log(*b / (double)b0), lr = log(*r / (double)r0);
    *u = u0 + k * (AWB_DU_DLB * lb + AWB_DU_DLR * lr);
    *v = v0 + k * (AWB_DV_DLB * lb + AWB_DV_DLR * lr);
}
static void run_awb(const char *name, double u0, double v0, double k, int expect_neutral)
{
    struct awb s; awb_init(&s, 0x4d3, 0x304); unsigned b = s.b, r = s.r; double u = 0, v = 0; int late = 0;
    for (int i = 0; i < 80; i++) {
        awb_sim(u0, v0, k, &b, &r, &u, &v, 0x4d3, 0x304);
        int ch = awb_step(&s, u, v);
        CHECK(s.b >= AWB_GAIN_MIN && s.b <= AWB_GAIN_MAX && s.r >= AWB_GAIN_MIN && s.r <= AWB_GAIN_MAX, "%s: gains %x %x", name, s.b, s.r);
        if (i >= 40 && ch) late++;
        b = s.b; r = s.r;
    }
    awb_sim(u0, v0, k, &b, &r, &u, &v, 0x4d3, 0x304);
    if (expect_neutral)   /* a correction ends within AWB_SETTLE of ipc's white point */
        CHECK(fabs(u - AWB_U0) <= AWB_SETTLE + 0.3 && fabs(v - AWB_V0) <= AWB_SETTLE + 0.3, "%s: final U %.2f V %.2f", name, u, v);
    CHECK(late == 0, "%s: %d late changes (hunting)", name, late);
    printf("  %-14s U0 %.1f V0 %.1f k %.1f -> B %03x R %03x U %.2f V %.2f (late %d)\n", name, u0, v0, k, s.b, s.r, u, v, late);
}
static void test_awb(void)
{
    run_awb("daylight-measurements", 140.2, 117.5, 1.0, 1);   /* the measured cast */
    run_awb("model x0.7", 140.2, 117.5, 0.7, 1);
    run_awb("model x0.5", 140.2, 117.5, 0.5, 0);         /* needs R ~5.3x > 4x: must stop, not hunt */
    run_awb("model x1.8", 140.2, 117.5, 1.8, 1);
    run_awb("on target", AWB_U0, AWB_V0, 1.0, 1);         /* already at the white point: no change */
    run_awb("neutral", 128.0, 128.0, 1.0, 1);            /* start-up armed: corrected to the white point */
    run_awb("reddish", 118, 140, 1.0, 1);
    struct awb s; awb_init(&s, 0x4d3, 0x304); s.settle = 0;   /* at rest */
    CHECK(awb_step(&s, AWB_U0 + 1.2, AWB_V0 - 1.0) == 0 && s.b == 0x4d3 && s.r == 0x304, "deadband moved gains");
    /* ipc's white point (grey blocks of its daylight frames measurements: U 126.35-126.59, V 128.31-128.50) */
    CHECK(fabs(AWB_U0 - 126.5) < 0.2 && fabs(AWB_V0 - 128.4) < 0.2, "white point %.2f %.2f", AWB_U0, AWB_V0);
    /* start-up inside the band (measurements: U 125.6 V 129.0, never corrected): the first convergence is tight */
    {
        struct awb q; awb_init(&q, 0x40c, 0x3f4); unsigned b = q.b, r = q.r; double u, v;
        for (int i = 0; i < 40; i++) { awb_sim(AWB_U0 - 0.9, AWB_V0 + 0.6, 1.0, &b, &r, &u, &v, 0x40c, 0x3f4); awb_step(&q, u, v); b = q.b; r = q.r; }
        awb_sim(AWB_U0 - 0.9, AWB_V0 + 0.6, 1.0, &b, &r, &u, &v, 0x40c, 0x3f4);
        CHECK(fabs(u - AWB_U0) <= AWB_SETTLE && fabs(v - AWB_V0) <= AWB_SETTLE, "start-up in band: U %.2f V %.2f", u, v);
    }
    /* hysteresis: a 1.8 offset (outside the band) is corrected to within AWB_SETTLE, not parked at the band edge */
    {
        struct awb q; awb_init(&q, 0x4d3, 0x304); unsigned b = q.b, r = q.r; double u, v; int late = 0;
        for (int i = 0; i < 60; i++) {
            awb_sim(AWB_U0 + 1.8, AWB_V0 - 1.6, 1.0, &b, &r, &u, &v, 0x4d3, 0x304);
            int ch = awb_step(&q, u, v); if (i >= 30 && ch) late++;
            b = q.b; r = q.r;
        }
        awb_sim(AWB_U0 + 1.8, AWB_V0 - 1.6, 1.0, &b, &r, &u, &v, 0x4d3, 0x304);
        CHECK(late == 0 && fabs(u - AWB_U0) <= AWB_SETTLE && fabs(v - AWB_V0) <= AWB_SETTLE, "settle: U %.2f V %.2f late %d", u, v, late);
    }
    /* impossible cast: gains pin inside the limits, no runaway */
    run_awb("extreme", 250, 10, 1.0, 0);
}

/* Anti-flicker: under 60 Hz lamps the light pulses at 120 Hz. Exposure must be a whole number of 1/120 s
 * periods (AE_FLICKER_60 lines at 15 fps, VTS 0x53b) whenever the total allows it; gain makes up the rest. */
static int on_period(unsigned lines, double p)
{
    double n = floor(lines / p + 0.5);
    return n >= 1 && fabs(lines - n * p) <= 0.5 + 1e-9;
}
static void test_antiflicker_quantises_exposure(void)
{
    CHECK(fabs(AE_FLICKER_60 - 0x53b * 15 / 120.0) < 1e-9, "60 Hz period %f lines", AE_FLICKER_60);
    CHECK(fabs(AE_FLICKER_50 - 0x53b * 15 / 100.0) < 1e-9, "50 Hz period %f lines", AE_FLICKER_50);
    for (int hz = 0; hz < 2; hz++) {
        double p = hz ? AE_FLICKER_50 : AE_FLICKER_60;
        struct ae s; ae_init(&s); s.flicker = p; double last = 0;
        for (double t = 1; t < AE_MAX_LINES * 60.0; t *= 1.01) {
            ae_from_total(&s, t);
            CHECK(regs_valid(&s), "p %.1f t %f invalid %u %x %x", p, t, s.lines, s.again, s.fine);
            if (t >= p) CHECK(on_period(s.lines, p), "p %.1f t %.1f: lines %u not a multiple of the period", p, t, s.lines);
            else CHECK(s.again == 0 && s.fine == 0x80, "p %.1f t %.1f: gain below one period", p, t);
            double err = ae_total(&s) / t - 1;
            if (t >= 25 && t < AE_MAX_LINES * 25) CHECK(fabs(err) < 0.02, "p %.1f t %.1f: total %.1f (err %.3f)", p, t, ae_total(&s), err);
            CHECK(ae_total(&s) >= last * 0.995, "p %.1f: not monotonic at %.1f", p, t);
            last = ae_total(&s);
        }
        /* off by default: the replay's init and the existing ladder are unchanged */
        struct ae d; ae_init(&d);
        CHECK(d.flicker == 0, "anti-flicker on by default");
        ae_from_total(&d, 432);
        CHECK(d.lines == 432, "no anti-flicker: lines %u", d.lines);
    }
    /* in band, a setting already on the period must be left alone (else the in-band re-quantise flip-flops) */
    for (int hz = 0; hz < 2; hz++) {
        double p = hz ? AE_FLICKER_50 : AE_FLICKER_60;
        for (double t = p; t < AE_MAX_LINES * 60.0; t *= 1.01) {
            struct ae s; ae_init(&s); s.flicker = p; ae_from_total(&s, t);
            struct ae n = s;
            CHECK(ae_step(&n, 110, 110) == 0 && n.lines == s.lines && n.again == s.again && n.fine == s.fine,
                  "p %.1f t %.1f: %u %x %x -> %u %x %x", p, t, s.lines, s.again, s.fine, n.lines, n.again, n.fine);
        }
    }
    /* and the init's 0x533 lines (off the period) are moved onto it at the same brightness */
    {
        struct ae s; ae_init(&s); s.flicker = AE_FLICKER_60; double t = ae_total(&s);
        CHECK(ae_step(&s, 110, 110) == 1 && on_period(s.lines, AE_FLICKER_60) && fabs(ae_total(&s) / t - 1) < 0.01,
              "init requantise: %u %x %x", s.lines, s.again, s.fine);
    }
    /* closed loop in a lamp-lit room: converges, no hunting, exposure on the period */
    double unit = 110.0 / AE_MAX_LINES;
    double scenes[] = {unit * 2.4, unit, unit / 3, unit / 20};
    for (unsigned i = 0; i < sizeof scenes / sizeof *scenes; i++) {
        struct ae s; ae_init(&s); s.flicker = AE_FLICKER_60; int late = 0;
        for (int k = 0; k < 120; k++) { int ch = ae_step(&s, sim_mean(scenes[i], &s), 110); if (k >= 40 && ch) late++; }
        unsigned m = sim_mean(scenes[i], &s);
        CHECK(late == 0 && m >= 110 / AE_BAND && m <= 110 * AE_BAND && on_period(s.lines, AE_FLICKER_60),
              "lamp scene %u: mean %u lines %u late %d", i, m, s.lines, late);
    }
}

/* Grey-block AWB statistics: only blocks that are mid-grey enough to say something about the light.
 * Excludes clipped highlights (a blown window reads neutral whatever the WB), dark blocks (noise) and
 * strongly coloured surfaces (grass, a red sofa), which plain grey-world mistakes for a cast. */
static unsigned char Yg[AE_GRID_STRIDE * AE_GRID_ROWS], Cg[AE_CGRID_STRIDE * AE_GRID_ROWS];
static void fill(unsigned x0, unsigned x1, unsigned char y, unsigned char u, unsigned char v)
{
    for (unsigned r = 0; r < AE_GRID_ROWS; r++)
        for (unsigned x = x0; x < x1; x++) {
            Yg[r * AE_GRID_STRIDE + x] = y; Cg[r * AE_CGRID_STRIDE + 2 * x] = u; Cg[r * AE_CGRID_STRIDE + 2 * x + 1] = v;
        }
}
static void test_awb_grey_blocks(void)
{
    double u, v; unsigned n;
    /* 60 % grass (strong green), 40 % grey wall with a small warm cast */
    fill(0, 86, 100, 104, 96); fill(86, 144, 120, 124, 133);
    n = awb_grey_means(Yg, Cg, &u, &v);
    CHECK(n == 58 * AE_GRID_ROWS && fabs(u - 124) < 0.01 && fabs(v - 133) < 0.01, "grass: n %u U %.2f V %.2f", n, u, v);
    /* blown window (clipped, reads neutral) + cast wall: the window must not dilute the cast */
    fill(0, 72, 250, 128, 128); fill(72, 144, 110, 136, 120);
    n = awb_grey_means(Yg, Cg, &u, &v);
    CHECK(n == 72 * AE_GRID_ROWS && fabs(u - 136) < 0.01 && fabs(v - 120) < 0.01, "window: n %u U %.2f V %.2f", n, u, v);
    /* dark blocks are noise: excluded */
    fill(0, 100, 10, 150, 100); fill(100, 144, 90, 130, 126);
    n = awb_grey_means(Yg, Cg, &u, &v);
    CHECK(n == 44 * AE_GRID_ROWS && fabs(u - 130) < 0.01 && fabs(v - 126) < 0.01, "dark: n %u U %.2f V %.2f", n, u, v);
    /* too few grey blocks (a big cast at start-up, or a colourful scene): fall back to plain grey-world */
    fill(0, 144, 120, 160, 100); fill(0, 3, 120, 128, 128);
    n = awb_grey_means(Yg, Cg, &u, &v);
    double pu, pv; ae_cgrid_means(Cg, &pu, &pv);
    CHECK(n == 0 && fabs(u - pu) < 0.01 && fabs(v - pv) < 0.01, "fallback: n %u U %.2f V %.2f (plain %.2f %.2f)", n, u, v, pu, pv);
}

/* Gain-scheduled per-frame tables: pick the table of the highest ipc gain step at or below the sensor gain;
 * step down only once the gain falls clearly below the current step (hysteresis), so AE noise near a boundary
 * cannot toggle tables every period. */
static void test_gain_table_select(void)
{
    static const unsigned g[] = {1375, 2500, 3500, 9281, 14766};
    unsigned n = 5, i = 0;
    CHECK(gt_select(g, n, 0, 1.0) == 0, "1x -> %u", gt_select(g, n, 0, 1.0));
    CHECK(gt_select(g, n, 0, 2.6) == 1, "2.6x from 0 -> %u", gt_select(g, n, 0, 2.6));
    CHECK(gt_select(g, n, 0, 50) == 4, "50x -> %u", gt_select(g, n, 0, 50));
    CHECK(gt_select(g, n, 3, 12) == 3, "12x at 3 -> %u", gt_select(g, n, 3, 12));
    /* hysteresis: just below the current step stays, clearly below steps down */
    CHECK(gt_select(g, n, 1, 2.45) == 1, "2.45x at 1 -> %u (should hold)", gt_select(g, n, 1, 2.45));
    CHECK(gt_select(g, n, 1, 2.5 * GT_DOWN - 0.01) == 0, "below hysteresis at 1 -> %u", gt_select(g, n, 1, 2.5 * GT_DOWN - 0.01));
    CHECK(gt_select(g, n, 4, 3.0) == 1, "drop from 4 to 3x -> %u", gt_select(g, n, 4, 3.0));
    /* a wobble of +-3 % around a step boundary never flips back and forth */
    int flips = 0;
    for (int k = 0; k < 100; k++) { unsigned j = gt_select(g, n, i, 3.5 * (k & 1 ? 1.03 : 0.97)); flips += j != i && k > 2; i = j; }
    CHECK(flips == 0, "wobble flips %d", flips);
    struct ae s; ae_init(&s); s.again = 0x4b; s.fine = 0x8c;
    CHECK(fabs(ae_sensor_gain(&s) - 13.296) < 0.01, "sensor gain %f (ipc 30 s state: 13.296)", ae_sensor_gain(&s));
}

/* SC3336P real hardware gain from stock /ipc FUN_00089110 (bases 0x40, 0x61, 0xc2, 0x185, 0x30a, 0x614, 0xc28
 * in 1/64 units). The old ae.h table assumed 0x40 = 2.0x instead of 97/64 = 1.516x, causing a ~23 % brightness
 * dip when crossing 1.97x (0x00/0xfc) -> 2.0x (0x40/0x80). Verify real hardware gain stays monotonic across the
 * whole ladder, especially 1.97x -> 2.0x, and that closed-loop AE around 1.5x..3x converges without hunting. */
static double sc3336p_hw_gain(unsigned again, unsigned fine)
{
    double base = 1.0;
    switch (again) {
    case 0x00: base = 0x40 / 64.0; break;
    case 0x40: base = 0x61 / 64.0; break;
    case 0x48: base = 0xc2 / 64.0; break;
    case 0x49: base = 0x185 / 64.0; break;
    case 0x4b: base = 0x30a / 64.0; break;
    case 0x4f: base = 0x614 / 64.0; break;
    case 0x5f: base = 0xc28 / 64.0; break;
    default: return -1.0;
    }
    return base * fine / 128.0;
}
static void test_sc3336p_gain_ladder_monotonic_across_2x(void)
{
    struct ae s; ae_init(&s);
    /* Explicit check across the old 1.97x -> 2.0x boundary (and the real 1.52x coarse step) */
    ae_from_total(&s, AE_MAX_LINES * 1.97);
    double g197 = sc3336p_hw_gain(s.again, s.fine);
    CHECK(s.again == 0x40 && fabs(g197 - 1.97) < 0.03, "1.97x: again %02x fine %02x hw %.4f", s.again, s.fine, g197);
    ae_from_total(&s, AE_MAX_LINES * 2.00);
    double g200 = sc3336p_hw_gain(s.again, s.fine);
    CHECK(s.again == 0x40 && g200 >= g197 && fabs(g200 - 2.00) < 0.03,
          "2.00x: again %02x fine %02x hw %.4f (prev %.4f)", s.again, s.fine, g200, g197);

    /* Dense sweep across the entire gain range: hardware gain must stay monotonic (no dip at any coarse step) */
    double prev_hw = 0;
    for (int step = 100; step <= 4800; step++) {
        double want = step / 100.0;
        ae_from_total(&s, AE_MAX_LINES * want);
        double hw = sc3336p_hw_gain(s.again, s.fine);
        CHECK(regs_valid(&s) && hw > 0, "want %.2f: invalid %02x/%02x", want, s.again, s.fine);
        CHECK(hw >= prev_hw - 1e-9, "hw gain dipped at %.2fx: %.4f < %.4f (again %02x fine %02x)",
              want, hw, prev_hw, s.again, s.fine);
        if (want <= 47.5)
            CHECK(fabs(hw / want - 1.0) < 0.025, "want %.2fx: hw %.4f err %.3f (again %02x fine %02x)",
                  want, hw, hw / want - 1.0, s.again, s.fine);
        prev_hw = hw;
    }

    /* Closed-loop AE against the real SC3336P hardware gain model across 1.5x..3.1x */
    double unit = 110.0 / AE_MAX_LINES;
    double gains[] = {1.50, 1.52, 1.97, 2.00, 2.05, 2.50, 3.03};
    for (unsigned i = 0; i < sizeof gains / sizeof *gains; i++) {
        double sc = unit / gains[i];
        struct ae a; ae_init(&a); struct ae applied = a; int late = 0;
        for (int k = 0; k < 120; k++) {
            double mv = sc * applied.lines * sc3336p_hw_gain(applied.again, applied.fine);
            unsigned m = mv > 255 ? 255 : (unsigned)mv;
            int ch = ae_step(&a, m, 110);
            if (k >= 40 && ch) late++;
            applied = a;
        }
        double mf = sc * applied.lines * sc3336p_hw_gain(applied.again, applied.fine);
        CHECK(late == 0 && mf >= 110 / AE_BAND && mf <= 110 * AE_BAND,
              "hw loop %.2fx: final mean %.1f late %d (%u %02x/%02x)", gains[i], mf, late, applied.lines, applied.again, applied.fine);
    }

    /* AE_TOTAL_MAX and DN_NIGHT_FRAC: real max ~47.9x, night trigger ~40.7x (beside stock SmartIR 48.8x) */
    double max_gain = AE_TOTAL_MAX / AE_MAX_LINES;
    CHECK(fabs(max_gain - 47.865) < 0.05, "AE_TOTAL_MAX gain %.3fx", max_gain);
    CHECK(DN_NIGHT_FRAC * max_gain > 39.0 && DN_NIGHT_FRAC * max_gain < 43.0,
          "night trigger %.2fx", DN_NIGHT_FRAC * max_gain);
}

/* CCM (0xa30-0xa40: 9 signed 13-bit coefficients, 2 per word, low half first; rows sum to ~512) interpolated
 * between ipc's daylight matrix (measurements, AWB B/R 0x40c/0x3f4) and its warm-lamp matrix (measurements,
 * B/R 0x4d3/0x304) by ln(B/R). */
static const unsigned CCM_DAY_T[5] = {0x1f630266, 0x1f480038, 0x001002a9, 0x1f6c0033, 0x00000262};
static const unsigned CCM_LAMP_T[5] = {0x1f1b0266, 0x1f650080, 0x1fb402e8, 0x1f3e0036, 0x0000028d};
static int ccm_coef(const unsigned *w, int i) { int v = (w[i / 2] >> (i & 1 ? 16 : 0)) & 0x1fff; return v >= 0x1000 ? v - 0x2000 : v; }
static void test_ccm_interp(void)
{
    unsigned o[5];
    CHECK(fabs(ccm_t(0x40c, 0x3f4)) < 1e-9 && fabs(ccm_t(0x4d3, 0x304) - 1) < 1e-9, "anchors t %f %f", ccm_t(0x40c, 0x3f4), ccm_t(0x4d3, 0x304));
    CHECK(ccm_t(0x300, 0x500) == 0 && ccm_t(0x700, 0x200) == 1, "t clamps");
    ccm_interp(CCM_DAY_T, CCM_LAMP_T, 0, o);
    CHECK(!memcmp(o, CCM_DAY_T, sizeof o), "t=0 is the day matrix");
    ccm_interp(CCM_DAY_T, CCM_LAMP_T, 1, o);
    CHECK(!memcmp(o, CCM_LAMP_T, sizeof o), "t=1 is the lamp matrix");
    ccm_interp(CCM_DAY_T, CCM_LAMP_T, 0.5, o);
    for (int i = 0; i < 9; i++) {
        int a = ccm_coef(CCM_DAY_T, i), b = ccm_coef(CCM_LAMP_T, i), c = ccm_coef(o, i);
        CHECK(abs(2 * c - (a + b)) <= 1, "coef %d: %d between %d and %d", i, c, a, b);
    }
    for (int r = 0; r < 3; r++) {
        int sum = ccm_coef(o, 3 * r) + ccm_coef(o, 3 * r + 1) + ccm_coef(o, 3 * r + 2);
        CHECK(abs(sum - 513) <= 2, "row %d sum %d", r, sum);
    }
    CHECK((o[4] >> 16) == 0, "padding half stays 0: %08x", o[4]);
}

/* Day/night from the AE state, like stock ipc (GPIO44 is the reset button, not a light sensor). Measurements:
 * ipc held 1331 lines x ~49x gain (92 % of the maximum exposure) for ~7.5 s at dawn, then went to night.
 * One sample per second: dn_step(s, ae_total, AE_TOTAL_MAX). */
#define TMAX AE_TOTAL_MAX
static unsigned feed(struct dn *s, double total, unsigned n)   /* returns the number of switches */
{
    unsigned sw = 0;
    for (unsigned i = 0; i < n; i++) sw += (unsigned)dn_step(s, total, TMAX);
    return sw;
}
static void to_night(struct dn *s, double ir_total)            /* enter night, pass the hold, IR-lit baseline */
{
    feed(s, TMAX, DN_TO_NIGHT);
    feed(s, ir_total, DN_HOLD + 3);
}

static void test_daynight_enters_night_on_sustained_max_exposure(void)
{
    struct dn s; dn_init(&s);
    CHECK(!s.night, "starts in day");
    double stock = 1331 * (1556.0 / 64) * (0xe8 / 128.0);       /* 44.1x: ipc's dawn state (0x4f, 0xe8 = 92 % of max) */
    CHECK(stock >= DN_NIGHT_FRAC * TMAX, "ipc's switching point (%.0f) is below our threshold", stock);
    CHECK(feed(&s, stock, DN_TO_NIGHT - 1) == 0 && !s.night, "night too early");
    CHECK(dn_step(&s, stock, TMAX) == 1 && s.night, "no night after %u s at max exposure", DN_TO_NIGHT);
    CHECK(DN_TO_NIGHT >= 5 && DN_TO_NIGHT <= 10, "ipc took ~7.5 s");
}

static void test_daynight_dim_day_and_interruptions_stay_day(void)
{
    struct dn s; dn_init(&s);
    CHECK(feed(&s, 0.7 * TMAX, 600) == 0 && !s.night, "dim but not maxed: switched");
    for (int k = 0; k < 50; k++) { feed(&s, TMAX, DN_TO_NIGHT - 1); feed(&s, 0.5 * TMAX, 1); }
    CHECK(!s.night, "an interrupted run switched");
}

static void test_daynight_hold_after_switch(void)
{
    struct dn s; dn_init(&s);
    feed(&s, TMAX, DN_TO_NIGHT);
    CHECK(s.night, "no night");
    CHECK(feed(&s, 1.0, DN_HOLD) == 0 && s.night, "switched back during the hold (AE still converging)");
}

static void test_daynight_back_to_day_needs_much_more_light_than_ir(void)
{
    struct dn s; dn_init(&s);
    to_night(&s, 0.30 * TMAX);                                  /* IR LEDs light the scene: AE total drops */
    CHECK(s.night, "left night on the IR-lit scene");
    CHECK(feed(&s, 0.30 * TMAX / (DN_DAY_RATIO * 0.8), 600) == 0 && s.night, "day on less than the ratio");
    CHECK(feed(&s, 0.30 * TMAX / DN_DAY_RATIO / 1.1, DN_TO_DAY - 1) == 0 && s.night, "day too early");
    CHECK(dn_step(&s, 0.30 * TMAX / DN_DAY_RATIO / 1.1, TMAX) == 1 && !s.night, "no day after %u bright s", DN_TO_DAY);
    CHECK(DN_TO_DAY > DN_TO_NIGHT, "coming back to day should be slower");
}

static void test_daynight_baseline_is_the_darkest_ir_scene(void)
{
    /* entered night at dusk (some light left), then it got darker: the darker IR-only scene is the baseline */
    struct dn s; dn_init(&s);
    to_night(&s, 0.10 * TMAX);
    feed(&s, 0.40 * TMAX, 30);
    CHECK(feed(&s, 0.12 * TMAX, 600) == 0 && s.night, "back at the dusk level counted as daylight");
    CHECK(feed(&s, 0.40 * TMAX / DN_DAY_RATIO / 1.1, DN_TO_DAY) == 1 && !s.night, "no day at ratio x the darkest scene");
}

static void test_daynight_flapping_backs_off(void)
{
    /* a room light 4x the IR level but too dim for day: night -> day -> night ... The ratio doubles per flap. */
    struct dn s; dn_init(&s);
    to_night(&s, 0.30 * TMAX);
    double r0 = s.ratio;
    feed(&s, 0.30 * TMAX / r0 / 1.1, DN_TO_DAY);
    CHECK(!s.night, "no day");
    feed(&s, TMAX, DN_HOLD + DN_TO_NIGHT);                       /* still too dark in day mode: back to night */
    CHECK(s.night && s.ratio >= 2 * r0, "flap did not back off: ratio %.1f", s.ratio);
    feed(&s, 0.30 * TMAX, DN_HOLD + 3);
    CHECK(feed(&s, 0.30 * TMAX / r0 / 1.1, 600) == 0 && s.night, "same light switched again after the back-off");
    CHECK(s.ratio <= DN_RATIO_MAX, "ratio unbounded");
    /* real daylight that holds resets the back-off */
    feed(&s, 0.30 * TMAX / s.ratio / 1.1, DN_TO_DAY);
    CHECK(!s.night, "no day in bright light");
    feed(&s, 0.05 * TMAX, DN_FLAP + 1);
    CHECK(s.ratio == DN_DAY_RATIO, "long day did not reset the ratio (%.1f)", s.ratio);
}

static void test_daynight_garbage_never_switches(void)
{
    struct dn s; dn_init(&s);
    CHECK(feed(&s, -1.0, 100) == 0 && feed(&s, NAN, 100) == 0 && !s.night, "invalid AE totals switched");
    feed(&s, TMAX, DN_TO_NIGHT - 1);
    CHECK(dn_step(&s, -1.0, TMAX) == 0 && dn_step(&s, TMAX, TMAX) == 0 && !s.night, "invalid sample did not reset the run");
    struct dn n; dn_init(&n);
    to_night(&n, 0.30 * TMAX);
    CHECK(feed(&n, -1.0, 600) == 0 && feed(&n, NAN, 600) == 0 && n.night, "invalid AE totals switched night to day");
}

/* ctl.h: the dashboard's control file */
static void test_ctl_parse(void)
{
    struct ctl c;
    ctl_parse("", &c);
    CHECK(c.dn == CTL_AUTO && !c.ir_off && c.mono == -1, "empty file: defaults");
    ctl_parse("DAYNIGHT=night\nIRLED=off\nNIGHTPICTURE=mono\n", &c);
    CHECK(c.dn == CTL_NIGHT && c.ir_off && c.mono == 1, "all set");
    ctl_parse("NIGHTPICTURE=colour\r\nDAYNIGHT=day\r\n", &c);
    CHECK(c.dn == CTL_DAY && !c.ir_off && c.mono == 0, "CRLF, any order");
    ctl_parse("DAYNIGHT=dusk\nIRLED=maybe\nNIGHTPICTURE=sepia\nXDAYNIGHT=night\nDAYNIGHTX=night\n", &c);
    CHECK(c.dn == CTL_AUTO && !c.ir_off && c.mono == -1, "unknown values and keys: defaults");
    ctl_parse("# comment\n\nDAYNIGHT=night", &c);
    CHECK(c.dn == CTL_NIGHT, "no final newline, blank and comment lines");
    ctl_parse("DAYNIGHT=nightnightnightnight\n", &c);
    CHECK(c.dn == CTL_AUTO, "overlong value ignored");
    CHECK(ctl_ircut(0) == 1 && ctl_ircut(1) == 0, "IR-cut filter in by day, out at night");
    ctl_parse("", &c);
    CHECK(ctl_irled(1, &c) == 1 && ctl_irled(0, &c) == 0, "IR LEDs follow night");
    ctl_parse("IRLED=off", &c);
    CHECK(ctl_irled(1, &c) == 0 && ctl_irled(0, &c) == 0, "IR LEDs off stays off at night");
    ctl_parse("WHITELIGHT=on", &c);
    CHECK(c.white_on == 1 && ctl_irled(1, &c) == 0 && ctl_irled(0, &c) == 0,
          "WHITELIGHT=on suppresses IR LEDs at night (mutual exclusion)");
    ctl_parse("WHITELIGHT=off", &c);
    CHECK(c.white_on == 0 && ctl_irled(1, &c) == 1, "WHITELIGHT=off lets IR LEDs run at night");
    ctl_parse("WHITELIGHT=bogus", &c);
    CHECK(c.white_on == 0, "WHITELIGHT unknown value defaults to off");
    ctl_parse("", &c);
    CHECK(ctl_mono(&c, 1) == 1 && ctl_mono(&c, 0) == 0, "no setting: the flag decides");
    ctl_parse("NIGHTPICTURE=colour", &c);
    CHECK(ctl_mono(&c, 1) == 0, "colour overrides the flag");
    CHECK(!strcmp(ctl_dn_name(CTL_AUTO), "auto") && !strcmp(ctl_dn_name(CTL_NIGHT), "night"), "names");

    /* orientation, anti-flicker, day/night sensitivity */
    ctl_parse("", &c);
    CHECK(ctl_orient_reg(&c, 1) == 0x66 && ctl_orient_reg(&c, 0) == 0x00, "orient unset follows F_FLIP");
    CHECK(ctl_flicker_period(&c, AE_FLICKER_60, AE_FLICKER_60, AE_FLICKER_50) == AE_FLICKER_60, "flicker unset follows flag");
    CHECK(ctl_dn_night_frac(&c) == 0.85 && ctl_dn_day_ratio(&c) == 4.0, "dnsens default normal");
    ctl_parse("ORIENTATION=180\nFLICKER=50hz\nDNSENS=early\n", &c);
    CHECK(ctl_orient_reg(&c, 1) == 0x00 && !strcmp(ctl_orient_name(&c, 1), "180"), "orient 180 -> 0x00");
    CHECK(ctl_flicker_period(&c, AE_FLICKER_60, AE_FLICKER_60, AE_FLICKER_50) == AE_FLICKER_50
          && !strcmp(ctl_flicker_name(&c, 1, 0), "50hz"), "flicker 50hz overrides 60hz flag");
    CHECK(ctl_dn_night_frac(&c) == 0.70 && ctl_dn_day_ratio(&c) == 6.0
          && !strcmp(ctl_dnsens_name(&c), "early"), "dnsens early -> 70 pct / 6.0");
    ctl_parse("ORIENTATION=mirror\nFLICKER=off\nDNSENS=late\n", &c);
    CHECK(ctl_orient_reg(&c, 1) == 0x60 && !strcmp(ctl_orient_name(&c, 1), "mirror"), "orient mirror -> 0x60");
    CHECK(ctl_flicker_period(&c, AE_FLICKER_60, AE_FLICKER_60, AE_FLICKER_50) == 0.0
          && !strcmp(ctl_flicker_name(&c, 1, 0), "off"), "flicker off -> 0");
    CHECK(ctl_dn_night_frac(&c) == 0.95 && ctl_dn_day_ratio(&c) == 2.5
          && !strcmp(ctl_dnsens_name(&c), "late"), "dnsens late -> 95 pct / 2.5");
    ctl_parse("ORIENTATION=flip\n", &c);
    CHECK(ctl_orient_reg(&c, 1) == 0x06 && !strcmp(ctl_orient_name(&c, 1), "flip"), "orient flip -> 0x06");

    /* Verify early (70 pct) switches at 75 pct AE while normal (85 pct) stays day */
    struct dn de, dn_norm;
    dn_init(&de); dn_set_params(&de, 0.70, 6.0);
    dn_init(&dn_norm);
    CHECK(feed(&de, 0.75 * TMAX, DN_TO_NIGHT) == 1 && de.night, "dnsens early switches to night at 75 pct AE");
    CHECK(feed(&dn_norm, 0.75 * TMAX, DN_TO_NIGHT) == 0 && !dn_norm.night, "dnsens normal stays day at 75 pct AE");
}

static void test_smartir_colour(void)
{
    static uint32_t planes[4 * SMARTIR_PLANE_WORDS];
    struct smartir_stat st;

    /* 1. Pure IR-only scene: R = Gr = Gb = B across all 256 blocks -> avr=512, avb=512, stage=0, val=1024 */
    memset(planes, 0, sizeof planes);
    for (unsigned i = 0; i < SMARTIR_BLOCKS; i++) {
        unsigned o = 4u * i;
        for (unsigned p = 0; p < 4; p++) {
            planes[p * SMARTIR_PLANE_WORDS + o]     = 400u * 100u;
            planes[p * SMARTIR_PLANE_WORDS + o + 1] = 100u;
        }
    }
    smartir_compute(planes, SMARTIR_CFA_ROW2, &st);
    CHECK(st.nonzero == 256 && st.avr == 512 && st.avb == 512 && st.stage == 0 && st.val == 1024,
          "smartir flat IR scene -> avr=512 avb=512 stage=0 val=1024");

    /* 2. Daylight scene (raw G brighter than R and B on Bayer sensor, plus colour variation across blocks):
     * row 2 = {R=3, Gr=2, Gb=1, B=0}. Expect val well below 1024 and nonzero == 256. */
    memset(planes, 0, sizeof planes);
    for (unsigned i = 0; i < SMARTIR_BLOCKS; i++) {
        unsigned o = 4u * i;
        uint32_t g = 600u, r = (i < 128 ? 300u : 420u), b = (i < 128 ? 240u : 360u);
        planes[3 * SMARTIR_PLANE_WORDS + o] = r * 100u; planes[3 * SMARTIR_PLANE_WORDS + o + 1] = 100u;
        planes[2 * SMARTIR_PLANE_WORDS + o] = g * 100u; planes[2 * SMARTIR_PLANE_WORDS + o + 1] = 100u;
        planes[1 * SMARTIR_PLANE_WORDS + o] = g * 100u; planes[1 * SMARTIR_PLANE_WORDS + o + 1] = 100u;
        planes[0 * SMARTIR_PLANE_WORDS + o] = b * 100u; planes[0 * SMARTIR_PLANE_WORDS + o + 1] = 100u;
    }
    smartir_compute(planes, SMARTIR_CFA_ROW2, &st);
    CHECK(st.nonzero == 256 && st.avr == 307 && st.avb == 255 && st.stage > 0 && st.val < 600,
          "smartir daylight scene pulls val well below 1024 with positive stage term");

    /* 3. Zero-count blocks never divide by zero */
    memset(planes, 0, sizeof planes);
    smartir_compute(planes, SMARTIR_CFA_ROW2, &st);
    CHECK(st.nonzero == 0 && st.val == 0 && st.avr == 0 && st.avb == 0 && st.stage == 0,
          "smartir zero-count planes safe");
}

int main(void)
{
    test_smartir_colour();
    test_ctl_parse();
    test_daynight_enters_night_on_sustained_max_exposure();
    test_daynight_dim_day_and_interruptions_stay_day();
    test_daynight_hold_after_switch();
    test_daynight_back_to_day_needs_much_more_light_than_ir();
    test_daynight_baseline_is_the_darkest_ir_scene();
    test_daynight_flapping_backs_off();
    test_daynight_garbage_never_switches();
    test_ccm_interp();
    test_gain_table_select();
    test_sc3336p_gain_ladder_monotonic_across_2x();
    test_antiflicker_quantises_exposure();
    test_awb_grey_blocks();
    test_cgrid_means();
    test_awb();
    test_init_matches_replay_sensor_init();
    test_from_total_prefers_exposure_before_gain();
    test_from_total_clamps_to_limits();
    test_total_is_monotonic_over_the_ladder();
    test_deadband_leaves_sensor_alone();
    test_zero_mean_does_not_crash_and_raises_exposure();
    test_closed_loop_scenes();
    test_settles_close_to_target();
    test_grid_mean();
    printf(fails ? "AE-TEST FAIL (%d)\n" : "AE-TEST OK\n", fails);
    return fails != 0;
}
