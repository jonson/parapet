/* Dashboard control of the replay (firmware v6+, picture controls v18+): pure parsing and decisions, host-tested by test_ae.c.
 *
 * The control file (/tmp/parapet/replay.ctl; REPLAY_CTL overrides) is written whole by parapet-webd (temp file +
 * rename) and re-read by the replay once a second when it changes. Lines KEY=value, anything else ignored:
 *   DAYNIGHT=auto|day|night          auto: the AE decides (AUTONIGHT flag; without it the camera stays in day)
 *   IRLED=auto|off                   off: the IR LEDs stay dark at night (the IR-cut filter still opens)
 *   NIGHTPICTURE=colour|mono         overrides the NIGHTMONO flag
 *   ORIENTATION=normal|180|mirror|flip  SC3336P 0x3221 register (normal=0x66 upright on this PCB, 180=0x00, mirror=0x60, flip=0x06)
 *   FLICKER=60hz|50hz|off            anti-flicker mains frequency (overrides FLICK60/FLICK50 flags)
 *   DNSENS=early|normal|late         day/night auto switch sensitivity (70%/85%/95% AE threshold)
 *   WHITELIGHT=off|on                front white spotlight (GPIO27 active-low, driven by webd-hook); keeps IR LEDs off while on
 * A missing file, key or unknown value means the default: auto, auto, the flags. */
#ifndef PARAPET_CTL_H
#define PARAPET_CTL_H
#include <string.h>

enum { CTL_AUTO, CTL_DAY, CTL_NIGHT };
enum { CTL_ORI_FLAG = -1, CTL_ORI_NORMAL = 0, CTL_ORI_180 = 1, CTL_ORI_MIRROR = 2, CTL_ORI_FLIP = 3 };
enum { CTL_FLICK_FLAG = -1, CTL_FLICK_OFF = 0, CTL_FLICK_60 = 1, CTL_FLICK_50 = 2 };
enum { CTL_DNSENS_NORMAL = 0, CTL_DNSENS_EARLY = 1, CTL_DNSENS_LATE = 2 };

struct ctl { int dn, ir_off, white_on, mono, orient, flicker, dnsens; };

static void ctl_default(struct ctl *c)
{
    c->dn = CTL_AUTO; c->ir_off = 0; c->white_on = 0; c->mono = -1;
    c->orient = CTL_ORI_FLAG; c->flicker = CTL_FLICK_FLAG; c->dnsens = CTL_DNSENS_NORMAL;
}

/* value of KEY= on its own line of buf (NUL-terminated), copied into v; 0 if absent */
static int ctl_get(const char *buf, const char *key, char *v, size_t cap)
{
    size_t kl = strlen(key);
    for (const char *p = buf; p && *p; p = strchr(p, '\n'), p = p ? p + 1 : p) {
        if (strncmp(p, key, kl) || p[kl] != '=') continue;
        const char *s = p + kl + 1; size_t n = strcspn(s, "\r\n");
        if (n >= cap) return 0;
        memcpy(v, s, n); v[n] = 0;
        return 1;
    }
    return 0;
}

static void ctl_parse(const char *buf, struct ctl *c)
{
    char v[16];
    ctl_default(c);
    if (ctl_get(buf, "DAYNIGHT", v, sizeof v))
        c->dn = !strcmp(v, "day") ? CTL_DAY : !strcmp(v, "night") ? CTL_NIGHT : CTL_AUTO;
    if (ctl_get(buf, "IRLED", v, sizeof v)) c->ir_off = !strcmp(v, "off");
    if (ctl_get(buf, "WHITELIGHT", v, sizeof v)) c->white_on = !strcmp(v, "on");
    if (ctl_get(buf, "NIGHTPICTURE", v, sizeof v)) c->mono = !strcmp(v, "mono") ? 1 : !strcmp(v, "colour") ? 0 : -1;
    if (ctl_get(buf, "ORIENTATION", v, sizeof v)) {
        if (!strcmp(v, "normal")) c->orient = CTL_ORI_NORMAL;
        else if (!strcmp(v, "180")) c->orient = CTL_ORI_180;
        else if (!strcmp(v, "mirror")) c->orient = CTL_ORI_MIRROR;
        else if (!strcmp(v, "flip")) c->orient = CTL_ORI_FLIP;
    }
    if (ctl_get(buf, "FLICKER", v, sizeof v)) {
        if (!strcmp(v, "60hz")) c->flicker = CTL_FLICK_60;
        else if (!strcmp(v, "50hz")) c->flicker = CTL_FLICK_50;
        else if (!strcmp(v, "off")) c->flicker = CTL_FLICK_OFF;
    }
    if (ctl_get(buf, "DNSENS", v, sizeof v)) {
        if (!strcmp(v, "early")) c->dnsens = CTL_DNSENS_EARLY;
        else if (!strcmp(v, "late")) c->dnsens = CTL_DNSENS_LATE;
        else c->dnsens = CTL_DNSENS_NORMAL;
    }
}

/* GPIO levels for a day/night state: IR-cut GPIO4 (1 = filter in, day), IR LEDs GPIO39 (1 = on, mutually exclusive with white spotlight) */
static int ctl_ircut(int night) { return !night; }
static int ctl_irled(int night, const struct ctl *c) { return night && !c->ir_off && !c->white_on; }
static int ctl_mono(const struct ctl *c, int flag) { return c->mono >= 0 ? c->mono : flag; }
static const char *ctl_dn_name(int dn) { return dn == CTL_DAY ? "day" : dn == CTL_NIGHT ? "night" : "auto"; }

/* SC3336P register 0x3221: bits[2:1]=0x06 H-mirror, bits[6:5]=0x60 V-flip.
 * PCB mounts the sensor 180 deg inverted, so upright ("normal") is 0x66. */
static unsigned ctl_orient_reg(const struct ctl *c, int flag_flip)
{
    switch (c->orient) {
    case CTL_ORI_NORMAL: return 0x66u;
    case CTL_ORI_180:    return 0x00u;
    case CTL_ORI_MIRROR: return 0x60u;
    case CTL_ORI_FLIP:   return 0x06u;
    default:             return flag_flip ? 0x66u : 0x00u;
    }
}

static const char *ctl_orient_name(const struct ctl *c, int flag_flip)
{
    switch (c->orient) {
    case CTL_ORI_NORMAL: return "normal";
    case CTL_ORI_180:    return "180";
    case CTL_ORI_MIRROR: return "mirror";
    case CTL_ORI_FLIP:   return "flip";
    default:             return flag_flip ? "normal" : "180";
    }
}

static double ctl_flicker_period(const struct ctl *c, double flag_period, double p60, double p50)
{
    switch (c->flicker) {
    case CTL_FLICK_60:  return p60;
    case CTL_FLICK_50:  return p50;
    case CTL_FLICK_OFF: return 0.0;
    default:            return flag_period;
    }
}

static const char *ctl_flicker_name(const struct ctl *c, int flag_60, int flag_50)
{
    switch (c->flicker) {
    case CTL_FLICK_60:  return "60hz";
    case CTL_FLICK_50:  return "50hz";
    case CTL_FLICK_OFF: return "off";
    default:            return flag_60 ? "60hz" : flag_50 ? "50hz" : "off";
    }
}

static double ctl_dn_night_frac(const struct ctl *c)
{
    return c->dnsens == CTL_DNSENS_EARLY ? 0.70 : c->dnsens == CTL_DNSENS_LATE ? 0.95 : 0.85;
}

static double ctl_dn_day_ratio(const struct ctl *c)
{
    return c->dnsens == CTL_DNSENS_EARLY ? 6.0 : c->dnsens == CTL_DNSENS_LATE ? 2.5 : 4.0;
}

static const char *ctl_dnsens_name(const struct ctl *c)
{
    return c->dnsens == CTL_DNSENS_EARLY ? "early" : c->dnsens == CTL_DNSENS_LATE ? "late" : "normal";
}
#endif
