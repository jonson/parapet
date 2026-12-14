#!/usr/bin/env python3
"""Host tests for parapet-osd in test mode (-T: no devices; each update writes chN.pgm and chN.cfg).

  tests/unit/test_osd.py [WRAPPER...] BINARY     (BINARY native, or `qemu-arm-static firmware/out/parapet-osd`)

Checks the rendered bitmap pixel for pixel against firmware/common/osd_font.h (scaled glyphs = index 1, an outline of index 2
around them, the rest transparent), placement in each corner on both channels, the double-buffer swap, a timezone
change picked up live, name-only text, truncation, SIGTERM turning the layers off, and bad arguments.
"""
import os, re, signal, subprocess, sys, tempfile, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
BIN = sys.argv[1:]
if not BIN:
    sys.exit(__doc__)
FAIL = []


def ok(cond, msg):
    print(('ok   ' if cond else 'FAIL ') + msg)
    if not cond:
        FAIL.append(msg)


src = (HERE.parents[1] / 'firmware/common/osd_font.h').read_text()
FW, FH = int(re.search(r'OSD_FONT_W (\d+)', src)[1]), int(re.search(r'OSD_FONT_H (\d+)', src)[1])
GLYPH = [[int(v, 16) for v in m.split(', ')] for m in re.findall(r'\{(0x[^}]*)\}', src)]
assert len(GLYPH) == 95
SCALE, MARGIN, DIMS = (2, 1), (24, 8), ((2304, 1296), (640, 360))
FAKE = 1797000000   # 2026-12-11 14:40:00 UTC
EST = 'EST5EDT,M3.2.0,M11.1.0'


def read_pgm(p):
    d = p.read_bytes()
    m = re.match(rb'P5\n(\d+) (\d+)\n255\n', d)
    w, h = int(m[1]), int(m[2])
    px = d[m.end():]
    return w, h, [px[y * w:(y + 1) * w] for y in range(h)]


def cfg(p):
    return {k: int(v) for k, v in re.findall(r'(\w+)=(-?\d+)', p.read_text())}


def status(p):
    return dict(l.split('=', 1) for l in p.read_text().splitlines() if '=' in l)


def expected(text, ch):
    """palette-index rows the way parapet-osd draws them"""
    s = SCALE[ch]
    pad, n = 2 * s, len(text)
    bw = (48 * FW * s + 4 * s + 31) & ~31
    bh = (FH * s + 4 * s + 3) & ~3
    w = min((n * FW * s + 2 * pad + 31) & ~31, bw)
    img = [[0] * w for _ in range(bh)]
    for i, c in enumerate(text):
        g = GLYPH[ord(c) - 32]
        for gy in range(FH):
            for gx in range(FW):
                if g[gy] >> (FW - 1 - gx) & 1:
                    for dy in range(s):
                        for dx in range(s):
                            img[pad + gy * s + dy][pad + (i * FW + gx) * s + dx] = 1
    out = [row[:] for row in img]
    for y in range(bh):
        for x in range(w):
            if img[y][x] == 0 and any(0 <= y + dy < bh and 0 <= x + dx < w and img[y + dy][x + dx] == 1
                                      for dy in range(-s, s + 1) for dx in range(-s, s + 1)):
                out[y][x] = 2
    return w, bh, out


def matches(pgm, text, ch):
    w, h, rows = read_pgm(pgm)
    ew, eh, exp = expected(text, ch)
    if (w, h) != (ew, eh):
        return f'size {w}x{h} != {ew}x{eh}'
    bad = sum(rows[y][x] != exp[y][x] * 80 for y in range(h) for x in range(w))
    return 'match' if bad == 0 else f'{bad} pixels differ'


def shown_time(fmt, tz, t):
    old = os.environ.get('TZ')
    os.environ['TZ'] = tz
    time.tzset()
    s = time.strftime(fmt, time.localtime(t))
    if old is None:
        del os.environ['TZ']
    else:
        os.environ['TZ'] = old
    time.tzset()
    return s


def start(T, *args, fake=FAKE):
    for f in T.glob('ch*'):
        f.unlink()
    env = dict(os.environ, OSD_FAKE_TIME=str(fake))
    p = subprocess.Popen(BIN + ['-z', str(T / 'TZ'), '-s', str(T / 'status'), '-T', str(T)] + list(args), env=env,
                         stderr=subprocess.PIPE, text=True)
    t0 = time.time()
    while time.time() - t0 < 10 and not ((T / 'status').exists() and status(T / 'status').get('STATE') == 'on'):
        time.sleep(0.05)
    return p, t0


def stop(p):
    p.send_signal(signal.SIGTERM)
    try:
        return p.wait(5), p.stderr.read()
    except subprocess.TimeoutExpired:
        p.kill()
        return None, ''


T = Path(tempfile.mkdtemp(prefix='parapet-osd-test.'))
try:
    (T / 'TZ').write_text(EST + '\n')

    # --- default: time + name, ch0 only, top left
    p, t0 = start(T, '-n', 'parapet-abcd')
    st = status(T / 'status')
    want = [shown_time('%Y-%m-%d %H:%M:%S', EST, FAKE + d) + '  parapet-abcd' for d in range(0, 4)]
    ok(st.get('STATE') == 'on' and st.get('CHANNELS') == 'ch0' and st.get('TEXT') in want,
       f'status: on, ch0, local time and name ({st.get("TEXT")!r})')
    ok(st.get('TEXT', '').startswith('2026-12-11 09:40:'), 'the time is local (EST5EDT): 09:40 for 14:40 UTC')
    ok((T / 'ch0.pgm').exists() and not (T / 'ch1.pgm').exists(), 'ch0 only: no ch1 layer')
    c0 = cfg(T / 'ch0.cfg')
    ok(c0['enable'] == 1 and c0['x'] == 24 and c0['y'] == 24 and c0['w'] % 32 == 0 and c0['stride'] == 896 // 4,
       f'ch0 layer: on, top left at (24, 24), width a multiple of 32, stride {c0["stride"]}')
    txt = status(T / 'status')['TEXT']
    r = matches(T / 'ch0.pgm', txt, 0)
    ok(r == 'match', f'ch0 bitmap = the font at 2x with a 2-pixel outline ({r})')
    time.sleep(2.2)
    st2 = status(T / 'status')
    ok(int(st2['UPDATES']) >= 2 and st2['TEXT'] != st['TEXT'], f'a new text every second ({st2["UPDATES"]} updates in 2.2 s)')
    seen = set()
    for _ in range(3):
        seen.add(cfg(T / 'ch0.cfg')['buf'])
        time.sleep(1.05)
    ok(seen == {0, 1}, f'each update draws into the idle buffer and switches the layer to it ({sorted(seen)})')
    (T / 'TZ').write_text('UTC0\n')
    time.sleep(1.5)
    ok(status(T / 'status')['TEXT'].startswith('2026-12-11 14:40:'), 'a new /etc/TZ applies at the next update')
    (T / 'TZ').write_text(EST + '\n')
    rc, err = stop(p)
    c0 = cfg(T / 'ch0.cfg')
    ok(rc == 0 and c0['enable'] == 0 and status(T / 'status')['STATE'] == 'off' and 'parapet-osd: off' in err,
       'SIGTERM: the layer is turned off, status off, exit 0')

    # --- both channels, bottom right, US format
    fmt_us = '%m/%d/%Y %I:%M:%S %p'
    p, _ = start(T, '-f', fmt_us, '-n', 'garage', '-c', '01', '-p', 'br')
    st = status(T / 'status')
    c0, c1 = cfg(T / 'ch0.cfg'), cfg(T / 'ch1.cfg')
    ok(st['CHANNELS'] == 'ch0,ch1' and st['TEXT'].startswith('12/11/2026 09:40:') and st['TEXT'].endswith(' AM  garage'),
       f'US format, both channels ({st["TEXT"]!r})')
    ok(c0['x'] == (2304 - 24 - c0['w']) & ~15 and c0['y'] == (1296 - 24 - c0['h']) & ~3
       and c0['x'] + c0['w'] <= 2304 and c0['y'] + c0['h'] <= 1296, f'ch0 bottom right ({c0["x"]}, {c0["y"]})')
    ok(c1['x'] == (640 - 8 - c1['w']) & ~15 and c1['y'] == (360 - 8 - c1['h']) & ~3 and c1['h'] == 24
       and c1['x'] + c1['w'] <= 640, f'ch1 bottom right in its own 640x360 pixels ({c1["x"]}, {c1["y"]}, {c1["w"]}x{c1["h"]})')
    ok(c0['layer'] == 1 and c1['layer'] == 2, 'a layer index per channel (ch0 1, ch1 2): the indices are shared between channels')
    txt = status(T / 'status')['TEXT']
    r1 = matches(T / 'ch1.pgm', txt, 1)
    ok(r1 == 'match', f'ch1 bitmap = the font at 1x, 1-pixel outline ({r1})')
    stop(p)
    for corner, ex in (('tr', lambda c: c['x'] == (2304 - 24 - c['w']) & ~15 and c['y'] == 24),
                       ('bl', lambda c: c['x'] == 24 and c['y'] == (1296 - 24 - c['h']) & ~3)):
        p, _ = start(T, '-p', corner)
        c0 = cfg(T / 'ch0.cfg')
        ok(ex(c0), f'{corner}: ({c0["x"]}, {c0["y"]})')
        stop(p)

    # --- name only, truncation, unprintable characters
    p, _ = start(T, '-f', '', '-n', 'front-door')
    ok(status(T / 'status')['TEXT'] == 'front-door' and matches(T / 'ch0.pgm', 'front-door', 0) == 'match',
       'name only (-f ""): just the name')
    stop(p)
    p, _ = start(T, '-f', '', '-n', 'x' * 60 + '\x01')
    t = status(T / 'status')['TEXT']
    c0 = cfg(T / 'ch0.cfg')
    ok(t == 'x' * 48 and c0['x'] + c0['w'] <= 2304, f'at most 48 characters ({len(t)}), still inside the frame')
    stop(p)
    p, _ = start(T, '-f', 'T%H', '-n', 'cam\tone')
    ok(status(T / 'status')['TEXT'] == 'T09  cam?one', f'unprintable characters shown as ? ({status(T / "status")["TEXT"]!r})')
    stop(p)

    # --- refused arguments
    for args, why in ((['-p', 'xx'], 'bad corner'), (['-c', '1'], 'bad channels'), (['-f', ''], 'nothing to show'),
                      (['-q', 'x'], 'unknown option'), (['-n'], 'missing value')):
        r = subprocess.run(BIN + ['-T', str(T), '-s', str(T / 's2')] + args, capture_output=True, timeout=10)
        ok(r.returncode == 2, f'refused: {why}')
finally:
    subprocess.run(['pkill', '-f', str(T)])
    subprocess.run(['rm', '-rf', str(T)])
print('OSD-TEST OK' if not FAIL else f'{len(FAIL)} failure(s)')
sys.exit(1 if FAIL else 0)
