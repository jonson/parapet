#!/usr/bin/env python3
"""Host test of parapet-mdns: announcements, legacy-unicast answers, goodbye.

  tests/unit/test_mdns.py [WRAPPER...] BINARY    (native, or qemu-arm-static firmware/out/parapet-mdns). Prints MDNS-TEST OK.

Runs on 127.0.0.1 with a fixed address (-a), a test port (-p) and multicast output redirected to a local UDP port
(-g/-G), so no multicast routing is needed. DNS packets are built and parsed here (no dnspython).
"""
import signal, socket, struct, subprocess, sys, tempfile, time
from pathlib import Path

BIN = sys.argv[1:]
fails = []


def ok(cond, msg):
    print(('ok   ' if cond else 'FAIL ') + msg)
    if not cond:
        fails.append(msg)


def free_port(kind=socket.SOCK_DGRAM):
    s = socket.socket(socket.AF_INET, kind); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); return p


def enc(name):
    return b''.join(bytes([len(l)]) + l.encode() for l in name.split('.') if l) + b'\0'


def dec(p, o):
    out, jumped, end = [], False, None
    for _ in range(64):
        l = p[o]
        if l & 0xc0 == 0xc0:
            if not jumped:
                end = o + 2
            o, jumped = ((l & 0x3f) << 8) | p[o + 1], True
            continue
        o += 1
        if not l:
            break
        out.append(p[o:o + l].decode()); o += l
    return '.'.join(out), (end if jumped else o)


def parse(p):
    qid, fl, qd, an, ns, ar = struct.unpack('>6H', p[:12]); o = 12; qs, rrs = [], []
    for _ in range(qd):
        n, o = dec(p, o); qs.append((n,) + struct.unpack('>HH', p[o:o + 4])); o += 4
    for i in range(an + ns + ar):
        n, o = dec(p, o); t, c, ttl, rl = struct.unpack('>HHIH', p[o:o + 10]); o += 10; rd = p[o:o + rl]
        if t == 12:
            v = dec(p, o)[0]
        elif t == 33:
            v = struct.unpack('>HHH', rd[:6]) + (dec(p, o + 6)[0],)
        elif t == 1:
            v = socket.inet_ntoa(rd)
        elif t == 16:
            v, k = [], 0
            while k < len(rd):
                v.append(rd[k + 1:k + 1 + rd[k]].decode()); k += 1 + rd[k]
        else:
            v = rd
        rrs.append({'name': n, 'type': t, 'class': c, 'ttl': ttl, 'v': v, 'sec': 'an' if i < an else 'ar'})
        o += rl
    return {'id': qid, 'flags': fl, 'q': qs, 'rr': rrs}


def query(name, qtype, qid=0x1234, qclass=1):
    return struct.pack('>6H', qid, 0, 1, 0, 0, 0) + enc(name) + struct.pack('>HH', qtype, qclass)


T = Path(tempfile.mkdtemp(prefix='parapet-test-mdns.'))
procs = []
try:
    port, gport = free_port(), free_port()
    grp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); grp.bind(('127.0.0.1', gport)); grp.settimeout(3)
    args = BIN + ['-n', 'Porch-Cam', '-a', '127.0.0.1', '-p', str(port), '-g', '127.0.0.1',
                  '-G', str(gport)]
    log = open(T / 'log', 'w+')
    p = subprocess.Popen(args, stderr=log); procs.append(p)

    # --- usage errors
    for bad in (['-n', 'bad_name', '-a', '127.0.0.1'], ['-n', '-x', '-a', '127.0.0.1'], ['-a', '127.0.0.1'],
                ['-n', 'cam', '-a', '127.0.0.1', '-P', str(T / 'peers')], ['-n', 'cam'], ['-n', 'cam', '-a', 'nope']):
        ok(subprocess.run(BIN + bad, capture_output=True, timeout=10).returncode == 2, f'usage refused: {bad}')

    # --- two announcements on start, without a browse query
    got = []
    t0 = time.monotonic()
    while time.monotonic() - t0 < 4 and len(got) < 3:
        try:
            got.append(parse(grp.recv(2000)))
        except socket.timeout:
            break
    anns = [g for g in got if g['flags'] & 0x8000]
    qs = [g for g in got if not g['flags'] & 0x8000]
    ok(not qs, 'no outbound browse queries')
    ok(len(anns) == 2, f'two announcements ({len(anns)})')
    a = anns[0] if anns else {'rr': []}
    names = {(r['name'], r['type']) for r in a['rr']}
    ok(('porch-cam.local', 1) in names and any(r['type'] == 1 and r['v'] == '127.0.0.1' and r['ttl'] == 120
                                               and r['class'] == 0x8001 for r in a['rr']),
       'announcement: porch-cam.local A 127.0.0.1, TTL 120, cache-flush (name lower-cased)')
    for svc, port_, t in (('_http._tcp.local', 80, ['path=/']), ('_rtsp._tcp.local', 554, ['path=/ch0'])):
        inst = 'Porch-Cam.' + svc
        ok(any(r['name'] == svc and r['type'] == 12 and r['v'] == inst for r in a['rr'])
           and any(r['name'] == inst and r['type'] == 33 and r['v'] == (0, 0, port_, 'porch-cam.local') for r in a['rr'])
           and any(r['name'] == inst and r['type'] == 16 and r['v'] == t for r in a['rr'])
           and any(r['name'] == '_services._dns-sd._udp.local' and r['v'] == svc for r in a['rr']),
           f'announcement: {svc} PTR/SRV({port_})/TXT{t} + service enumeration')
    ok(all('_parapet-cam' not in str(g['rr']) and 'ver=' not in str(g['rr']) for g in anns),
       'announcements omit camera discovery and firmware version')

    # --- legacy unicast queries (source port != 5353): answered to us, ID + question echoed, TTL 10
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(2)

    def ask(name, qtype, qclass=1):
        c.sendto(query(name, qtype, qclass=qclass), ('127.0.0.1', port))
        try:
            return parse(c.recv(2000))
        except socket.timeout:
            return None

    r = ask('PORCH-CAM.local', 1)
    ok(r and r['id'] == 0x1234 and r['flags'] == 0x8400 and r['q'] == [('PORCH-CAM.local', 1, 1)]
       and [(x['name'], x['type'], x['v'], x['ttl'], x['class']) for x in r['rr']] == [('porch-cam.local', 1, '127.0.0.1', 10, 1)],
       'A query (any case): one answer, TTL 10, no cache-flush, question echoed')
    r = ask('_rtsp._tcp.local', 12)
    ok(r and [x['v'] for x in r['rr'] if x['sec'] == 'an'] == ['Porch-Cam._rtsp._tcp.local']
       and {x['type'] for x in r['rr'] if x['sec'] == 'ar'} == {33, 16, 1}, 'PTR browse: instance + SRV/TXT/A additionals')
    r = ask('_services._dns-sd._udp.local', 12)
    ok(r and sorted(x['v'] for x in r['rr']) == ['_http._tcp.local', '_rtsp._tcp.local'],
       'service enumeration')
    r = ask('Porch-Cam._http._tcp.local', 255)
    ok(r and {x['type'] for x in r['rr']} == {33, 16, 1} and any(x['v'] == ['path=/'] for x in r['rr']),
       'ANY on the instance: SRV + TXT (path) + A')
    for name, t in (('_parapet-cam._tcp.local', 12), ('other-cam.local', 1), ('porch-cam.local', 28), ('_ipp._tcp.local', 12), ('porch-cam.local', 1)):
        cls = 3 if t == 1 and name == 'porch-cam.local' else 1
        ok(ask(name, t, cls) is None, f'no answer: {name} type {t} class {cls}')
    c.sendto(b'\x00' * 5, ('127.0.0.1', port)); c.sendto(b'\x12\x34\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c', ('127.0.0.1', port))
    ok(ask('porch-cam.local', 1) is not None, 'junk and a self-pointing name ignored; still answering')

    # --- goodbye on SIGTERM: every record again with TTL 0
    grp.settimeout(0.2)
    try:
        while True:
            grp.recv(2000)
    except socket.timeout:
        pass
    grp.settimeout(3)
    p.send_signal(signal.SIGTERM)
    ok(p.wait(5) == 0, 'exits 0 on SIGTERM')
    bye = None
    try:
        for _ in range(4):
            g = parse(grp.recv(2000))
            if g['flags'] & 0x8000:
                bye = g
    except socket.timeout:
        pass
    ok(bye and bye['rr'] and all(x['ttl'] == 0 for x in bye['rr']), 'goodbye: all records with TTL 0')
    log.seek(0); lg = log.read()
    ok('porch-cam.local' in lg and 'goodbye' in lg, 'log lines')
finally:
    for p in procs:
        if p.poll() is None:
            p.kill()
    subprocess.run(['rm', '-rf', str(T)])
if fails:
    print(f'{len(fails)} failure(s)'); sys.exit(1)
print('MDNS-TEST OK')
