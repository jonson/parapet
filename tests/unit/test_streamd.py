#!/usr/bin/env python3
"""Host test of parapet-streamd: RTSP /ch0 + /ch1 with Digest auth,
fan-out, independent SDP/GOP/slow-client isolation, raw feed, restarts, and the dashboard's live view.

  tests/unit/test_streamd.py [WRAPPER...] BINARY     (BINARY native, or `qemu-arm-static firmware/out/parapet-streamd`)

The server plays synthetic H.264 files (ch0: 2304x1296, ch1: 640x360; 15 fps, GOP 30, no B-frames like the
camera) through its -f / -F test sources. Clients: hand-written RTSP over a socket and real ffmpeg.
Test values only.
"""
import base64, hashlib, os, re, signal, socket, struct, subprocess, sys, tempfile, time, urllib.parse
from pathlib import Path

BIN = sys.argv[1:]
if not BIN:
    sys.exit(__doc__)
T = Path(tempfile.mkdtemp(prefix='parapet-test-streamd.'))
FAIL = []


def ok(cond, msg):
    print(('ok   ' if cond else 'FAIL ') + msg)
    if not cond:
        FAIL.append(msg)


def free_port():
    s = socket.socket(); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); return p


def md5(s):
    return hashlib.md5(s.encode()).hexdigest()


def profile(pw, user="viewer"):
    return (f'SHADOW=$6$x$y\nRTSP_USER={user}\nRTSP_REALM=parapet\n'
            f'RTSP_HA1={md5(user + ":parapet:" + pw)}\nRTSP_PASS={pw}\n')


def write_auth(pw):
    f = T / 'password'
    f.write_text(profile(pw))
    t = time.time() + (1 if f.exists() else 0)
    os.utime(f, (t, t))


class Rtsp:
    """A minimal RTSP client that checks what it gets."""
    def __init__(self, port, path='/ch0', src='127.0.0.1'):
        self.s = socket.socket(); self.s.settimeout(10); self.s.bind((src, 0))
        self.s.connect(('127.0.0.1', port)); self.cseq = 0; self.buf = b''; self.auth = None
        self.url = f'rtsp://127.0.0.1:{port}{path}'

    def recv_more(self):
        b = self.s.recv(65536)
        if not b:
            raise EOFError
        self.buf += b

    def response(self):
        while True:
            while self.buf[:1] == b'$':   # interleaved data before the response
                if len(self.buf) < 4:
                    self.recv_more(); continue
                n = struct.unpack('>H', self.buf[2:4])[0]
                if len(self.buf) < 4 + n:
                    self.recv_more(); continue
                self.buf = self.buf[4 + n:]
            i = self.buf.find(b'\r\n\r\n')
            if i >= 0 and self.buf[:1] != b'$':
                head = self.buf[:i].decode(); rest = self.buf[i + 4:]
                m = re.search(r'(?im)^content-length: *(\d+)', head)
                n = int(m[1]) if m else 0
                while len(rest) < n:
                    rest += self.s.recv(65536)
                self.buf = rest[n:]
                h = {}
                for line in head.split('\r\n')[1:]:
                    k, _, v = line.partition(':'); h[k.strip().lower()] = v.strip()
                return int(head.split()[1]), h, rest[:n].decode()
            self.recv_more()

    def req(self, method, url=None, headers=None, user='viewer', pw=None):
        url = url or self.url
        self.cseq += 1
        h = {'CSeq': str(self.cseq), **(headers or {})}
        if pw is not None and self.auth:
            realm, nonce = self.auth
            r = md5(f'{md5(f"{user}:{realm}:{pw}")}:{nonce}:{md5(f"{method}:{url}")}')
            h['Authorization'] = f'Digest username="{user}", realm="{realm}", nonce="{nonce}", uri="{url}", response="{r}"'
        self.s.sendall((f'{method} {url} RTSP/1.0\r\n' + ''.join(f'{k}: {v}\r\n' for k, v in h.items()) + '\r\n').encode())
        st, rh, body = self.response()
        if 'www-authenticate' in rh:
            m = re.search(r'realm="([^"]*)", nonce="([^"]*)"', rh['www-authenticate']); self.auth = (m[1], m[2])
        assert rh.get('cseq') == str(self.cseq), (rh, self.cseq)
        return st, rh, body

    def rtp(self, seconds):
        """interleaved packets for `seconds`: [(channel, payload)]"""
        out, end = [], time.time() + seconds
        while time.time() < end:
            while len(self.buf) >= 4:
                assert self.buf[:1] == b'$', self.buf[:20]
                n = struct.unpack('>H', self.buf[2:4])[0]
                if len(self.buf) < 4 + n:
                    break
                out.append((self.buf[1], self.buf[4:4 + n])); self.buf = self.buf[4 + n:]
            try:
                self.s.settimeout(max(0.05, end - time.time())); self.recv_more()
            except (socket.timeout, TimeoutError):
                pass
        self.s.settimeout(10)
        return out


def depacketise(pkts):
    """RFC 6184 -> Annex-B; checks sequence numbers, the marker per picture and 90 kHz timestamps."""
    seqs, ts_marked, out, fu = [], [], b'', None
    for ch, p in pkts:
        v, pt = p[0], p[1]
        assert v >> 6 == 2 and pt & 0x7f == 96
        seq, ts = struct.unpack('>HI', p[2:8]); seqs.append(seq)
        if pt & 0x80:
            ts_marked.append(ts)
        pl = p[12:]; t = pl[0] & 31
        if t == 28:
            s, e = pl[1] & 0x80, pl[1] & 0x40
            if s:
                fu = bytes([(pl[0] & 0xe0) | (pl[1] & 31)]) + pl[2:]
            elif fu is not None:
                fu += pl[2:]
            if e and fu is not None:
                out += b'\0\0\0\1' + fu; fu = None
        else:
            out += b'\0\0\0\1' + pl
    gaps = sum(1 for a, b in zip(seqs, seqs[1:]) if (b - a) & 0xffff != 1)
    steps = {(b - a) & 0xffffffff for a, b in zip(ts_marked, ts_marked[1:])}
    return out, gaps, steps, len(ts_marked)


def decode(path):
    """frames decoded, decoder errors"""
    r = subprocess.run(['ffmpeg', '-v', 'error', '-i', str(path), '-f', 'null', '-'], capture_output=True, text=True)
    n = subprocess.run(['ffprobe', '-v', 'error', '-count_frames', '-select_streams', 'v:0', '-show_entries',
                        'stream=nb_read_frames', '-of', 'csv=p=0', str(path)], capture_output=True, text=True).stdout.strip()
    return int(n.split(',')[0] or 0) if n else 0, r.stderr.strip()


def dims_of(path):
    return subprocess.run(['ffprobe', '-v', 'error', '-select_streams', 'v:0', '-show_entries', 'stream=width,height',
                           '-of', 'csv=p=0', str(path)], capture_output=True, text=True).stdout.strip()


def ffmpeg_client(port, pw, secs, out, tcp=True, path='/ch0'):
    args = ['ffmpeg', '-v', 'error', '-y'] + (['-rtsp_transport', 'tcp'] if tcp else []) + [
        '-i', f'rtsp://viewer:{urllib.parse.quote(pw, safe="")}@127.0.0.1:{port}{path}', '-t', str(secs), '-c', 'copy', str(out)]
    return subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)


try:
    fixture0 = T / 'ch0.h264'
    fixture1 = T / 'ch1.h264'
    subprocess.run(['ffmpeg', '-v', 'error', '-f', 'lavfi', '-i', 'testsrc2=size=2304x1296:rate=15', '-t', '6',
                    '-c:v', 'libx264', '-preset', 'ultrafast', '-g', '30', '-bf', '0', '-profile:v', 'main',
                    '-b:v', '1200k', '-pix_fmt', 'yuv420p', '-x264-params', 'repeat-headers=1', '-f', 'h264',
                    str(fixture0)], check=True)
    subprocess.run(['ffmpeg', '-v', 'error', '-f', 'lavfi', '-i', 'testsrc2=size=640x360:rate=15', '-t', '6',
                    '-c:v', 'libx264', '-preset', 'ultrafast', '-g', '30', '-bf', '0', '-profile:v', 'main',
                    '-b:v', '400k', '-pix_fmt', 'yuv420p', '-x264-params', 'repeat-headers=1', '-f', 'h264',
                    str(fixture1)], check=True)
    nals0 = [n for n in re.split(b'\0\0\0?\1', fixture0.read_bytes()) if n]
    fsps0 = next(n for n in nals0 if n[0] & 31 == 7); fpps0 = next(n for n in nals0 if n[0] & 31 == 8)
    nals1 = [n for n in re.split(b'\0\0\0?\1', fixture1.read_bytes()) if n]
    fsps1 = next(n for n in nals1 if n[0] & 31 == 7); fpps1 = next(n for n in nals1 if n[0] & 31 == 8)
    ok(fsps0 != fsps1, 'test fixtures have distinct ch0 (2304x1296) and ch1 (640x360) SPS')
    PW = 'test-pw w/ "quote" & :colon'
    write_auth(PW)
    port, raw = free_port(), free_port()
    status = T / 'status'
    log = open(T / 'log', 'w+')
    srv = subprocess.Popen(BIN + ['-r', str(port), '-w', str(raw), '127.0.0.1', '-a', str(T / 'password'), '-s', str(status),
                                  '-f', str(fixture0), '-F', str(fixture1)], stderr=log)
    for _ in range(100):
        try:
            socket.create_connection(('127.0.0.1', port), timeout=1).close(); break
        except OSError:
            time.sleep(0.05)
    time.sleep(2.5)   # a GOP into the stream, so the cache is used

    # --- protocol, by hand (ch0, /, ch1, 404, mismatched channel)
    c = Rtsp(port)
    st, h, _ = c.req('OPTIONS')
    ok(st == 200 and 'DESCRIBE' in h.get('public', ''), 'OPTIONS without login')
    st, h, _ = c.req('DESCRIBE', headers={'Accept': 'application/sdp'})
    ok(st == 401 and h.get('www-authenticate', '').startswith('Digest realm="parapet", nonce="'), 'DESCRIBE asks for Digest')
    def rejected(peer, **kwargs):
        st, _, _ = peer.req('DESCRIBE', **kwargs)
        peer.s.settimeout(1)
        try:
            closed = peer.s.recv(1) == b''
        except ConnectionResetError:
            closed = True
        except socket.timeout:
            closed = False
        peer.s.close()
        ok(st == 401 and closed, 'failed login returns 401 and frees its slot immediately')
        return st

    rejected(c, headers={'Authorization': 'Basic ' + base64.b64encode(f'viewer:{PW}'.encode()).decode()})
    for creds in (dict(pw='wrong'), dict(pw=PW, user='admin')):
        c = Rtsp(port)
        c.req('DESCRIBE')
        rejected(c, **creds)

    # Digest auth enforced on /ch1 as well
    c1a = Rtsp(port, '/ch1')
    st, h, _ = c1a.req('DESCRIBE', headers={'Accept': 'application/sdp'})
    ok(st == 401 and h.get('www-authenticate', '').startswith('Digest realm="parapet", nonce="'), '/ch1 DESCRIBE asks for Digest')
    st, _, _ = c1a.req('DESCRIBE', pw='wrong')
    ok(st == 401, '/ch1 wrong password refused')
    c1a.s.close()

    # Atomic reload must discard the last working credentials on any invalid profile.
    for user, bad in [('root', profile(PW, 'root').replace('RTSP_USER=root\n', '')),
                      ('root', profile(PW, 'root')), ('RoOt', profile(PW, 'RoOt')),
                      ('viewer', profile(PW).replace('RTSP_REALM=parapet\n', '')),
                      ('viewer', profile(PW).split('RTSP_PASS=')[0]),
                      ('viewer', profile(PW).replace('RTSP_PASS=', 'RTSP_PASS=x'))]:
        tmp = T / 'password.tmp'
        tmp.write_text(bad)
        tmp.replace(T / 'password')
        cp = Rtsp(port, '/ch0')
        cp.req('DESCRIBE')
        rejected(cp, user=user, pw=PW)

    # Dedicated RTSP_USER=parapet separates stream credentials from root
    SPW = 'abcd-efgh-2345-6789'
    (T / 'password').write_text(
        f'SHADOW=$6$x$y\nRTSP_USER=parapet\nRTSP_REALM=parapet\nRTSP_HA1={md5("parapet:parapet:" + SPW)}\nRTSP_PASS={SPW}\n'
    )
    os.utime(T / 'password', (time.time() + 4, time.time() + 4))
    cd = Rtsp(port, '/ch0')
    st, h, _ = cd.req('DESCRIBE', headers={'Accept': 'application/sdp'})
    ok(st == 401 and h.get('www-authenticate', '').startswith('Digest realm="parapet", nonce="'),
       'dedicated RTSP_USER=parapet challenges with realm="parapet"')
    st_root = rejected(cd, user='root', pw=SPW)
    cd = Rtsp(port)
    cd.req('DESCRIBE')
    st_root_pw = rejected(cd, user='root', pw=PW)
    cd = Rtsp(port)
    cd.req('DESCRIBE')
    st_ok, _, _ = cd.req('DESCRIBE', user='parapet', pw=SPW)
    ok(st_root == 401 and st_root_pw == 401 and st_ok == 200,
       'RTSP_USER=parapet refuses root and accepts dedicated parapet user')
    cd.s.close()
    cd1 = Rtsp(port, '/ch1')
    cd1.req('DESCRIBE')
    st_ch1, _, _ = cd1.req('DESCRIBE', user='parapet', pw=SPW)
    ok(st_ch1 == 200, 'RTSP_USER=parapet accepted on /ch1')
    cd1.s.close()

    # Restore the original viewer account.
    write_auth(PW)
    os.utime(T / 'password', (time.time() + 5, time.time() + 5))

    c = Rtsp(port, '/ch0')
    c.req('DESCRIBE')
    st, h, sdp = c.req('DESCRIBE', pw=PW)
    b64 = lambda b: base64.b64encode(b).decode()
    ok(st == 200 and h.get('content-type') == 'application/sdp' and h.get('content-base') == c.url + '/', 'ch0 DESCRIBE: SDP, Content-Base')
    ok(f'sprop-parameter-sets={b64(fsps0)},{b64(fpps0)}' in sdp and f'profile-level-id={fsps0[1:4].hex()}' in sdp
       and 'a=rtpmap:96 H264/90000' in sdp and 'packetization-mode=1' in sdp and 'a=control:trackID=0' in sdp,
       'ch0 SDP carries the 2304x1296 SPS/PPS and profile')
    st, _, _ = c.req('DESCRIBE', f'rtsp://127.0.0.1:{port}/ch2', pw=PW)
    ok(st == 404, 'unknown path /ch2 returns 404')
    st, _, _ = c.req('SETUP', f'rtsp://127.0.0.1:{port}/ch1/trackID=0',
                     {'Transport': 'RTP/AVP/TCP;unicast;interleaved=0-1'}, pw=PW)
    ok(st == 400, 'SETUP on mismatched channel (/ch1 after DESCRIBE /ch0) refused (400)')
    st, h, _ = c.req('SETUP', c.url + '/trackID=0', {'Transport': 'RTP/AVP;unicast;client_port=5000-5001'}, pw=PW)
    ok(st == 461, 'UDP transport refused with 461')
    st, h, _ = c.req('SETUP', c.url + '/trackID=0', {'Transport': 'RTP/AVP/TCP;unicast;interleaved=2-3'}, pw=PW)
    sess = h.get('session', '').split(';')[0]
    ok(st == 200 and 'interleaved=2-3' in h.get('transport', '') and len(sess) == 16, 'SETUP over TCP, session')
    st, h, _ = c.req('PLAY', c.url + '/', {'Session': 'nope'})
    ok(st == 454, 'PLAY with a wrong session refused')
    st, h, _ = c.req('PLAY', f'rtsp://127.0.0.1:{port}/ch1/', {'Session': sess})
    ok(st == 400, 'PLAY on mismatched channel (/ch1 after SETUP /ch0) refused (400)')
    st, h, _ = c.req('PLAY', c.url + '/', {'Session': sess, 'Range': 'npt=0.000-'})
    ok(st == 200 and 'seq=' in h.get('rtp-info', ''), 'ch0 PLAY')
    pkts = c.rtp(3)
    ok(pkts and all(ch == 2 for ch, _ in pkts), 'RTP on the requested channel')
    es, gaps, steps, pics = depacketise(pkts)
    first_seq = struct.unpack('>H', pkts[0][1][2:4])[0]
    ok(str(first_seq) == re.search(r'seq=(\d+)', h['rtp-info'])[1], 'first RTP sequence number = RTP-Info seq')
    ok(gaps == 0 and steps <= {5999, 6000, 6001}, f'ch0 RTP: no sequence gaps, 90 kHz steps of 6000 (+-1 rounding) ({steps})')
    ok(es.startswith(b'\0\0\0\1' + fsps0[:1]) or es[4] & 31 in (7, 5), 'ch0 starts at a keyframe (cached GOP)')
    ok(pics >= 45, f'ch0 cached GOP + live: {pics} pictures in 3 s')
    (T / 'hand0.h264').write_bytes(es)
    n, err = decode(T / 'hand0.h264')
    ok(n >= 45 and not err and dims_of(T / 'hand0.h264') == '2304,1296',
       f'ch0 depacketised stream decodes as 2304x1296 ({n} frames, errors: {err[:80]!r})')
    st, h, _ = c.req('GET_PARAMETER', c.url + '/', {'Session': sess})
    ok(st == 200, 'GET_PARAMETER keep-alive')
    st, h, _ = c.req('TEARDOWN', c.url + '/', {'Session': sess})
    ok(st == 200, 'TEARDOWN')
    c.s.close()

    # /ch1 hand-written RTSP: distinct SDP, cached GOP instant start, decodes 640x360
    c1 = Rtsp(port, '/ch1')
    c1.req('DESCRIBE')
    st, h, sdp1 = c1.req('DESCRIBE', pw=PW)
    ok(st == 200 and f'sprop-parameter-sets={b64(fsps1)},{b64(fpps1)}' in sdp1
       and f'profile-level-id={fsps1[1:4].hex()}' in sdp1 and b64(fsps0) not in sdp1,
       'ch1 SDP carries distinct 640x360 SPS/PPS (not ch0)')
    st, h, _ = c1.req('SETUP', c1.url + '/trackID=0', {'Transport': 'RTP/AVP/TCP;unicast;interleaved=0-1'}, pw=PW)
    sess1 = h.get('session', '').split(';')[0]
    ok(st == 200 and len(sess1) == 16, 'ch1 SETUP over TCP')
    st, h, _ = c1.req('PLAY', c1.url + '/', {'Session': sess1, 'Range': 'npt=0.000-'})
    ok(st == 200 and 'seq=' in h.get('rtp-info', ''), 'ch1 PLAY')
    pkts1 = c1.rtp(3)
    es1, gaps1, steps1, pics1 = depacketise(pkts1)
    ok(gaps1 == 0 and steps1 <= {5999, 6000, 6001} and pics1 >= 45,
       f'ch1 RTP: 0 gaps, 90 kHz steps {steps1}, {pics1} pictures in 3 s (cached GOP)')
    ok(es1.startswith(b'\0\0\0\1' + fsps1[:1]) or es1[4] & 31 in (7, 5), 'ch1 starts at a keyframe (cached GOP)')
    (T / 'hand1.h264').write_bytes(es1)
    n1, err1 = decode(T / 'hand1.h264')
    ok(n1 >= 45 and not err1 and dims_of(T / 'hand1.h264') == '640,360',
       f'ch1 depacketised stream decodes as 640x360 ({n1} frames, errors: {err1[:80]!r})')
    c1.req('TEARDOWN', c1.url + '/', {'Session': sess1})
    c1.s.close()

    # '/' still maps to ch0
    cr = Rtsp(port, '/')
    cr.req('DESCRIBE')
    st, _, sdpr = cr.req('DESCRIBE', pw=PW)
    ok(st == 200 and f'sprop-parameter-sets={b64(fsps0)},{b64(fpps0)}' in sdpr, 'root path "/" maps to ch0')
    cr.s.close()

    # --- real clients: concurrent ffmpeg on /ch0, /, /ch1, default transport (461->TCP), and raw feed
    specs = [('ff0', '/ch0', True, '2304,1296'), ('ffroot', '/', True, '2304,1296'),
             ('ff1a', '/ch1', True, '640,360'), ('ff1b', '/ch1', False, '640,360'),
             ('ffudp0', '/ch0', False, '2304,1296')]
    procs = [ffmpeg_client(port, PW, 4, T / f'{name}.mkv', tcp=tcp, path=path) for name, path, tcp, _ in specs]
    rawc = socket.create_connection(('127.0.0.1', raw), timeout=10); rawd = b''; end = time.time() + 4
    while time.time() < end:
        rawd += rawc.recv(65536)
    rawc.close()
    for p in procs:
        p.communicate(timeout=30)
    for p, (name, path, _, want_dims) in zip(procs, specs):
        n, err = decode(T / f'{name}.mkv')
        d = dims_of(T / f'{name}.mkv')
        ok(p.returncode == 0 and n >= 50 and not err and d == want_dims,
           f'ffmpeg {name} ({path}): {n} frames, {d}, clean {err[:60]!r}')
    (T / 'raw.h264').write_bytes(rawd)
    n, err = decode(T / 'raw.h264')
    ok(n >= 50 and not err and rawd[4] & 31 in (7, 9) and dims_of(T / 'raw.h264') == '2304,1296',
       f'raw feed (ch0) at the same time: {n} frames from a keyframe')
    for bad_path in ('/ch0', '/ch1'):
        p = ffmpeg_client(port, 'not-it', 2, T / f'bad{bad_path.strip("/")}.mkv', path=bad_path)
        _, ferr = p.communicate(timeout=30)
        ok(p.returncode != 0 and ('401' in ferr or 'uthoriz' in ferr),
           f'ffmpeg {bad_path} with a wrong password is refused ({ferr.strip()[-60:]!r})')

    # An unanswered challenge and an OPTIONS-only connection must both expire.
    abandoned = [Rtsp(port), Rtsp(port)]
    assert abandoned[0].req('DESCRIBE')[0] == 401
    assert abandoned[1].req('OPTIONS')[0] == 200
    for peer in abandoned:
        peer.s.settimeout(7)
        ok(peer.s.recv(1) == b'', 'abandoned RTSP handshake expires')
        peer.s.close()

    # All application slots occupied, including idle and paused sessions.
    cs = [Rtsp(port, '/ch0' if i % 2 == 0 else '/ch1') for i in range(8)]
    for i, x in enumerate(cs):
        x.req('DESCRIBE')
        assert x.req('DESCRIBE', pw=PW)[0] == 200
        if i < 3:
            assert x.req('SETUP', x.url + '/trackID=0', {'Transport': 'RTP/AVP/TCP;unicast;interleaved=0-1'})[0] == 200
            assert x.req('PLAY')[0] == 200
            if i == 2:
                assert x.req('PAUSE')[0] == 200
    ninth = Rtsp(port, src='127.0.0.2')
    ok(ninth.response()[0] == 453, 'ninth ordinary RTSP connection refused')
    ninth.s.close()
    for method, code in [('OPTIONS', 200), ('DESCRIBE', 453), ('OPTIONS', 200)]:
        probe = Rtsp(port)
        ok(probe.req(method)[0] == code and probe.s.recv(1) == b'', 'only local one-shot OPTIONS works at capacity')
        probe.s.close()
    time.sleep(5.5)
    sv = status.read_text()
    ok('encoder=running' in sv and re.search(r'^fps=1[45]\.\d', sv, re.M)
       and re.search(r'^ch1_fps=1[45]\.\d', sv, re.M) and 'password=set' in sv
       and 'rtsp_clients=8' in sv and 'ch0_rtsp_clients=1' in sv and 'ch1_rtsp_clients=1' in sv
       and 'rtsp_idle=6' in sv and 'rtsp_pending=0' in sv and sv.count('client=rtsp/idle ') == 6
       and 'client=rtsp/ch0 127.0.0.1' in sv and 'client=rtsp/ch1 127.0.0.1' in sv
       and re.search(r'^rtsp_rejections=[1-9]', sv, re.M), 'PLAY counts exclude paused and idle clients')
    for x in cs:
        x.s.close()
    # Wait for the closed capacity-test sockets to leave the server. A new
    # DESCRIBE can otherwise hit the one-shot capacity probe instead.
    for _ in range(70):
        if '\nrtsp_clients=0\n' in status.read_text():
            break
        time.sleep(.1)
    assert '\nrtsp_clients=0\n' in status.read_text()
    time.sleep(1)  # next status sample falls inside the handshake deadline
    pending = Rtsp(port)
    assert pending.req('DESCRIBE')[0] == 401
    for _ in range(55):
        sv = status.read_text()
        if 'rtsp_pending=1' in sv:
            break
        time.sleep(.1)
    ok('rtsp_pending=1' in sv and 'client=rtsp/pending ' in sv
       and 'ch0_rtsp_clients=0' in sv and 'ch1_rtsp_clients=0' in sv, 'pending login is not a viewer')
    pending.s.close()
    s2 = socket.socket(); s2.settimeout(5); s2.bind(('127.0.0.2', 0)); s2.connect(('127.0.0.1', raw))
    try:
        got = s2.recv(10)
    except OSError:
        got = b''
    ok(got == b'', 'raw feed refused for another address')
    s2.close()

    # --- password change (both ch0 & ch1), encoder restart (both ch0 & ch1 recover), stop
    def replace_auth(pw):   # as parapet-webd saves it: a new file renamed over the old one, same size
        tmp = T / 'password.tmp'; tmp.write_text(profile(pw))
        os.replace(tmp, T / 'password')
    replace_auth('second-password')   # no wait: the dashboard's user tries the new password at once
    for pth in ('/ch0', '/ch1'):
        c = Rtsp(port, pth); c.req('DESCRIBE'); st1, _, _ = c.req('DESCRIBE', pw=PW); c.s.close()
        c = Rtsp(port, pth); c.req('DESCRIBE'); st2, _, _ = c.req('DESCRIBE', pw='second-password'); c.s.close()
        ok(st1 == 401 and st2 == 200, f'{pth}: a changed password file counts at once (old refused, new accepted)')
    replace_auth('third-password')    # changed again within the same second
    c = Rtsp(port, '/ch1'); c.req('DESCRIBE'); st3, _, _ = c.req('DESCRIBE', pw='third-password'); c.s.close()
    c = Rtsp(port, '/ch1'); c.req('DESCRIBE'); st4, _, _ = c.req('DESCRIBE', pw='second-password'); c.s.close()
    ok(st3 == 200 and st4 == 401, 'a second change within the same second counts too')
    replace_auth('second-password')
    kids = subprocess.run(['pgrep', '-P', str(srv.pid)], capture_output=True, text=True).stdout.split()
    ok(len(kids) == 1, 'one encoder child')
    # Hold open an RTSP client on ch0 and an RTSP client on ch1 across encoder SIGKILL + restart
    r0 = Rtsp(port, '/ch0'); r0.req('DESCRIBE'); r0.req('DESCRIBE', pw='second-password')
    _, h0, _ = r0.req('SETUP', r0.url + '/trackID=0', {'Transport': 'RTP/AVP/TCP;unicast;interleaved=0-1'})
    r0.req('PLAY', r0.url + '/', {'Session': h0['session'].split(';')[0]})
    r1 = Rtsp(port, '/ch1'); r1.req('DESCRIBE'); r1.req('DESCRIBE', pw='second-password')
    _, h1, _ = r1.req('SETUP', r1.url + '/trackID=0', {'Transport': 'RTP/AVP/TCP;unicast;interleaved=0-1'})
    r1.req('PLAY', r1.url + '/', {'Session': h1['session'].split(';')[0]})
    r0.rtp(0.5); r1.rtp(0.5)
    os.kill(int(kids[0]), signal.SIGKILL)
    time.sleep(0.5)
    p0_after = r0.rtp(6)
    p1_after = r1.rtp(2)
    r0.s.close(); r1.s.close()
    kids2 = subprocess.run(['pgrep', '-P', str(srv.pid)], capture_output=True, text=True).stdout.split()
    ok(len(p0_after) > 10 and len(p1_after) > 10 and kids2 and kids2 != kids,
       f'encoder killed: restarted, connected ch0 ({len(p0_after)} pkts) and ch1 ({len(p1_after)} pkts) clients recover')
    srv.send_signal(signal.SIGTERM)
    rc = srv.wait(10)
    ok(rc == 0 and not subprocess.run(['pgrep', '-P', str(srv.pid)], capture_output=True).stdout, 'SIGTERM: clean exit, no child left')
    log.seek(0); lg = log.read()
    ok(PW not in lg and 'second-password' not in lg and 'third-password' not in lg and 'response=' not in lg, 'no password or Digest answer in the log')
    ok('login refused (not Digest)' in lg and 'login refused (wrong)' in lg and 'logged in' in lg, 'logins logged')

    # --- the starting GOP burst is not "falling behind"; slow-client isolation across channels
    big = T / 'big.h264'
    subprocess.run(['ffmpeg', '-v', 'error', '-f', 'lavfi', '-i', 'testsrc2=size=1280x720:rate=15', '-t', '6',
                    '-c:v', 'libx264', '-preset', 'ultrafast', '-g', '45', '-bf', '0', '-b:v', '6M', '-minrate', '6M',
                    '-maxrate', '6M', '-bufsize', '1M', '-x264-params', 'repeat-headers=1:nal-hrd=cbr', '-f', 'h264',
                    str(big)], check=True)
    port3, raw3 = free_port(), free_port()
    log3 = open(T / 'log3', 'w+')
    srv = subprocess.Popen(BIN + ['-r', str(port3), '-w', str(raw3), '127.0.0.1', '-a', str(T / 'password'),
                                  '-f', str(big), '-F', str(fixture1)], stderr=log3,
                           env={**os.environ, 'STREAMD_BACKLOG_SKIP': str(150 * 1024), 'STREAMD_SNDBUF': '8192'})
    time.sleep(2.5)   # 37 frames into a 45-frame GOP: a ~1.4 MB burst for the next client
    def slow_client(pause, secs):
        k = socket.socket(); k.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        k.connect(('127.0.0.1', raw3)); time.sleep(pause); k.settimeout(0.5)
        got, end = bytearray(), time.time() + secs
        while time.time() < end:
            try:
                b = k.recv(65536)
            except socket.timeout:
                continue
            if not b:
                break
            got.extend(b)
        k.close()
        return bytes(got)
    got = slow_client(0.2, 3)
    log3.seek(0); lg3 = log3.read()
    pics = sum(1 for n in re.split(b'\0\0\0?\1', got) if n and n[0] & 31 in (1, 5))
    ok('falls behind' not in lg3 and pics >= 45, f'a new client taking its starting GOP slowly does not skip ({pics} pictures)')
    # Start a healthy /ch1 viewer while a stalled ch0 viewer stops reading and gets skipped/dropped
    p_iso1 = ffmpeg_client(port3, 'second-password', 4, T / 'iso_ch1.mkv', path='/ch1')
    got = slow_client(3.5, 0.5)
    p_iso1.communicate(timeout=30)
    log3.seek(0); lg3 = log3.read()
    n_iso1, err_iso1 = decode(T / 'iso_ch1.mkv')
    ok('falls behind' in lg3 and p_iso1.returncode == 0 and n_iso1 >= 50 and not err_iso1 and dims_of(T / 'iso_ch1.mkv') == '640,360',
       f'slow ch0 client skips without affecting concurrent /ch1 client ({n_iso1} frames, err={err_iso1!r})')
    # Reverse direction: stalled /ch1 RTSP client does not affect a healthy /ch0 viewer
    stalled1 = Rtsp(port3, '/ch1')
    stalled1.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    stalled1.req('DESCRIBE'); stalled1.req('DESCRIBE', pw='second-password')
    _, hs1, _ = stalled1.req('SETUP', stalled1.url + '/trackID=0', {'Transport': 'RTP/AVP/TCP;unicast;interleaved=0-1'})
    stalled1.req('PLAY', stalled1.url + '/', {'Session': hs1['session'].split(';')[0]})
    p_iso0 = ffmpeg_client(port3, 'second-password', 4, T / 'iso_ch0.mkv', path='/ch0')
    p_iso0.communicate(timeout=30)
    stalled1.s.close()
    n_iso0, err_iso0 = decode(T / 'iso_ch0.mkv')
    ok(p_iso0.returncode == 0 and n_iso0 >= 50 and not err_iso0 and dims_of(T / 'iso_ch0.mkv') == '1280,720',
       f'stalled /ch1 client does not affect concurrent /ch0 client ({n_iso0} frames, err={err_iso0!r})')
    srv.terminate(); srv.wait(10)

    # --- live view: the dashboard hands over a browser connection (ch0); /ch1 runs concurrently
    sock = T / 'live.sock'
    port4 = free_port()
    log4 = open(T / 'log4', 'w+')
    srv = subprocess.Popen(BIN + ['-r', str(port4), '-a', str(T / 'password'), '-s', str(T / 'status4'),
                                  '-l', str(sock), '-f', str(fixture0), '-F', str(fixture1)],
                           stderr=log4, env={**os.environ, 'STREAMD_LIVE_MAX': '6'})
    time.sleep(2.5)
    lis = socket.socket(); lis.bind(('127.0.0.1', 0)); lis.listen(8)
    def live(ip='192.0.2.9', msg=None):
        """a browser connection, handed to streamd as webd does; returns the browser's end"""
        k = socket.create_connection(lis.getsockname()); sv, _ = lis.accept()
        u = socket.socket(socket.AF_UNIX); u.connect(str(sock))
        socket.send_fds(u, [msg or f'live {ip}\n'.encode()], [sv.fileno()]); u.close(); sv.close()
        return k
    def read_for(k, secs):
        k.settimeout(0.3); got, end = b'', time.time() + secs
        while time.time() < end:
            try:
                b = k.recv(65536)
            except socket.timeout:
                continue
            if not b:
                return got, True
            got += b
        return got, False
    def boxes(d):
        out, o = [], 0
        while o + 8 <= len(d):
            n = struct.unpack('>I', d[o:o + 4])[0]
            if n < 8 or o + n > len(d):
                break
            out.append((d[o + 4:o + 8].decode('latin1'), d[o:o + n])); o += n
        return out
    p_lv1 = ffmpeg_client(port4, 'second-password', 4, T / 'live_ch1.mkv', path='/ch1')
    k1 = live()
    got, eof = read_for(k1, 4)
    p_lv1.communicate(timeout=30)
    head, _, body = got.partition(b'\r\n\r\n')
    ok(head.startswith(b'HTTP/1.1 200 OK') and b'Content-Type: video/mp4' in head and not eof, 'live: HTTP 200 video/mp4, stays open')
    bx = boxes(body)
    names = [b[0] for b in bx]
    tf = [struct.unpack('>Q', b[1][b[1].index(b'tfdt') + 8:b[1].index(b'tfdt') + 16])[0] for b in bx if b[0] == 'moof']
    ok(names[:3] == ['ftyp', 'moov', 'moof'] and set(names[2:]) == {'moof', 'mdat'} and tf[0] == 0
       and all(b > a for a, b in zip(tf, tf[1:])) and b'avcC' in bx[1][1],
       f'live: ftyp, moov (avcC), then moof/mdat with rising decode times ({len(tf)} fragments)')
    # Check simultaneous viewers before decoding. On slow hosts the first
    # connection can expire during ffmpeg's offline verification.
    sv4 = (T / 'status4').read_text()
    ok('live_clients=1' in sv4 and 'client=live/ch0 192.0.2.9' in sv4, 'live: in the status file (live/ch0)')
    k2 = live('192.0.2.10'); k3 = live('192.0.2.11')
    g3, eof3 = read_for(k3, 1)
    ok(g3.startswith(b'HTTP/1.1 503') and eof3, 'live: a third view is refused (503)')
    u = socket.socket(socket.AF_UNIX); u.connect(str(sock)); u.sendall(b'drop\n'); u.close()
    _, e1 = read_for(k1, 2); _, e2 = read_for(k2, 1)
    ok(e1 and e2, 'live: "drop" from the dashboard ends every live view')
    (T / 'live.mp4').write_bytes(body)
    n, err = decode(T / 'live.mp4')
    dims = dims_of(T / 'live.mp4')
    ok(n >= 55 and not err and dims == '2304,1296', f'live: ffmpeg decodes {n} frames on ch0, no errors, {dims}')
    n_lv1, err_lv1 = decode(T / 'live_ch1.mkv')
    ok(p_lv1.returncode == 0 and n_lv1 >= 50 and not err_lv1 and dims_of(T / 'live_ch1.mkv') == '640,360',
       f'live + concurrent /ch1 RTSP: {n_lv1} frames on ch1, clean')
    k4 = live(); t4 = time.time()
    g4, e4 = read_for(k4, 10)
    ok(e4 and 5 < time.time() - t4 < 8.5 and len(g4) > 50000, f'live: a view ends after STREAMD_LIVE_MAX ({time.time() - t4:.1f} s)')
    u = socket.socket(socket.AF_UNIX); u.connect(str(sock)); u.sendall(b'nonsense'); u.close()
    time.sleep(0.3)
    ok(srv.poll() is None, 'live: a message without a connection is ignored')
    srv.terminate(); srv.wait(10)
    log4.seek(0); lg4 = log4.read()
    ok('live client 192.0.2.9 connected' in lg4 and 'too many clients' in lg4 and not sock.exists(),
       'live: logged; the socket is removed on exit')

    # --- JPEG snapshots: the dashboard hands over GET /chN.jpg connections ("jpeg chN IP"); fake JPEG files here
    jp0, jp1 = T / 'snap0.jpg', T / 'snap1.jpg'
    for f, size in ((jp0, '320x180'), (jp1, '64x36')):
        subprocess.run(['ffmpeg', '-v', 'error', '-y', '-f', 'lavfi', '-i', f'testsrc=size={size}', '-frames:v', '1', str(f)],
                       check=True)
    sock5, port5 = T / 'live5.sock', free_port()
    log5 = open(T / 'log5', 'w+')
    srv = subprocess.Popen(BIN + ['-r', str(port5), '-a', str(T / 'password'), '-s', str(T / 'status5'), '-l', str(sock5),
                                  '-f', str(fixture0), '-F', str(fixture1), '-j', str(jp0), '-J', str(jp1)], stderr=log5)
    time.sleep(2)
    def snap(ch, ip='192.0.2.20'):
        k = socket.create_connection(lis.getsockname()); sv, _ = lis.accept()
        u = socket.socket(socket.AF_UNIX); u.connect(str(sock5))
        socket.send_fds(u, [f'jpeg ch{ch} {ip}\n'.encode()], [sv.fileno()]); u.close(); sv.close()
        return k
    def http(k, secs=5):
        got, eof = read_for(k, secs); k.close()
        head, _, body = got.partition(b'\r\n\r\n')
        return head.decode(errors='replace'), body, eof
    def snapshots():
        m = re.search(r'snapshots=(\d+)\nsnapshot_fail=(\d+)', (T / 'status5').read_text())
        return (int(m[1]), int(m[2])) if m else None
    h0, b0, e0 = http(snap(0))
    ok(h0.startswith('HTTP/1.1 200 OK') and 'Content-Type: image/jpeg' in h0 and f'Content-Length: {len(b0)}' in h0
       and 'Cache-Control: no-store' in h0 and b0 == jp0.read_bytes() and e0, 'snapshot ch0: 200 image/jpeg, the ch0 picture, then closed')
    h1, b1, _ = http(snap(1))
    ok(h1.startswith('HTTP/1.1 200 OK') and b1 == jp1.read_bytes(), 'snapshot ch1: the ch1 picture')
    time.sleep(0.4)   # past SNAP_REUSE: the next requests need a new capture
    ks = [snap(0, f'192.0.2.{30 + i}') for i in range(4)]
    rs = [http(k) for k in ks]
    oks = [r for r in rs if r[0].startswith('HTTP/1.1 200') and r[1] == jp0.read_bytes()]
    busy = [r for r in rs if r[0].startswith('HTTP/1.1 503') and r[1] == b'busy\n']
    ok(len(oks) == 3 and len(busy) == 1, f'4 at once: 3 answered (MAX_SNAP), 1 busy ({[r[0][:12] for r in rs]})')
    time.sleep(5.5)
    n_ok, n_fail = snapshots() or (-1, -1)
    ok(n_ok == 3 and n_fail == 0, f'status: 3 captures for 5 answers (concurrent ch0 requests share one) ({n_ok}, {n_fail})')
    jp1.unlink(); time.sleep(0.4)
    h2, b2, _ = http(snap(1))
    ok(h2.startswith('HTTP/1.1 503') and b'no snapshot' in b2, 'no picture: 503 no snapshot')
    k = snap(0); time.sleep(0.01); k.close()   # a client that leaves before its picture
    time.sleep(0.3)
    h3, b3, _ = http(snap(0))
    ok(srv.poll() is None and h3.startswith('HTTP/1.1 200') and b3 == jp0.read_bytes(), 'a client gone early: no harm')
    srv.terminate(); srv.wait(10)

    # --- no password file: everything refused (both ch0 and ch1)
    (T / 'password').unlink()
    port2 = free_port()
    srv = subprocess.Popen(BIN + ['-r', str(port2), '-a', str(T / 'password'), '-f', str(fixture0), '-F', str(fixture1)],
                           stderr=subprocess.DEVNULL)
    time.sleep(1)
    for pth in ('/ch0', '/ch1'):
        c = Rtsp(port2, pth); c.req('DESCRIBE'); st, _, _ = c.req('DESCRIBE', pw=PW); c.s.close()
        ok(st == 401, f'no password set: {pth} RTSP refused')
    srv.terminate(); srv.wait(10)

    # / per-channel encoder settings from stream.conf (-c), checked without the hardware (-n prints and exits)
    def enc(conf, extra_env=None):
        cp = T / 'enc.conf'
        if conf is None:
            cp = T / 'missing.conf'
        else:
            cp.write_bytes(conf.encode())
        env = {**os.environ, **(extra_env or {})}
        r = subprocess.run(BIN + ['-c', str(cp), '-n'], capture_output=True, text=True, timeout=20, env=env)
        return r.returncode, r.stdout, r.stderr
    rc, out, err = enc(None)
    ok(rc == 0 and out == 'ch0: 1200 kbit/s, GOP 60, avbr, QP 26..48\nch1: 500 kbit/s, GOP 60, avbr, 15 fps, QP 26..48\n' and not err,
       'encoder: no stream.conf: the stock settings (1200/500 kbit/s = 1228800/512000 bit/s, GOP 60, AVBR, ch1 15 fps, QP 26..48)')
    rc, out, err = enc('FLAGS=253367\nCLIENT=192.0.2.102\n')
    ok(rc == 0 and out == 'ch0: 1200 kbit/s, GOP 60, avbr, QP 26..48\nch1: 500 kbit/s, GOP 60, avbr, 15 fps, QP 26..48\n' and not err, 'encoder: stream.conf without our keys: defaults, quiet')
    rc, out, err = enc('FLAGS=253367\r\nCH0_KBPS=3000\r\nCH0_GOP=120\nCH0_RC=cbr\nCH1_KBPS=64\nCH1_GOP=15\nCH1_RC=vbr\nCH1_FPS=5\n')
    ok(rc == 0 and out == 'ch0: 3000 kbit/s, GOP 120, cbr, QP 22..44\nch1: 64 kbit/s, GOP 15, vbr, 5 fps, QP 32..51\n' and not err, 'encoder: limits + CH1_FPS=5 + bitrate-scaled QP accepted (CRLF too)')
    rc, out, err = enc('CH1_FPS=1\n', {'STREAMD_FPS_MODE': 'enc'})
    ok(rc == 0 and out == 'ch0: 1200 kbit/s, GOP 60, avbr, QP 26..48\nch1: 500 kbit/s, GOP 60, avbr, 1 fps (enc), QP 26..48\n' and not err,
       'encoder: CH1_FPS=1 + STREAMD_FPS_MODE=enc accepted')
    # stock five ch0 video levels + extrapolated 3000 kbit/s + explicit QP overrides
    for kbps, qwant in ((768, '32..51'), (896, '30..50'), (1024, '28..49'), (1200, '26..48'), (1600, '24..46'), (2200, '22..44')):
        rc, out, err = enc(f'CH0_KBPS={kbps}\n')
        ok(rc == 0 and f'ch0: {kbps} kbit/s, GOP 60, avbr, QP {qwant}\n' in out and not err, f'encoder ch0 {kbps} kbit/s -> QP {qwant}')
    rc, out, err = enc('CH0_KBPS=1600\nCH0_QP_MIN=20\nCH0_QP_MAX=42\nCH1_KBPS=1000\n')
    ok(rc == 0 and out == 'ch0: 1600 kbit/s, GOP 60, avbr, QP 20..42\nch1: 1000 kbit/s, GOP 60, avbr, 15 fps, QP 22..44\n' and not err,
       'encoder explicit CH0_QP_MIN/MAX override + ch1 1000 kbit/s auto QP 22..44')
    rc, out, err = enc('CH0_QP_MIN=45\nCH0_QP_MAX=30\n')
    ok(rc == 0 and 'ch0: 1200 kbit/s, GOP 60, avbr, QP 26..48\n' in out and 'CH0_QP_MIN=45 > CH0_QP_MAX=30 is not valid' in err,
       'encoder inverted QP_MIN > QP_MAX rejected and auto QP kept')
    rc, out, err = enc('CH0_KBPS=3001\nCH1_KBPS=63\nCH0_GOP=14\nCH1_GOP=121\nCH0_RC=qvbr\nCH1_RC=\nCH0_KBPS=+800\n'
                       'CH1_KBPS=0x40\nCH0_GOP=60s\nCH2_KBPS=100\nCH0_KBPSX=1\nCH1_GOP=99999999999\n'
                       'CH1_FPS=0\nCH1_FPS=16\nCH1_FPS=abc\nCH0_FPS=5\nCH0_QP_MIN=9\nCH1_QP_MAX=52\n')
    ok(rc == 0 and out == 'ch0: 1200 kbit/s, GOP 60, avbr, QP 26..48\nch1: 500 kbit/s, GOP 60, avbr, 15 fps, QP 26..48\n' and err.count('is not valid') == 15
       and 'CH0_KBPS=3001 is not valid (KBPS 256..3000' in err and 'CH1_KBPS=63 is not valid (KBPS 64..1000' in err
       and 'CH1_FPS=0 is not valid' in err and 'CH1_FPS=16 is not valid' in err
       and 'CH0_QP_MIN=9 is not valid' in err and 'CH1_QP_MAX=52 is not valid' in err
       and 'CH2' not in err and 'KBPSX' not in err and 'CH0_FPS' not in err,
       'encoder: out of range, malformed, unknown mode (incl. CH1_FPS, QP): defaults kept, each logged; other keys ignored')
    rc, out, err = enc('CH0_KBPS=800\nCH0_KBPS=9000\nCH1_FPS=5\nCH1_FPS=99\n')
    ok(out == 'ch0: 800 kbit/s, GOP 60, avbr, QP 30..50\nch1: 500 kbit/s, GOP 60, avbr, 5 fps, QP 26..48\n', 'encoder: a later bad line does not undo an earlier good one')

    # fake-source rate check: CH1_FPS=5 delivers 5 fps on /ch1 (18000-tick 90 kHz steps) while /ch0 stays at 15 fps
    write_auth(PW)
    fps_conf = T / 'fps5.conf'
    fps_conf.write_text('CH1_FPS=5\n')
    port_f5 = free_port()
    srv_f5 = subprocess.Popen(BIN + ['-r', str(port_f5), '-a', str(T / 'password'), '-c', str(fps_conf),
                                     '-f', str(fixture0), '-F', str(fixture1)], stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            socket.create_connection(('127.0.0.1', port_f5), timeout=1).close(); break
        except OSError:
            time.sleep(0.05)
    time.sleep(1.0)
    cf1 = Rtsp(port_f5, '/ch1'); cf1.req('DESCRIBE'); cf1.req('DESCRIBE', pw=PW)
    _, hf1, _ = cf1.req('SETUP', cf1.url + '/trackID=0', {'Transport': 'RTP/AVP/TCP;unicast;interleaved=0-1'})
    cf1.req('PLAY', cf1.url + '/', {'Session': hf1['session'].split(';')[0]})
    pk_f5 = cf1.rtp(2.5)
    cf1.s.close()
    srv_f5.terminate(); srv_f5.wait(10)
    _, gaps_f5, steps_f5, pics_f5 = depacketise(pk_f5)
    ok(gaps_f5 == 0 and steps_f5 <= {17999, 18000, 18001} and 10 <= pics_f5 <= 22,
       f'CH1_FPS=5 fake source: 0 gaps, 90 kHz steps {steps_f5}, {pics_f5} pictures in 2.5 s')

    # restart race: the streamd that holds the port names itself (-p); a second one on the same port (the
    # supervisor and stream-restart starting one each) exits without touching the pid file or the first's live socket
    port6, sock6, pid6 = free_port(), T / 'live6.sock', T / 'serve6.pid'
    pid6.write_text('99999\n')   # a dead streamd's pid, as the hook leaves it while the new one starts
    first = subprocess.Popen(BIN + ['-r', str(port6), '-a', str(T / 'password'), '-l', str(sock6), '-p', str(pid6),
                                    '-f', str(fixture0)], stderr=subprocess.DEVNULL)
    for _ in range(50):
        if pid6.read_text().strip() != '99999':
            break
        time.sleep(0.1)
    named = pid6.read_text().strip()
    ino = sock6.stat().st_ino if sock6.exists() else None
    second = subprocess.run(BIN + ['-r', str(port6), '-a', str(T / 'password'), '-l', str(sock6), '-p', str(pid6),
                                   '-f', str(fixture0)], capture_output=True, text=True, timeout=20)
    u = socket.socket(socket.AF_UNIX)
    try:
        u.connect(str(sock6)); live_ok = True
    except OSError:
        live_ok = False
    u.close()
    # the pid is the streamd's own: a qemu wrapper (ARM run) execs, so Popen's pid is the process too
    ok(named == str(first.pid) and second.returncode == 1 and 'cannot listen on port' in second.stderr
       and pid6.read_text().strip() == str(first.pid) and sock6.stat().st_ino == ino and live_ok
       and not list(T.glob('serve6.pid.*')),
       f'restart race: only the streamd holding the port is in the pid file ({named}/{first.pid}); the loser exits 1 '
       'and leaves the live socket alone')
    first.terminate(); first.wait(10)

    # hardware encoder cleanup on stale startup and after SIGKILL of the encoder child (native dynamic binary only).
    # An LD_PRELOAD mock of /dev/{vmm_userdev,enc,media_process,mem} enforces enc.ko / vmm.ko kernel rules:
    #   - enc/media channel state is global (survives child death); ENC_SETBUF returns 0x81024080 if already inited.
    #   - VMM buffers belong to the opening process's fd; freeing a VMM buffer while a channel is still inited trips
    #     use_after_free (the freed-memory write bug).
    is_native_dyn = (len(BIN) == 1 and os.path.exists(BIN[0])
                     and b'dynamically linked' in subprocess.run(['file', BIN[0]], capture_output=True).stdout)
    if is_native_dyn:
        mock_c = T / 'mock_enc.c'
        mock_so = T / 'mock_enc.so'
        mock_state = T / 'mock_state.bin'
        mock_c.write_text(r'''
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define VMM_ALLOC   0xc0506d0au
#define VMM_MAP     0xc0506d14u
#define ENC_BUFSIZE 0xc0145402u
#define ENC_SETBUF  0xc01c5403u
#define ENC_ATTR    0xc0785405u
#define ENC_RC      0xc06c540cu
#define ENC_RC_DROP 0xc034540fu
#define ENC_START   0xc0045407u
#define ENC_STOP    0xc0045408u
#define ENC_RELEASE 0xc004540au
#define ENC_UNINIT  0xc0105404u
#define VPU_SET_FPS 0xc0086978u
#define VPU_GET_FPS 0xc0086979u
#define MP_BIND     0xc0104d00u
#define MP_UNBIND   0xc0084d02u
#define MP_QUERY    0xc1a04d06u

struct mstate {
    int inited[2], started[2], bound[2];
    uint32_t chan_phys[2];
    int vmm_live[2];
    int vmm_owner_pid;
    int use_after_free;
    int setbuf_busy_err;
    int preclean_uninit;
    int frames;
    uint32_t next_ch;
    uint32_t vpu_fps[2];
    int vpu_set_calls;
    uint32_t rc_fps[2];
    int drop_en[2];
    uint32_t drop_src[2], drop_dst[2];
    uint32_t rc_qp[2][5];   /* init, imin, imax, pmin, pmax */
};

static struct mstate *S;
enum { K_NONE, K_VMM, K_ENC, K_MP, K_MEM, K_ISP };
static int fdkind[1024];
static uint8_t fake_frame_page[4096];
static const uint8_t FAKE_H264[] = {
    0,0,0,1, 0x67, 0x4d, 0x00, 0x1e, 0x9a, 0x64,
    0,0,0,1, 0x68, 0xee, 0x38, 0x80,
    0,0,0,1, 0x65, 0x88, 0x84, 0x00, 0x10
};

static void ensure_state(void)
{
    if (S) return;
    const char *p = getenv("MOCK_STATE");
    if (!p) return;
    int (*real_open)(const char *, int, ...) = dlsym(RTLD_NEXT, "open");
    int fd = real_open(p, O_RDWR | O_CLOEXEC);
    if (fd < 0) return;
    S = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (S == MAP_FAILED) S = 0;
    memcpy(fake_frame_page, FAKE_H264, sizeof FAKE_H264);
}

static int mock_open_common(const char *path, int flags, mode_t mode)
{
    int (*real_open)(const char *, int, ...) = dlsym(RTLD_NEXT, "open");
    ensure_state();
    int k = K_NONE;
    if (path && !strcmp(path, "/dev/vmm_userdev")) k = K_VMM;
    else if (path && !strcmp(path, "/dev/enc")) k = K_ENC;
    else if (path && !strcmp(path, "/dev/media_process")) k = K_MP;
    else if (path && !strcmp(path, "/dev/mem")) k = K_MEM;
    else if (path && !strcmp(path, "/dev/isp")) k = K_ISP;
    if (k == K_NONE) return real_open(path, flags, mode);
    int fd = real_open("/dev/null", O_RDONLY | (flags & O_CLOEXEC));
    if (fd >= 0 && fd < 1024) {
        fdkind[fd] = k;
        if (k == K_VMM && S) S->vmm_owner_pid = (int)getpid();
    }
    return fd;
}

int open(const char *path, int flags, ...)
{
    mode_t mode = 0;
    if (flags & O_CREAT) { va_list ap; va_start(ap, flags); mode = va_arg(ap, mode_t); va_end(ap); }
    return mock_open_common(path, flags, mode);
}
int open64(const char *path, int flags, ...)
{
    mode_t mode = 0;
    if (flags & O_CREAT) { va_list ap; va_start(ap, flags); mode = va_arg(ap, mode_t); va_end(ap); }
    return mock_open_common(path, flags, mode);
}

int close(int fd)
{
    int (*real_close)(int) = dlsym(RTLD_NEXT, "close");
    ensure_state();
    if (fd >= 0 && fd < 1024) {
        if (fdkind[fd] == K_VMM && S && (int)getpid() == S->vmm_owner_pid) {
            for (int ch = 0; ch < 2; ch++) {
                if (S->vmm_live[ch]) {
                    if (S->inited[ch]) S->use_after_free++;
                    S->vmm_live[ch] = 0;
                }
            }
        }
        fdkind[fd] = K_NONE;
    }
    return real_close(fd);
}

void *mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off)
{
    void *(*real_mmap)(void *, size_t, int, int, int, off_t) = dlsym(RTLD_NEXT, "mmap");
    if (fd >= 0 && fd < 1024 && fdkind[fd] == K_MEM) {
        (void)off;
        void *p = real_mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p != MAP_FAILED) memcpy(p, fake_frame_page, len < sizeof fake_frame_page ? len : sizeof fake_frame_page);
        return p;
    }
    return real_mmap(addr, len, prot, flags, fd, off);
}

int ioctl(int fd, unsigned long req, ...)
{
    int (*real_ioctl)(int, unsigned long, ...) = dlsym(RTLD_NEXT, "ioctl");
    va_list ap; va_start(ap, req); void *arg = va_arg(ap, void *); va_end(ap);
    ensure_state();
    int k = (fd >= 0 && fd < 1024) ? fdkind[fd] : K_NONE;
    if (k == K_NONE || !S) return real_ioctl(fd, req, arg);
    uint32_t *w = arg;
    if (k == K_VMM) {
        if (req == VMM_ALLOC) {
            int ch = (strstr((const char *)w + 28, "ch-1") != 0) ? 1 : 0;
            w[0] = 0xa3000000u + (uint32_t)ch * 0x400000u;
            S->vmm_live[ch] = 1;
            return 0;
        }
        if (req == VMM_MAP) {
            void *(*real_mmap)(void *, size_t, int, int, int, off_t) = dlsym(RTLD_NEXT, "mmap");
            size_t mlen = (w[3] + 0xfffu) & ~0xfffu;
            void *p = real_mmap(0, mlen, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
            if (p == MAP_FAILED) return -1;
            w[5] = (uint32_t)(uintptr_t)p;
            return 0;
        }
    } else if (k == K_ENC) {
        uint32_t ch = w[0];
        if (ch >= 2) return -1;
        if (req == ENC_BUFSIZE) { w[1] = ch ? 0x80000u : 0x54dc00u; return 0; }
        if (req == ENC_SETBUF) {
            if (S->inited[ch]) { S->setbuf_busy_err++; return (int)0x81024080u; }
            S->inited[ch] = 1; S->chan_phys[ch] = w[1]; return 0;
        }
        if (req == ENC_ATTR || req == ENC_RELEASE) return S->inited[ch] ? 0 : (int)0x81024081u;
        if (req == ENC_RC) {
            if (!S->inited[ch]) return (int)0x81024081u;
            S->rc_fps[ch] = w[12];
            for (int k = 0; k < 5; k++) S->rc_qp[ch][k] = w[5 + k];
            S->drop_en[ch] = 0;   /* models fh_rc_Init zeroing drop state */
            return 0;
        }
        if (req == ENC_RC_DROP) {
            if (!S->inited[ch]) return (int)0x81024081u;
            S->drop_src[ch] = w[1]; S->drop_en[ch] = (int)w[2]; S->drop_dst[ch] = w[3];
            return 0;
        }
        if (req == ENC_START) { if (!S->inited[ch]) return (int)0x81024081u; S->started[ch] = 1; return 0; }
        if (req == ENC_STOP) { if (!S->inited[ch]) return (int)0x8102400fu; S->started[ch] = 0; return 0; }
        if (req == ENC_UNINIT) {
            if (!S->inited[ch]) return (int)0x81024081u;
            S->inited[ch] = 0; S->started[ch] = 0; S->chan_phys[ch] = 0; S->drop_en[ch] = 0; S->preclean_uninit++; return 0;
        }
    } else if (k == K_ISP) {
        uint32_t ch = w[0];
        if (ch >= 2) return -1;
        if (req == VPU_GET_FPS) { w[1] = S->vpu_fps[ch]; return 0; }
        if (req == VPU_SET_FPS) { S->vpu_fps[ch] = w[1]; S->vpu_set_calls++; return 0; }
    } else if (k == K_MP) {
        if (req == MP_BIND) { uint32_t ch = w[3]; if (ch < 2) S->bound[ch] = 1; return 0; }
        if (req == MP_UNBIND) {
            uint32_t ch = w[1];
            if (ch < 2 && S->bound[ch]) { S->bound[ch] = 0; return 0; }
            return -1;
        }
        if (req == MP_QUERY) {
            usleep(40000);
            uint32_t ch = S->next_ch++ & 1;
            if (!S->bound[ch] || !S->started[ch]) return -1;
            uint32_t phys = S->chan_phys[ch];
            w[3] = ch; w[4] = 3; w[5] = 2;
            w[6] = phys; w[8] = sizeof FAKE_H264;
            w[10] = (uint32_t)(1000000 + S->frames * 66667);
            w[12 + 1] = phys;      w[12 + 3] = 10;
            w[12 + 5] = phys + 10; w[12 + 7] = 8;
            w[12 + 9] = phys + 18; w[12 + 11] = 9;
            S->frames++;
            return 0;
        }
    }
    return -1;
}
''')
        subprocess.run(['cc', '-shared', '-fPIC', '-O1', '-o', str(mock_so), str(mock_c), '-ldl'], check=True)
        # Pre-seed stale initialized/started/bound channels (as left by a previously SIGKILLed streamd)
        # struct mstate: 6i 2I 2i 6i (64B) + 2I i 2I 2i 2I 2I (44B) + 10I (40B) = 148B
        MSTATE_FMT = '<6i2I2i6i2Ii2I2i2I2I10I'
        init_state = struct.pack(MSTATE_FMT,
                                 1, 1, 1, 1, 1, 1, 0xa3000000, 0xa3400000, 0, 0, 0, 0, 0, 0, 0, 0,
                                 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        mock_state.write_bytes(init_state + b'\0' * (4096 - len(init_state)))
        def read_mstate():
            return struct.unpack(MSTATE_FMT, mock_state.read_bytes()[:struct.calcsize(MSTATE_FMT)])
        port7 = free_port()
        log7 = open(T / 'log7', 'w+')
        srv7 = subprocess.Popen(BIN + ['-r', str(port7), '-a', str(T / 'password')], stderr=log7,
                                env={**os.environ, 'LD_PRELOAD': str(mock_so), 'MOCK_STATE': str(mock_state)})
        for _ in range(60):
            st = read_mstate()
            if st[14] >= 6:
                break
            time.sleep(0.1)
        st1 = read_mstate()
        ok(st1[14] >= 6 and st1[12] == 0 and st1[13] >= 2 and st1[10] == srv7.pid and st1[11] == 0
           and st1[18] == 0 and st1[20] == (15 | (1 << 16)) and st1[22] == 0,
           f'stale startup & default 15 fps: pre-clean uninits={st1[13]}, setbuf_err={st1[12]}, vmm_owner=parent({st1[10]}/{srv7.pid}), uaf={st1[11]}, vpu_set={st1[18]}')
        kids7 = subprocess.run(['pgrep', '-P', str(srv7.pid)], capture_output=True, text=True).stdout.split()
        ok(len(kids7) == 1, f'mock encoder child running ({kids7})')
        frames_before = st1[14]
        os.kill(int(kids7[0]), signal.SIGKILL)
        for _ in range(60):
            st = read_mstate()
            if st[14] >= frames_before + 6:
                break
            time.sleep(0.1)
        st2 = read_mstate()
        log7.seek(0); lg7 = log7.read()
        ok(st2[11] == 0 and st2[12] == 0 and st2[14] >= frames_before + 6
           and 'encoder recover uninit ch0 -> 0' in lg7 and 'encoder recover uninit ch1 -> 0' in lg7,
           f'child SIGKILL: parent recovered both channels before freeing VMM (uaf={st2[11]}, setbuf_err={st2[12]}, frames {frames_before}->{st2[14]})')
        srv7.send_signal(signal.SIGTERM)
        rc7 = srv7.wait(10)
        st3 = read_mstate()
        ok(rc7 == 0 and st3[0:6] == (0, 0, 0, 0, 0, 0) and st3[8:10] == (0, 0) and st3[11] == 0,
           f'clean shutdown: all channels and VMM freed cleanly (state={st3[0:6]}, vmm={st3[8:10]}, uaf={st3[11]})')

        # ioctl sequencing on the mock kernel:
        # 1) CH1_FPS=5 (default VPU route): VPU ch1 -> 5/1, RC word 12 -> 5/1, no enc drop
        # 2) CH1_FPS=5 with STREAMD_FPS_MODE=enc (no reboot): VPU ch1 restored to 15/1, RC word 12 -> 15/1,
        #    ENC_RC_DROP issued *after* ENC_RC so drop_en[1] stays 1 (src 15/1 -> dst 5/1)
        # 3) CH1_FPS=15 (VPU route, no reboot): VPU ch1 stays 15/1, RC word 12 -> 15/1, drop_en[1] == 0
        def run_mock_fps(conf_txt, extra_env=None):
            cf = T / 'mock_fps.conf'
            cf.write_text(conf_txt)
            st0 = read_mstate()
            f0 = st0[14]
            p = subprocess.Popen(BIN + ['-r', str(free_port()), '-a', str(T / 'password'), '-c', str(cf)],
                                 stderr=subprocess.DEVNULL,
                                 env={**os.environ, 'LD_PRELOAD': str(mock_so), 'MOCK_STATE': str(mock_state), **(extra_env or {})})
            for _ in range(60):
                st = read_mstate()
                if st[14] >= f0 + 4:
                    break
                time.sleep(0.1)
            st_live = read_mstate()
            p.send_signal(signal.SIGTERM)
            p.wait(10)
            return st_live
        sv5 = run_mock_fps('CH1_FPS=5\n')
        ok(sv5[17] == (5 | (1 << 16)) and sv5[19] == (15 | (1 << 16)) and sv5[20] == (5 | (1 << 16)) and sv5[22] == 0,
           f'VPU route (CH1_FPS=5): vpu_ch1={sv5[17]:#x}, rc_ch0={sv5[19]:#x}, rc_ch1={sv5[20]:#x}, drop_en={sv5[22]}')
        se5 = run_mock_fps('CH1_FPS=5\n', {'STREAMD_FPS_MODE': 'enc'})
        ok(se5[17] == (15 | (1 << 16)) and se5[20] == (15 | (1 << 16)) and se5[22] == 1
           and se5[24] == (15 | (1 << 16)) and se5[26] == (5 | (1 << 16)),
           f'enc-drop route (STREAMD_FPS_MODE=enc): vpu_ch1={se5[17]:#x}, rc_ch1={se5[20]:#x}, drop_en={se5[22]}, src={se5[24]:#x}, dst={se5[26]:#x}')
        sv15 = run_mock_fps('CH1_FPS=5\n')   # re-throttle VPU to 5/1, then restore 15/1 without reboot
        sv15 = run_mock_fps('CH1_FPS=15\n')
        ok(sv15[17] == (15 | (1 << 16)) and sv15[20] == (15 | (1 << 16)) and sv15[22] == 0
           and sv15[27:32] == (35, 26, 48, 26, 48) and sv15[32:37] == (35, 26, 48, 26, 48),
           f'VPU route restore 5->15 & default QP 26..48: vpu_ch1={sv15[17]:#x}, qp0={sv15[27:32]}, qp1={sv15[32:37]}')
        sqp = run_mock_fps('CH0_KBPS=3000\nCH1_KBPS=256\n')
        ok(sqp[27:32] == (35, 22, 44, 22, 44) and sqp[32:37] == (35, 30, 50, 30, 50),
           f'scaled QP in ENC_RC (ch0 3000->22..44, ch1 256->30..50): qp0={sqp[27:32]}, qp1={sqp[32:37]}')
        sqp2 = run_mock_fps('CH0_KBPS=1600\nCH0_QP_MIN=18\nCH0_QP_MAX=32\n')
        ok(sqp2[27:32] == (32, 18, 32, 18, 32),
           f'explicit QP override clamps init_qp into [18, 32]: qp0={sqp2[27:32]}')
finally:
    subprocess.run(['pkill', '-f', str(T)])
    subprocess.run(['rm', '-rf', str(T)])
print('STREAMD-TEST OK' if not FAIL else f'{len(FAIL)} failure(s)')
sys.exit(1 if FAIL else 0)
