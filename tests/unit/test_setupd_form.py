#!/usr/bin/env python3
"""Host test of `parapet-setupd setup`: captive-portal DNS + redirect, the network list, the single setup form,
validation and the candidate files.

  tests/unit/test_setupd_form.py [WRAPPER...] BINARY   (tests/unit/test_setupd.sh natively; tools/build/build-tools.sh: qemu-arm-static
                                               firmware/out/parapet-setupd). Prints SETUPD-FORM-TEST OK.

The candidate wpa_supplicant.conf must be byte-identical to tests/fixtures/prepare_v0_settings.profile_files() for the same
network and password, which also checks the camera-side PBKDF2 against Python's hashlib. The page asks for the
Wi-Fi network, password, camera name and time zone; the rest of the profile must already be saved. Test values
only: no real network names or keys.
"""
import base64, hashlib, os, re, socket, stat, struct, subprocess, sys, tempfile, time, urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'fixtures'))
from prepare_v0_settings import profile_files  # noqa: E402
from cdp_mini import chromium  # noqa: E402

BIN = sys.argv[1:]
MAC = '02:00:00:00:ab:cd'
KEYBLOB = b'\0\0\0\x0bssh-ed25519\0\0\0\x20' + bytes(range(1, 33))
KEY = 'ssh-ed25519 ' + base64.b64encode(KEYBLOB).decode()
fails = []

# wpa_cli scan_results as setup.sh stores it (SSIDs escaped like wpa_supplicant's printf_encode)
SCAN = '\n'.join([
    'bssid / frequency / signal level / flags / ssid',
    'aa:00:00:00:00:01\t2437\t-71\t[WPA2-PSK-CCMP][ESS]\tlab-good',
    'aa:00:00:00:00:02\t2462\t-48\t[WPA2-PSK-CCMP][WPS][ESS]\tlab-good',          # same name: one entry, best signal
    'aa:00:00:00:00:03\t5180\t-30\t[WPA2-PSK-CCMP][ESS]\tlab-5ghz',               # 5 GHz: not listed
    'aa:00:00:00:00:04\t2412\t-60\t[WPA2-PSK-CCMP][ESS]\t',                       # hidden: not listed
    'aa:00:00:00:00:05\t2412\t-80\t[WPA2-PSK+SAE-CCMP][ESS]\tCaf\\xc3\\xa9 \\"Net\\" <b>x</b>',
    'aa:00:00:00:00:06\t2412\t-40\t[ESS]\tlab-open',                               # open: shown, not selectable
    'aa:00:00:00:00:07\t2412\t-45\t[WPA2-SAE-CCMP][ESS]\tlab-wpa3',                # WPA3 only: not selectable
    'aa:00:00:00:00:08\t2412\t-50\t[WPA-PSK-TKIP][ESS]\tlab-wpa1',                 # WPA1/TKIP: not selectable
    'aa:00:00:00:00:09\t2412\t-66\t[WPA2-PSK-CCMP][ESS]\tbad\\qescape',            # unknown escape: dropped
    '',
])
CAFE = 'Café "Net" <b>x</b>'


def hx(name):
    return name.encode().hex()


def ok(cond, msg):
    if not cond:
        fails.append(msg)
        print('FAIL:', msg)


def free_port():
    s = socket.socket(); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); return p


SERVERS = []   # killed in the final cleanup, so an exception never leaves one running


class Server:
    def __init__(self, saved, note=None, scan=None, dns=0, env=None):
        self.out = Path(tempfile.mkdtemp(dir=T))
        self.port = free_port()
        extra = [str(note or T / 'no-note')] + ([str(scan)] if scan else [])
        args = BIN + ['setup', '127.0.0.1', str(self.port), str(saved), str(self.out), MAC] + extra
        self.log = open(self.out.parent / f'log.{self.port}', 'w+')
        self.p = subprocess.Popen(args, stderr=self.log, env={**os.environ, 'SETUPD_DNS_PORT': str(dns), **(env or {})})
        SERVERS.append(self.p)
        for _ in range(100):
            try:
                socket.create_connection(('127.0.0.1', self.port), timeout=1).close(); return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError('server did not start')

    def req(self, raw):
        s = socket.create_connection(('127.0.0.1', self.port), timeout=10); s.sendall(raw); out = b''
        while True:
            try:
                b = s.recv(65536)
            except ConnectionResetError:
                break
            if not b:
                break
            out += b
        s.close()
        head, _, body = out.partition(b'\r\n\r\n')
        return (int(head.split()[1]) if head else 0), body.decode('utf-8', 'replace')

    def get(self, path='/', host='127.0.0.1'):
        return self.req(f'GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n'.encode())

    def raw_head(self, path, host):
        s = socket.create_connection(('127.0.0.1', self.port), timeout=10)
        s.sendall(f'GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n'.encode()); out = b''
        while (b := s.recv(65536)):
            out += b
        s.close()
        return out.partition(b'\r\n\r\n')[0].decode()

    def post(self, fields, raw=None, path='/save'):
        body = raw if raw is not None else urllib.parse.urlencode(fields).encode()
        return self.req(f'POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/x-www-form-urlencoded\r\n'
                        f'Content-Length: {len(body)}\r\n\r\n'.encode() + body)

    def files(self):
        d = self.out / 'new'
        return {p.name: p.read_bytes() for p in d.iterdir()} if d.is_dir() else None

    def stop(self):
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait(5)
        self.log.seek(0)
        return self.log.read()


def wpa(ssid, psk):
    return profile_files('192.0.2.106/24', '192.0.2.102', 23991, keyfile, ssid, psk)['wpa_supplicant.conf']


T = Path(tempfile.mkdtemp(prefix='parapet-test-setupd-form.'))
try:
    keyfile = T / 'test.pub'; keyfile.write_text(KEY + ' user@example.invalid\n')
    saved = T / 'saved'; saved.mkdir()
    saved_wpa = b'ctrl_interface=/tmp/parapet/wpa\nnetwork={\n    ssid=74657374\n    psk=' + b'ab' * 32 + b'\n}\n'
    (saved / 'wpa_supplicant.conf').write_bytes(saved_wpa)
    (saved / 'network.conf').write_text('ADDRESS=192.0.2.106\nNETMASK=255.255.255.0\n')   # v0-v2 file: ignored now
    (saved / 'stream.conf').write_text('CLIENT=192.0.2.102\nFLAGS=23991\n')
    (saved / 'authorized_keys').write_text(KEY + ' user@example.invalid\n')
    (saved / 'password').write_text('SHADOW=$6$saltsaltsaltsalt$hash\nRTSP_USER=parapet\nRTSP_REALM=parapet\nRTSP_HA1=ca4b35be5e3fe19c5ecd02a2eff3a531\nRTSP_PASS=stream-only\n')   # a set password
    base = T / 'base'; base.mkdir()                       # install files only: no Wi-Fi yet (a fresh camera)
    for n in ('stream.conf', 'authorized_keys'):
        (base / n).write_bytes((saved / n).read_bytes())
    empty = T / 'empty'; empty.mkdir()
    scan = T / 'scan.txt'; scan.write_text(SCAN)
    note = T / 'note'; note.write_text('Wi-Fi network not found <script>\n')
    PSK = 'p@ss w0rd&=+%~"'

    # --- captive portal: another Host (a phone's connectivity check) is sent to the page; our address gets the form
    srv = Server(saved, note, scan)
    for path, host in (('/generate_204', 'connectivitycheck.gstatic.com'), ('/hotspot-detect.html', 'captive.apple.com'),
                       ('/', 'example.com:80')):
        head = srv.raw_head(path, host)
        ok(head.startswith('HTTP/1.0 302') and f'Location: http://127.0.0.1:{srv.port}/' in head, f'{host}{path} redirected')
    st, page = srv.get('/generate_204', host=f'127.0.0.1:{srv.port}')
    ok(st == 200 and 'Parapet-Setup-ABCD' in page and MAC in page, 'form on any path of our address, suffix + MAC shown')
    st, page = srv.req(b'GET /x HTTP/1.0\r\n\r\n')
    ok(st == 200 and 'name="psk"' in page, 'no Host header (HTTP/1.0): the form')
    ok(page.count('class="net ok"') == 2 and f'value="{hx("lab-good")}"' in page and f'value="{hx(CAFE)}"' in page,
       'two usable networks listed (duplicate merged, WPA2/WPA3 transition usable)')
    ok(page.index(hx('lab-good')) < page.index(hx(CAFE)), 'usable networks sorted by signal')
    ok('Café &quot;Net&quot; &lt;b&gt;x&lt;/b&gt;' in page and '<b>x</b>' not in page, 'escaped name decoded and shown safely')
    ok('lab-5ghz' not in page and 'bad' not in page.split('Enter network name manually')[0].split('<h2>Wi-Fi network</h2>')[1].replace('lab-good', ''),
       '5 GHz, hidden and badly escaped entries not listed')
    ok('lab-open <small>(open network: not supported)' in page and 'lab-wpa3 <small>(needs WPA2-Personal' in page
       and 'lab-wpa1 <small>(needs WPA2-Personal' in page, 'unsupported networks shown, not selectable')
    ok(page.count('type="radio" disabled') == 3, 'three disabled entries')
    ok('value="other" id="other">' in page, '"Other" offered, not preselected when networks are listed')
    ok('type="text" name="psk"' in page and 'type="password" name="pw"' in page,
       'Wi-Fi starts visible and camera password starts hidden')
    for gone in ('name="camera"', 'name="client"', 'name="key"', 'name="keep"', 'ssh-ed25519', '192.0.2.10'):
        ok(gone not in page, f'not on the page: {gone}')
    ok('name="name" id="name" ' in page and 'value="parapet-abcd"' in page, 'camera name offered, default from the MAC')
    ok('name="tz" id="tz"' in page and 'resolvedOptions().timeZone' in page, 'time zone filled in from the phone')
    ok('action="/save" id="f"' in page and '/review' not in page and 'Save &amp; Connect' in page,
       'one screen, Save & Connect posts straight to /save (no review step)')
    ok('Stay on this hotspot' in page and 'No internet' in page, 'note to stay on the no-internet hotspot')
    ok('id="ttl"' not in page, 'no hotspot countdown without SETUPD_LIMIT')
    ok('<link rel="icon" href="data:image/svg+xml,' in page and '--bg:#0A0A0B' in page and 'prefers-color-scheme:light' in page,
       'Parapet tokens (dark default, light by preference) and an inline favicon')
    ok('id="qw" hidden' in page and 'L.length>5' in page and 'overflow-y:auto' in page,
       'long lists have a filter and a CSS scroll limit')
    st, page2 = srv.get('/favicon.ico'); ok(st == 204 and page2 == '', '/favicon.ico answered 204, no second form')
    head = srv.raw_head('/favicon.svg', '127.0.0.1')
    st, icon = srv.get('/favicon.svg')
    ok(st == 200 and 'Content-Type: image/svg+xml' in head and icon.startswith('<svg') and 'Merlon' not in icon,
       '/favicon.svg served as SVG')
    for old in ('/review', '/edit'):
        st, _ = srv.post({'net': 'other'}, path=old); ok(st == 405, f'{old} gone (405)')
    ok('name="pw" id="pw"' in page and 'placeholder="unchanged"' in page and 'Leave it empty to keep the current password' in page,
       'camera password offered; a saved one is kept when the field is left empty')
    ok('Wi-Fi network not found &lt;script&gt;' in page and 'not found <script>' not in page, 'failure note shown, escaped')
    ok('action="/rescan"' in page and 'Scan again' in page, 'rescan offered')
    st, _ = srv.req(b'PUT /save HTTP/1.0\r\n\r\n'); ok(st == 405, 'PUT refused')
    st, _ = srv.req(b'POST /other HTTP/1.0\r\nContent-Length: 0\r\n\r\n'); ok(st == 405, 'POST elsewhere refused')
    st, _ = srv.req(b'POST /save HTTP/1.0\r\n\r\n'); ok(st == 413, 'POST without length refused')
    st, _ = srv.req(b'POST /save HTTP/1.0\r\nContent-Length: 9000\r\n\r\n'); ok(st == 413, 'oversize form refused')
    # --- invalid input: 400, the form again with the reason, nothing written, server keeps running
    good = {'net': hx('lab-good'), 'ssid': '', 'psk': PSK, 'name': 'Garage-Cam', 'tz': 'America/New_York'}
    bad = [({'net': ''}, 'pick your Wi-Fi network from the list or enter its name manually'),
           ({'net': 'other'}, 'type the name of your Wi-Fi network'),
           ({'net': 'zz'}, 'pick your Wi-Fi network from the list'),
           ({'net': 'abc'}, 'pick your Wi-Fi network from the list'),
           ({'net': 'ab' * 33}, 'pick your Wi-Fi network from the list'),
           ({'net': 'other', 'ssid': 'é' * 17}, '1 to 32 bytes'),
           ({'psk': 'short'}, '8 to 63 printable'),
           ({'psk': 'x' * 64}, '8 to 63 printable'),
           ({'psk': 'tab\there!'}, '8 to 63 printable'),
           ({'keep': '1'}, 'not both'),
           ({'name': ''}, 'camera name must be 1 to 63'),
           ({'name': '-cam'}, 'camera name must be 1 to 63'),
           ({'name': 'cam_1'}, 'camera name must be 1 to 63'),
           ({'name': 'a' * 64}, 'camera name must be 1 to 63'),
           ({'tz': 'America/New York'}, 'time zone must look like'),
           ({'tz': '../etc/passwd'}, 'time zone must look like'),
           ({'tz': '/etc'}, 'time zone must look like'),
           ({'pw': 'short'}, 'camera password must be 8 to 63'),
           ({'pw': 'x' * 64}, 'camera password must be 8 to 63'),
           ({'pw': 'pässwörter'}, 'camera password must be 8 to 63')]
    for change, expect in bad:
        for path in ('/save',):
            st, page = srv.post({**good, **change}, path=path)
            ok(st == 400 and expect in page and 'Please check' in page, f'{path} rejected {change}: {expect}')
    st, page = srv.post({**good, 'psk': 'short'})
    ok('name="psk" id="psk" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" value="short"'
       in page and 'value="garage-cam"' in page and 'value="America/New_York"' in page,
       'after an error the form keeps what was typed (the password too: only the sender sees it)')
    st, page = srv.post({**good, 'psk': 'short'})
    ok(f'value="{hx("lab-good")}" checked>' in page, 'the picked network stays selected after an error')
    st, page = srv.post({'mask': '1', **good, 'psk': 'short'})
    ok(st == 400 and 'type="password" name="psk"' in page, 'a hidden Wi-Fi password stays hidden on a validation error')
    st, page = srv.post(None, raw=b'net=other&ssid=a%zzb&psk=12345678')
    ok(st == 400, 'bad %-escape rejected')
    st, page = srv.post(None, raw=b'net=other&ssid=ab&psk=1234%005678')
    ok(st == 400, 'NUL in a field rejected')
    ok(srv.files() is None and srv.p.poll() is None, 'nothing written after invalid input; still serving')

    # --- a listed network: byte-identical to the host tool, only the Wi-Fi file, 0600; nothing secret logged
    st, page = srv.post({**good, 'net': hx(CAFE)})
    ok(st == 200 and 'id="connecting"' in page and 'tries <b>Café &quot;Net&quot; &lt;b&gt;x&lt;/b&gt;</b>' in page
       and 'p@ss' not in page, 'listed network accepted, its name shown escaped')
    ok('http://garage-cam.local/' in page and 'router’s device list' in page and MAC in page
       and 'Parapet-Setup-ABCD' in page and 'Streams' in page,
       'success page: the router names the camera; the address comes from the router')
    ok(srv.p.wait(5) == 0, 'server exits 0 after a valid form')
    got = srv.files()
    ok(got == {'wpa_supplicant.conf': wpa(CAFE, PSK), 'camera.conf': b'NAME=garage-cam\nTIMEZONE=America/New_York\n'},
       'wpa_supplicant.conf byte-identical to prepare_v0_settings; camera.conf with the name and time zone')
    ok(all(stat.S_IMODE(os.stat(srv.out / 'new' / n).st_mode) == 0o600 for n in got), 'candidate files are 0600')
    ok(not (srv.out / 'new.tmp').exists(), 'no temporary directory left')
    log = srv.stop()
    ok('POST /save 200: candidate saved (new Wi-Fi, camera name)' in log and '5 networks in range' in log, 'save + scan logged (5 listed, 2 usable)')
    ok('Caf' not in log and 'p@ss' not in log and 'w0rd' not in log and 'lab-good' not in log,
       'no Wi-Fi name or password in the log')
    ok('GET /favicon.ico 204' in log and '302' in log, 'favicon and redirects logged')

    # --- typed name: with "Other", and without any radio (no JavaScript, nothing picked)
    for fields in ({'net': 'other', 'ssid': 'Lab Typed', 'psk': PSK}, {'ssid': 'Lab Typed', 'psk': PSK}):
        srv = Server(saved, scan=scan)
        st, _ = srv.post(fields)
        ok(st == 200 and srv.p.wait(5) == 0 and srv.files() == {'wpa_supplicant.conf': wpa('Lab Typed', PSK)},
           f'typed network name accepted ({sorted(fields)})')
        srv.stop()
    # a listed network wins over a name left in the Other field
    srv = Server(saved, scan=scan)
    srv.post({'net': hx('lab-good'), 'ssid': 'left over', 'psk': PSK})
    ok(srv.p.wait(5) == 0 and srv.files() == {'wpa_supplicant.conf': wpa('lab-good', PSK)}, 'picked network wins')
    srv.stop()

    # --- test field keep=1: the saved file copied unchanged
    srv = Server(saved)
    st, _ = srv.post({'keep': '1', 'ssid': '', 'psk': ''})
    ok(st == 200 and srv.p.wait(5) == 0 and srv.files() == {'wpa_supplicant.conf': saved_wpa},
       'keep copies the saved file; no name sent: no camera.conf (the saved one stays)')
    ok('(kept Wi-Fi)' in srv.stop(), 'kept logged')

    # --- fresh camera with its install files (no Wi-Fi yet), no scan file: Other preselected; 64-hex key as given
    srv = Server(base)
    st, page = srv.get()
    ok('No 2.4 GHz networks were found' in page and 'value="other" id="other" checked>' in page, 'no scan: Other preselected')
    st, _ = srv.post({'keep': '1'})
    ok(st == 400, 'keep refused without a saved network')
    hexpsk = 'AB' * 16 + '0f' * 16
    st, page = srv.post({'net': 'other', 'ssid': 'Lab', 'psk': hexpsk})
    ok(st == 400 and 'choose a camera password' in page, 'fresh camera: a password is required')
    st, page = srv.get()
    ok('placeholder="unchanged"' not in page and 'Leave it empty' not in page, 'fresh camera: no "unchanged" password')
    CPW = 'Camera pw: "1" & 2'
    st, _ = srv.post({'net': 'other', 'ssid': 'Lab', 'psk': hexpsk, 'pw': CPW})
    ok(st == 200 and srv.p.wait(5) == 0, 'fresh camera with a 64-hex key and a password accepted')
    got = srv.files()
    pwf = dict(l.split('=', 1) for l in got['password'].decode().splitlines())
    salt = pwf['SHADOW'].split('$')[2]
    want = subprocess.run(['openssl', 'passwd', '-6', '-salt', salt, '-stdin'], input=CPW, capture_output=True, text=True).stdout.strip()
    ok(sorted(pwf) == ['RTSP_HA1', 'RTSP_PASS', 'RTSP_REALM', 'RTSP_USER', 'SHADOW'] and len(salt) == 16 and pwf['SHADOW'] == want,
       'password file: root SHA-512 crypt hash (checked with openssl), random 16-character salt')
    ok(pwf.get('RTSP_USER') == 'parapet' and pwf.get('RTSP_REALM') == 'parapet'
       and re.fullmatch(r'[a-z2-9]{4}(-[a-z2-9]{4}){3}', pwf.get('RTSP_PASS', ''))
       and pwf['RTSP_PASS'] != CPW
       and pwf['RTSP_HA1'] == hashlib.md5(f'parapet:parapet:{pwf["RTSP_PASS"]}'.encode()).hexdigest()
       and CPW.encode() not in got['password'],
       'password file: dedicated parapet RTSP credentials generated separately; admin password never stored')
    ok(stat.S_IMODE(os.stat(srv.out / 'new' / 'password').st_mode) == 0o600, 'password file is 0600')
    ok(got and f'psk={hexpsk.lower()}\n'.encode() in got['wpa_supplicant.conf'] and b'ssid=4c6162\n' in got['wpa_supplicant.conf'],
       '64-hex key used as the PSK')
    srv.stop()
    # IEEE 802.11i-2004 H.4 test vector through the full path: "password" / "IEEE"
    srv = Server(base)
    srv.post({'net': 'other', 'ssid': 'IEEE', 'psk': 'password', 'pw': 'camera-password'})
    got = srv.files(); srv.stop()
    ok(got and b'psk=f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e\n' in got['wpa_supplicant.conf'],
       '802.11i PSK test vector')

    # --- a saved camera.conf: its name and time zone prefilled; keeping it with a new Wi-Fi writes the same bytes
    named = T / 'named'; named.mkdir()
    for n in ('stream.conf', 'authorized_keys', 'wpa_supplicant.conf', 'password'):
        (named / n).write_bytes((saved / n).read_bytes())
    (named / 'camera.conf').write_bytes(b'NAME=porch\nTIMEZONE=Europe/London\n')
    srv = Server(named, scan=scan)
    st, page = srv.get()
    ok('value="porch"' in page and 'value="Europe/London"' in page, 'saved name and time zone prefilled')
    srv.post({**good, 'name': 'porch', 'tz': 'Europe/London'})
    ok(srv.p.wait(5) == 0 and srv.files()['camera.conf'] == (named / 'camera.conf').read_bytes(), 'same values: same file')
    srv.stop()

    # --- captive-portal DNS: every A query answered with our address; others get no records; junk is ignored
    dport = free_port()
    srv = Server(saved, scan=scan, dns=dport)
    def dns(qname, qtype=1, raw=None):
        q = raw or (struct.pack('>HHHHHH', 0x1234, 0x0100, 1, 0, 0, 0)
                    + b''.join(bytes([len(l)]) + l.encode() for l in qname.split('.')) + b'\0' + struct.pack('>HH', qtype, 1))
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(1)
        u.sendto(q, ('127.0.0.1', dport))
        try:
            return u.recv(600)
        except socket.timeout:
            return None
        finally:
            u.close()
    r = dns('connectivitycheck.gstatic.com')
    ok(r and r[:2] == b'\x12\x34' and r[2] & 0x80 and r[3] & 0xf == 0 and r[6:8] == b'\0\1'
       and r.endswith(b'\xc0\x0c\0\1\0\1\0\0\0\x0a\0\x04' + bytes([127, 0, 0, 1])), 'A query: our address')
    r = dns('captive.apple.com', qtype=28)
    ok(r and r[6:8] == b'\0\0' and r[3] & 0xf == 0, 'AAAA query: no records, no error')
    ok(dns('', raw=b'\x12\x34\x81\x80' + bytes(8)) is None and dns('', raw=b'\x00') is None, 'responses and junk ignored')
    st, _ = srv.get()
    ok(st == 200 and 'DNS on' in srv.stop(), 'web and DNS served together')

    # --- setup mode with a saved profile: the page counts down to the hotspot's close
    srv = Server(saved, scan=scan, env={'SETUPD_LIMIT': '600'})
    st, page = srv.get()
    m = re.search(r'id="ttl" data-s="(\d+)"><b>This hotspot closes in about (\d+) min</b>', page)
    ok(st == 200 and m and 595 <= int(m[1]) <= 600 and m[2] == '10', f'countdown from SETUPD_LIMIT ({m and m.groups()})')
    srv.stop()
    srv = Server(saved, scan=scan, env={'SETUPD_LIMIT': '1'})
    time.sleep(1.5); st, page = srv.get()
    ok('data-s="0"' in page, 'countdown does not go below zero')
    srv.stop()

    # --- v5: nothing else needed: an empty profile (no SSH key, no stream settings) is set up from the page alone
    srv = Server(empty, scan=scan)
    st, page = srv.get()
    ok(st == 200 and 'not ready' not in page and 'name="psk"' in page and 'name="pw"' in page, 'empty profile: the form')
    st, page = srv.post({'net': hx('lab-good'), 'psk': PSK, 'pw': 'only-a-password'})
    ok(st == 200 and srv.p.wait(5) == 0 and sorted(srv.files()) == ['password', 'wpa_supplicant.conf'],
       'empty profile: Wi-Fi + password saved, no SSH key needed')
    log = srv.stop()
    ok('only-a-password' not in log and '(new Wi-Fi, password)' in log, 'password saved, not logged')

    # The strongest matching access point can be the last one in a busy scan.
    crowded = T / 'crowded.txt'
    crowded.write_text(SCAN + ''.join(
        f'aa:11:00:00:00:{i:02x}\t2437\t-{60+i%30}\t[WPA2-PSK-CCMP][ESS]\tGarden {i}\n' for i in range(42)
    ) + 'aa:11:00:00:00:fe\t2412\t-34\t[WPA2-PSK-CCMP][ESS]\tLate arrival\n'
        'aa:11:00:00:00:ff\t2412\t-31\t[WPA2-PSK-CCMP][ESS]\tGarden 1\n')
    srv = Server(empty, scan=crowded)
    st, page = srv.get()
    ok(st == 200 and page.count('class="net ok"') == 40 and page.count(hx('Garden 1') + '"') == 1
       and page.index(hx('Garden 1') + '"') < page.index(hx('Late arrival')) < page.index(hx('lab-good')),
       'late and duplicate strong signals move to the top of a full setup list')
    cr, browser = chromium(T / 'profile')
    try:
        browser.call('Emulation.setDeviceMetricsOverride', width=320, height=700, deviceScaleFactor=1, mobile=True)
        browser.call('Page.navigate', url=f'http://127.0.0.1:{srv.port}/')
        for _ in range(60):
            if browser.js("!!document.querySelector('#q')?.oninput"):
                break
            time.sleep(.1)
        ok(browser.js("""(()=>{
            const el=id=>document.getElementById(id), list=el('networks'), q=el('q')
            if(!q.offsetWidth || list.clientHeight>216 || list.scrollHeight<=list.clientHeight ||
                document.documentElement.scrollWidth>innerWidth) return false
            q.value='absent';q.oninput()
            if(!el('none').offsetHeight || !el('other').offsetHeight)return false
            q.value='LATE';q.oninput()
            list.querySelector('.ok:not([hidden])').click()
            return !el('picker').offsetHeight && el('choice').firstChild.textContent==='Late arrival' &&
                el('psk').getBoundingClientRect().bottom < innerHeight
        })()"""), 'phone setup filters and collapses a crowded list, leaving the password in reach')
        ok(browser.js("""(()=>{
            const field=id=>document.getElementById(id), f=field('f'), wifi=field('psk'), pw=field('pw')
            if (wifi.type!=='text'||pw.type!=='password'||!wifi.required||!pw.required)return false
            const toggle=wifi.nextElementSibling
            toggle.click()
            if(wifi.type!=='password'||pw.type!=='password'||toggle.textContent!=='Show'||new FormData(f).get('mask')!=='1')return false
            pw.nextElementSibling.click()
            if(pw.type!=='text'||wifi.type!=='password')return false
            pw.nextElementSibling.click()
            toggle.click()
            const name=field('name')
            name.value='-porch';name.oninput()
            if(name.validity.valid||field('address').textContent.includes('.local'))return false
            name.value='Front-Door';name.oninput()
            wifi.value='test-key';pw.value='camera-secret'
            return f.checkValidity() && wifi.type==='text' && pw.type==='password' &&
                field('address').textContent.includes('http://front-door.local/') &&
                new FormData(f).get('pw')==='camera-secret'
        })()"""), 'independent password controls and live camera address preview')
        for width, theme in ((390, 'dark'), (320, 'light'), (768, 'light')):
            browser.call('Emulation.setDeviceMetricsOverride', width=width, height=844, deviceScaleFactor=1, mobile=True)
            browser.call('Emulation.setEmulatedMedia', features=[{'name': 'prefers-color-scheme', 'value': theme}])
            ok(browser.js("""document.documentElement.scrollWidth<=innerWidth &&
                [...document.querySelectorAll('.secret button, #go')].every(b=>b.offsetHeight>=44)"""),
               f'{width}px {theme} form fits with touch targets')
        browser.call('Emulation.setDeviceMetricsOverride', width=320, height=700, deviceScaleFactor=1, mobile=True)
        ok(browser.js("new FormData(document.getElementById('f')).get('net')") == hx('Late arrival'),
           'collapsed setup choice still posts the original network bytes')
        ok(browser.js("""(()=>{
            const el=id=>document.getElementById(id)
            el('choice').click()
            if(el('q').value || !el('networks').offsetHeight)return false
            el('other').click()
            el('ssid').value='Hidden network'
            const data=new FormData(el('f'))
            document.querySelector('summary').click()
            return data.get('net')==='other' && data.get('ssid')==='Hidden network' &&
                document.querySelector('details button').form===el('rescan') && el('go').form===el('f')
        })()"""), 'manual setup and hotspot rescan stay separate from Save & Connect')
    finally:
        cr.terminate()
        cr.wait(10)
    srv.stop()

    # --- rescan: marker file, server exits 0, no candidate
    srv = Server(saved, scan=scan)
    st, page = srv.post(None, raw=b'', path='/rescan')
    ok(st == 200 and 'Scanning for networks' in page and srv.p.wait(5) == 0, 'rescan answered, server exits 0')
    ok((srv.out / 'rescan').is_file() and srv.files() is None, 'rescan marker written, no candidate')
    ok('POST /rescan 200' in srv.stop(), 'rescan logged')

    # usage errors
    for args in (['setup', '127.0.0.1', '1', str(saved), str(T / 'missing'), MAC], ['setup', '127.0.0.1', '1', str(saved), str(T), 'bad']):
        ok(subprocess.run(BIN + args, capture_output=True).returncode == 2, f'usage refused: {args[-2:]}')
finally:
    for p in SERVERS:
        if p.poll() is None:
            p.kill()
    subprocess.run(['rm', '-rf', str(T)])
if fails:
    print(f'{len(fails)} failure(s)'); sys.exit(1)
print('SETUPD-FORM-TEST OK')
