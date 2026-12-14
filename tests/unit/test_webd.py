#!/usr/bin/env python3
"""Host test of parapet-webd (the camera dashboard, firmware v6-v7): login, sessions, CSRF, toggles, SSH keys,
password change, reboot, limits, the live view hand-over to parapet-streamd (a fake one here).

  tests/unit/test_webd.py BINARY...      (e.g. a native build, or qemu-arm-static firmware/out/parapet-webd)

Runs the server on 127.0.0.1 with scratch ROM/RUN/APP directories and a fake hook that records its calls.
Prints WEBD-TEST OK on success.
"""
import hashlib, http.client, json, os, re, socket, stat, subprocess, sys, tempfile, threading, time, urllib.parse
from pathlib import Path

BIN = sys.argv[1:]
if not BIN:
    sys.exit(__doc__)
T = Path(tempfile.mkdtemp(prefix='parapet-test-webd.'))
FAIL = []


def ok(cond, msg):
    print(('ok   ' if cond else 'FAIL ') + msg)
    if not cond:
        FAIL.append(msg)


def free_port():
    s = socket.socket(); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); return p


def pwfile(pw):
    salt = 'abcdefghijklmnop'
    h = subprocess.run(['openssl', 'passwd', '-6', '-salt', salt, '-stdin'], input=pw, capture_output=True,
                       text=True, check=True).stdout.strip()
    return f'SHADOW={h}\nRTSP_USER=parapet\nRTSP_REALM=parapet\nRTSP_HA1=ca4b35be5e3fe19c5ecd02a2eff3a531\nRTSP_PASS=stream-only\n'


def keygen(name):
    k = T / f'key-{name}'
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', name, '-f', str(k)], check=True)
    pub = (T / f'key-{name}.pub').read_text().strip()
    fp = subprocess.run(['ssh-keygen', '-lf', str(T / f'key-{name}.pub')], capture_output=True, text=True).stdout.split()[1]
    return pub, fp


class Server:
    def __init__(self, env=None):
        self.port = free_port()
        self.log = open(T / f'log.{self.port}', 'w+')
        self.p = subprocess.Popen(BIN + ['-r', str(ROM), '-t', str(RUN), '-a', str(APP), '-x', str(HOOK),
                                         '-l', '127.0.0.1', '-p', str(self.port)],
                                  stderr=self.log, env={**os.environ, **(env or {})})
        for _ in range(100):
            try:
                socket.create_connection(('127.0.0.1', self.port), timeout=1).close(); break
            except OSError:
                time.sleep(0.05)

    def req(self, method, path, fields=None, cookie=None, headers=None, raw_body=None):
        c = http.client.HTTPConnection('127.0.0.1', self.port, timeout=30)
        h = {'Host': f'127.0.0.1:{self.port}', **(headers or {})}
        body = raw_body if raw_body is not None else (urllib.parse.urlencode(fields).encode() if fields is not None else None)
        if body is not None:
            h['Content-Type'] = 'application/x-www-form-urlencoded'
        if cookie:
            h['Cookie'] = f'psid={cookie}'
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        out = r.status, {k.lower(): v for k, v in r.getheaders()}, r.read().decode('utf-8', 'replace')
        c.close()
        return out

    def login(self, pw):
        st, h, _ = self.req('POST', '/login', {'pw': pw})
        m = re.match(r'psid=([0-9a-f]{32});', h.get('set-cookie', ''))
        return m.group(1) if st == 303 and m else None

    def token(self, cookie):
        st, _, body = self.req('GET', '/', cookie=cookie)
        m = re.search(r'name="t" value="([0-9a-f]{32})"', body)
        return m.group(1) if m else None

    def stop(self):
        self.p.terminate(); self.p.wait(10)
        self.log.seek(0)
        return self.log.read()


def hooklog():
    f = RUN / 'hook.log'
    return f.read_text().split('\n')[:-1] if f.exists() else []


ROM, RUN, APP = T / 'rom', T / 'run', T / 'app'
HOOK = T / 'hook.sh'
try:
    for d in (ROM, RUN, APP):
        d.mkdir()
    PW = 'camera pw "quoted" & <x>'
    (ROM / 'password').write_text(pwfile(PW)); (ROM / 'password').chmod(0o600)
    (ROM / 'wpa_supplicant.conf').write_text('ctrl_interface=/x\nnetwork={\n\tssid="Example-Home"\n\tpsk=0011\n}\n')
    K1, FP1 = keygen('user@example.invalid')
    (ROM / 'authorized_keys').write_text(K1 + '\n'); (ROM / 'authorized_keys').chmod(0o600)
    (APP / 'VERSION').write_text('parapet v22 test\n')
    (RUN / 'replay.status').write_text('DAYNIGHT=night\nMODE=auto\nIRLED=on\nIRSETTING=auto\nPICTURE=mono\nAE_PCT=91.0\nFRAME=4500\n')
    (RUN / 'streamd.status').write_text('encoder=running\nfps=15.0\nkbps=1320\nch1_fps=15.0\nch1_kbps=410\n'
                                        'rtsp_pending=1\nrtsp_idle=2\nrtsp_rejections=37\n'
                                        'rtsp_clients=5\nch0_rtsp_clients=1\nch1_rtsp_clients=1\nraw_clients=0\n'
                                        'password=set\nclient=rtsp/ch0 10.0.0.5 125\nclient=rtsp/ch1 10.0.0.6 30\n')
    HOOK.write_text('#!/bin/sh\necho "$*" >> "%s/hook.log"\nexit $(cat "%s/hook.rc" 2>/dev/null || echo 0)\n' % (RUN, RUN))
    HOOK.chmod(0o755)

    s = Server()
    # --- logged out
    st, h, body = s.req('GET', '/favicon.svg')
    ok(st == 200 and h.get('content-type') == 'image/svg+xml' and '<svg' in body, 'favicon.svg served logged out')
    st, h, body = s.req('GET', '/favicon.ico')
    ok(st == 204 and body == '', 'favicon.ico returns 204 No Content')
    st, h, body = s.req('GET', '/')
    ok(st == 200 and 'action="/login"' in body and 'Settings' not in body and 'Example-Home' not in body
       and 'Parapet' in body and 'data-mode="dark"' in body and 'currentColor' in body,
       'logged out: Parapet login page only (dark default, monochrome Merlon Lens)')
    ok("frame-ancestors 'none'" in h.get('content-security-policy', '') and h.get('x-frame-options') == 'DENY'
       and h.get('cache-control') == 'no-store', 'security headers')
    ok(h.get('referrer-policy') == 'same-origin', 'Referrer-Policy same-origin (no-referrer makes browsers send Origin: null)')
    st, _, body = s.req('GET', '/status.json')
    ok(st == 401 and json.loads(body) == {'login': True}, 'status.json needs a login')
    st, h, body = s.req('POST', '/login', {'pw': 'wrong-password'})
    ok(st == 403 and 'Wrong password' in body and 'set-cookie' not in h, 'wrong password refused')
    st, h, _ = s.req('POST', '/login', {'pw': PW})
    ck = h.get('set-cookie', '')
    ok(st == 303 and h.get('location') == '/' and re.fullmatch(r'psid=[0-9a-f]{32}; Path=/; HttpOnly; SameSite=Strict', ck),
       'right password: 303 + session cookie (HttpOnly, SameSite=Strict)')
    A = re.match(r'psid=([0-9a-f]{32})', ck).group(1)
    st, _, body = s.req('GET', '/', cookie='0' * 32)
    ok('action="/login"' in body, 'made-up session id: login page')

    # --- the dashboard
    st, h, body = s.req('GET', '/', cookie=A)
    tok = re.search(r'name="t" value="([0-9a-f]{32})"', body).group(1)
    ok(st == 200 and 'Example-Home' in body and 'parapet v22 test' in body and '>night<' in body
       and '>15.0<' in body and '>410<' in body and 'rtsp/ch0 10.0.0.5, 2 min' in body
       and 'rtsp/ch1 10.0.0.6, 0 min' in body and 'rtsp://' in body and 'Shared with root' not in body and 'rtsp://root:' not in body
       and '/ch0</code>' in body and '/ch1</code>' in body and 'of 8 RTSP connections' in body
       and 'data-reading="rtsp_playing">2</span> playing' in body and 'data-reading="rtsp_pending">1<' in body
       and 'data-reading="rtsp_idle">2<' in body and 'data-reading="rtsp_rejections">37<' in body
       and 'data-tab="live"' in body and 'data-tab="settings"' in body and 'data-tab="streams"' in body
       and 'data-tab="status"' in body and 'copy-btn' in body
       and 'id="b-ver"' not in body and 'id="haddr"' not in body and 'role="tooltip"' in body
       and 'Live AJAX' not in body and 'Local Only' not in body and 'LAN Only' not in body
       and 'FH8626V200' not in body and 'Port 22' not in body
       and 'class="rail"' in body and 'data-sub="network"' in body and 'data-sub="net-logs"' in body
       and 'data-sub="net-syslog"' in body and 'data-sub="acc-rtsp"' in body and 'id="l-ram-bar"' not in body
       and '<footer' not in body and 'class="account"' not in body and 'class="bg ' not in body
       and body.count('parapet v22 test') == 1 and 'Use browser time zone' in body and '>NTP servers<' in body
       and 'LAN NTP' not in body and 'data-go="viewers"' not in body and 'id="rtsp"' not in body,
       'dashboard: Inspector 4-tab layout, direct header actions, single firmware version, tooltips, Logs/Syslog, Wi-Fi, ch0/ch1 URLs')
    ok('data-ch="0" class="on">Main' in body and 'data-ch="1">Sub' in body
       and 'href="/ch0.jpg" id="snapshot"' in body and 'download="ch0.jpg"' in body,
       'Live defaults to Main and its JPEG snapshot before browser preferences load')
    ok('user@example.invalid' in body and FP1 in body, f'SSH key listed with its ssh-keygen fingerprint ({FP1})')
    ok(PW not in body and 'SHADOW' not in body and '$6$' not in body and 'psk' not in body, 'no secret on the page')
    for k in ('DAYNIGHT', 'DNSENS', 'IRLED', 'NIGHTPICTURE', 'ORIENTATION', 'FLICKER', 'WHITELIGHT', 'LED', 'SSHPW'):
        ok(f'name="k" value="{k}"' in body, f'setting {k} shown')
    ok('value="auto" class="on">Auto' in body and 'role="switch" aria-label="Spotlight" aria-checked="false"' in body
       and 'value="normal" selected>Normal' in body and 'value="60hz" class="on">60 Hz' in body
       and 'Auto-exposure (AE): 91.0%' in body and 'Auto-Exposure (AE) measures' in body, 'defaults marked + live AE readout + tooltip')
    st_sub, _, b_sub = s.req('GET', '/?m=keyadded', cookie=A)
    ok(st_sub == 200 and 'id="tab-settings" class="tp on"><div class="sw drilled">' in b_sub and 'class="sp on" id="acc-ssh"' in b_sub,
       '/?m=keyadded lands directly on Access -> SSH sub-pane (drilled on mobile)')
    st_sub2, _, b_sub2 = s.req('GET', '/?tab=settings&sub=network', cookie=A)
    ok(st_sub2 == 200 and 'id="tab-settings" class="tp on"><div class="sw drilled">' in b_sub2 and 'class="sp on" id="network"' in b_sub2,
       '/?tab=settings&sub=network lands directly on Network -> Wi-Fi sub-pane (drilled on mobile)')
    st_sub3, _, b_sub3 = s.req('GET', '/?tab=status&sub=net-logs', cookie=A)
    ok(st_sub3 == 200 and 'id="tab-status" class="tp on"><div class="sw drilled">' in b_sub3
       and 'id="log-source"' in b_sub3 and 'class="sp on" id="net-logs"' in b_sub3,
       '/?tab=status&sub=net-logs routes cleanly to Status -> Logs')
    st_sub4, _, b_sub4 = s.req('GET', '/?m=syslogsaved', cookie=A)
    ok(st_sub4 == 200 and 'id="tab-settings" class="tp on"><div class="sw drilled">' in b_sub4 and 'class="sp on" id="net-syslog"' in b_sub4,
       '/?m=syslogsaved routes directly to Settings -> System -> Remote Syslog')
    for code, tab, pane in [('osdsaved','live','text'),('badosd','live','text'),('badenc','streams','enc-card'),
                            ('wifitry','settings','network'),('badnet','settings','network'),('badhost','settings','network'),
                            ('timesaved','settings','net-time'),('tokgen','settings','acc-api'),('rtspgen','settings','acc-rtsp')]:
        st, _, page = s.req('GET', '/?m='+code, cookie=A)
        pane_on = ('id="enc-card"><div' if pane == 'enc-card' else 'id="text" class="ip on"' if pane == 'text' else f'class="sp on" id="{pane}"')
        ok(st == 200 and f'id="tab-{tab}" class="tp on"' in page and pane_on in page, f'{code} lands on {tab} / {pane}')
    st, _, page = s.req('GET', '/?tab=settings&sub=net-lan', cookie=A)
    ok(st == 200 and 'id="tab-settings" class="tp on"' in page and 'class="sp on" id="network"' in page
       and 'Local address' in page and '.local</td>' in page and 'net-lan' not in page and 'Nearby cameras' not in page,
       'old camera list bookmarks open Network with this camera’s local address')
    st, _, body = s.req('GET', '/status.json', cookie=A)
    j = json.loads(body)
    ok(st == 200 and j['ssid'] == 'Example-Home' and j['fps'] == '15.0' and j['kbps'] == '1320'
       and j['ch1_fps'] == '15.0' and j['ch1_kbps'] == '410' and j['rtsp'] == 5
       and j['rtsp_playing'] == 2 and j['rtsp_idle'] == 2 and j['rtsp_pending'] == 1 and j['rtsp_rejections'] == 37
       and j['ch0_rtsp'] == 1 and j['ch1_rtsp'] == 1 and j['daynight'] == 'night'
       and j['whitelight'] == 'off'
       and j['clients'] == ['rtsp/ch0 10.0.0.5, 2 min', 'rtsp/ch1 10.0.0.6, 0 min'] and j['version'] == 'parapet v22 test'
       and j['mem_total_kb'] > 0 and j['rom_total_kb'] > 0 and j['tmp_total_kb'] > 0,
       'status.json (including RAM + /rom + /tmp usage + whitelight)')

    # --- read-only logs & local diagnostics bundle
    (RUN / 'boot.log').write_text('0.50 parapet v44\n1.00 Wi-Fi associated\nSHADOW=$6$leak_should_be_redacted\n')
    (RUN / 'replay.log').write_text('replay: daynight=auto ae=3.1%\n')
    (RUN / 'serve.log').write_text('x' * 30000 + '\nLAST-SERVE-LINE\n')
    (RUN / 'webd.log').write_text('webd: dashboard on 0.0.0.0:80\n')
    (RUN / 'udhcpc.log').write_text('lease 10.0.0.42 obtained\n')
    (RUN / 'dmesg.txt').write_text('[    0.000000] Linux version 4.9.37\n')
    (ROM / 'dropbear_ed25519_host_key').write_text('TOP-SECRET-HOSTKEY-MATERIAL\n')
    ok(s.req('GET', '/logs.txt?src=boot')[0] == 401, 'logs.txt requires login')
    ok(s.req('GET', '/diagnostics.txt')[0] == 401, 'diagnostics.txt requires login')
    st, _, body = s.req('GET', '/logs.txt?src=boot', cookie=A)
    ok(st == 200 and 'Wi-Fi associated' in body and '[redacted]' in body and 'leak_should_be_redacted' not in body,
       'logs.txt?src=boot returns log and redacts secret patterns')
    st, _, body = s.req('GET', '/logs.txt?src=serve', cookie=A)
    ok(st == 200 and len(body) <= 16500 and 'LAST-SERVE-LINE' in body, 'logs.txt?src=serve is bounded tail')
    for src in ('replay', 'webd', 'udhcpc', 'ntp', 'wd', 'dmesg'):
        st, _, body = s.req('GET', f'/logs.txt?src={src}', cookie=A)
        ok(st == 200 and len(body) > 0, f'logs.txt?src={src} returns 200')
    for bad_src in ('../rom/password', 'password', 'wpa_supplicant.conf', 'unknown'):
        st, _, _ = s.req('GET', f'/logs.txt?src={urllib.parse.quote(bad_src)}', cookie=A)
        ok(st == 400, f'logs.txt rejects unknown/secret source: {bad_src}')
    st, h, body = s.req('GET', '/diagnostics.txt', cookie=A)
    ok(st == 200 and 'attachment; filename="parapet-diagnostics.txt"' in h.get('content-disposition', '')
       and '=== PARAPET DIAGNOSTICS' in body and '=== STATUS: streamd.status ===' in body
       and 'LAST-SERVE-LINE' in body and 'Example-Home' in body
       and PW not in body and 'SHADOW=' not in body and '$6$' not in body and 'RTSP_HA1' not in body
       and 'psk=0011' not in body and 'TOP-SECRET-HOSTKEY-MATERIAL' not in body,
       'diagnostics.txt bundles status/logs as download and excludes all secrets')

    # --- network, hostname, Wi-Fi scan & safe commit/rollback, optional static IPv4
    (ROM / 'camera.conf').write_text('TIMEZONE=America/New_York\nNAME=old-cam\n')
    st, h, _ = s.req('POST', '/network/hostname', {'t': tok, 'name': '-bad-'}, cookie=A)
    ok(st == 303 and h.get('location') == '/?m=badhost', 'invalid hostname refused')
    st, h, _ = s.req('POST', '/network/hostname', {'t': tok, 'name': 'Porch-Cam-1'}, cookie=A)
    cc = (ROM / 'camera.conf').read_text()
    ok(st == 303 and h.get('location') == '/?m=hostsaved' and 'NAME=porch-cam-1\n' in cc
       and 'TIMEZONE=America/New_York\n' in cc and hooklog()[-1] == 'hostname porch-cam-1',
       'hostname normalized, saved preserving TIMEZONE, hook called')

    (RUN / 'wifi-status.txt').write_text('bssid=aa:bb:cc:dd:ee:ff\nwpa_state=COMPLETED\n')
    scan_file = RUN / 'wifi-scan.txt'
    scan_header = 'bssid / frequency / signal level / flags / ssid\n'

    def scan():
        st, _, body = s.req('POST', '/network/scan', {'t': tok}, cookie=A, headers={'Accept': 'application/json'})
        return st, json.loads(body)

    for rows in ('', 'aa:00:00:00:00:01\t2437\t-70\t[ESS]\t\n',
                 'aa:00:00:00:00:02\t2412\t-48\t[ESS]\t\\xff\n'):
        scan_file.write_text(scan_header + rows)
        st, sj = scan()
        ok(st == 200 and sj['ok'] and sj['networks'] == [], 'wifi scan with no displayable SSIDs returns an empty list')
    for contents in (None, 'FAIL\n'):
        if contents is None:
            scan_file.unlink()
        else:
            scan_file.write_text(contents)
        st, sj = scan()
        ok(st == 500 and not sj['ok'] and sj['msg'], 'missing or failed scan is distinct from an empty scan')
    scan_file.write_text(scan_header +
        'aa:00:00:00:00:01\t2437\t-70\t[WPA2-PSK-CCMP][ESS]\tHomeNet\n'
        'aa:00:00:00:00:02\t2412\t-48\t[WPA2-PSK-CCMP][ESS]\tHomeNet\n'
        'aa:00:00:00:00:03\t2462\t-61\t[WPA2-PSK-CCMP][ESS]\tGuest\\x20Net\n'
    )
    (RUN / 'hook.rc').write_text('1\n')
    st, sj = scan()
    ok(st == 500 and not sj['ok'] and 'networks' not in sj, 'failed hook never returns stale scan results')
    (RUN / 'hook.rc').unlink()
    st, sj = scan()
    ok(st == 200 and sj.get('ok') is True and sj.get('bssid') == 'aa:bb:cc:dd:ee:ff'
       and len(sj.get('networks', [])) == 2
       and sj['networks'][0] == {'ssid': 'HomeNet', 'rssi': -48, 'wpa2': True}
       and sj['networks'][1] == {'ssid': 'Guest Net', 'rssi': -61, 'wpa2': True},
       f'wifi scan deduped, sorted by RSSI, decoded escapes ({sj})')

    scan_file.write_text(scan_header + ''.join(
        f'aa:11:00:00:00:{i:02x}\t2437\t-{60+i}\t[WPA2-PSK-CCMP][ESS]\tGarden {i}\n' for i in range(28)
    ) + 'aa:11:00:00:00:fc\t5180\t-10\t[WPA2-PSK-CCMP][ESS]\tFive\n'
        'aa:11:00:00:00:fd\t2412\t-20\t[ESS]\tGarden 1\n'
        'aa:11:00:00:00:fe\t2412\t-34\t[WPA2-PSK-CCMP][ESS]\tLate arrival\n'
        'aa:11:00:00:00:ff\t2412\t-31\t[WPA2-PSK-CCMP][ESS]\tGarden 1\n')
    st, sj = scan()
    ok(st == 200 and len(sj['networks']) == 24 and [n['ssid'] for n in sj['networks'][:3]] ==
       ['Garden 1', 'Late arrival', 'Garden 0'] and sj['networks'][0]['rssi'] == -31
       and all(n['wpa2'] for n in sj['networks']), 'full scan keeps strongest compatible 2.4 GHz results')

    orig_wpa = (ROM / 'wpa_supplicant.conf').read_text()
    st, h, _ = s.req('POST', '/network/wifi', {'t': tok, 'ssid': 'HomeNet', 'psk': 'short'}, cookie=A)
    ok(st == 303 and h.get('location') == '/?m=badwifi', 'short WPA2 passphrase refused')
    st, h, _ = s.req('POST', '/network/wifi', {'t': tok, 'ssid': 'HomeNet', 'psk': 'correct-horse-battery'}, cookie=A)
    want_psk = hashlib.pbkdf2_hmac('sha1', b'correct-horse-battery', b'HomeNet', 4096, 32).hex()
    cand = (RUN / 'wpa_candidate.conf').read_text() if (RUN / 'wpa_candidate.conf').exists() else ''
    ok(st == 303 and h.get('location') == '/?m=wifitry'
       and f'ssid={"HomeNet".encode().hex()}\n' in cand and f'psk={want_psk}\n' in cand
       and 'correct-horse-battery' not in cand
       and (ROM / 'wpa_supplicant.conf').read_text() == orig_wpa
       and (RUN / 'wifi-apply.state').read_text().strip() == 'testing'
       and hooklog()[-1] == 'wifi-apply',
       'wifi reconfigure stages PBKDF2 PSK candidate (no plaintext, ROM untouched until commit)')

    st, h, _ = s.req('POST', '/network/ip', {'t': tok, 'mode': 'static', 'ip': '999.1.2.3', 'netmask': '255.255.255.0'}, cookie=A)
    ok(st == 303 and h.get('location') == '/?m=badnet', 'invalid static IPv4 refused')
    st, h, _ = s.req('POST', '/network/ip', {'t': tok, 'mode': 'static', 'ip': '198.51.100.50',
                                             'netmask': '255.255.255.0', 'gateway': '198.51.100.1', 'dns': '198.51.100.1'}, cookie=A)
    nc = (ROM / 'network.conf').read_text()
    ok(st == 303 and h.get('location') == '/?m=netsaved' and 'MODE=static\nIP=198.51.100.50\n' in nc
       and hooklog()[-1] == 'netmode', 'static IPv4 validated, saved, hook called')
    st, h, _ = s.req('POST', '/network/ip', {'t': tok, 'mode': 'dhcp'}, cookie=A)
    ok(st == 303 and h.get('location') == '/?m=netsaved' and (ROM / 'network.conf').read_text() == 'MODE=dhcp\n',
       'back to DHCP mode')
    # --- time zone & NTP controls
    (RUN / 'ntp.status').write_text('STATE=synced\nSERVER=198.51.100.1\nSTRATUM=2\nOFFSET_MS=-1.4\nRTT_MS=0.8\nSYNCED_UTC=2026-12-10T03:00:00Z\nERROR=\n')
    (RUN / 'ntp.log').write_text('ntp: synced 198.51.100.1 stratum=2 offset=-1.4ms\n')
    st, h, _ = s.req('POST', '/network/time', {'t': tok, 'timezone': '../etc/passwd', 'ntp': ''}, cookie=A)
    ok(st == 303 and h.get('location') == '/?m=badtime', 'bad timezone refused')
    st, h, _ = s.req('POST', '/network/time', {'t': tok, 'timezone': 'UTC', 'ntp': 'bad;cmd'}, cookie=A)
    ok(st == 303 and h.get('location') == '/?m=badtime', 'bad NTP server refused')
    st, h, _ = s.req('POST', '/network/time', {'t': tok, 'timezone': 'UTC', 'ntp': 'pool.ntp.org, 162.159.200.1'}, cookie=A)
    ok(st == 303 and h.get('location') == '/?m=timesaved'
       and 'NTP=pool.ntp.org 162.159.200.1\n' in (ROM / 'camera.conf').read_text(),
       'public NTP hostname and IPv4 address saved without a network request')
    st, h, _ = s.req('POST', '/network/time', {'t': tok, 'timezone': 'Europe/Berlin', 'ntp': '198.51.100.1, ntp.test'}, cookie=A)
    cc2 = (ROM / 'camera.conf').read_text()
    ok(st == 303 and h.get('location') == '/?m=timesaved' and 'NAME=porch-cam-1\n' in cc2
       and 'TIMEZONE=Europe/Berlin\n' in cc2 and 'NTP=198.51.100.1 ntp.test\n' in cc2 and hooklog()[-1] == 'tz',
       'time & NTP saved preserving NAME, hook tz called')
    st, _, body = s.req('POST', '/network/ntp-sync', {'t': tok}, cookie=A, headers={'Accept': 'application/json'})
    nj = json.loads(body)
    ok(st == 200 and nj.get('ok') is True and nj.get('code') == 'ntpsynced' and hooklog()[-1] == 'ntp-sync',
       'AJAX /network/ntp-sync calls hook ntp-sync and returns 200 JSON')
    (RUN / 'hook.rc').write_text('1')
    st, _, body = s.req('POST', '/network/ntp-sync', {'t': tok}, cookie=A, headers={'Accept': 'application/json'})
    ok(st == 400 and json.loads(body).get('code') == 'ntpfail', 'AJAX /network/ntp-sync failure returns 400 JSON')
    (RUN / 'hook.rc').unlink()
    st, _, sj_body = s.req('GET', '/status.json', cookie=A)
    sj2 = json.loads(sj_body)
    ok(sj2.get('timezone') == 'Europe/Berlin' and sj2.get('ntp_servers') == '198.51.100.1 ntp.test'
       and sj2.get('ntp_state') == 'synced' and sj2.get('ntp_server') == '198.51.100.1'
       and sj2.get('ntp_offset_ms') == '-1.4' and bool(sj2.get('time_utc')),
       f'status.json exposes time & NTP fields ({sj2})')
    st, _, diag2 = s.req('GET', '/diagnostics.txt', cookie=A)
    ok(st == 200 and '=== STATUS: ntp.status ===' in diag2 and '=== LOG: ntp.log ===' in diag2,
       'diagnostics.txt includes ntp.status and ntp.log')
    (RUN / 'ntp.status').unlink()

    # --- watchdog status & opt-in gateway-ping config
    (RUN / 'wd.status').write_text('WDT=active\nWDT_TIMEOUT=22\nSTREAM=ok\nRTSP_OK=1\nFRAME=900\nSTREAM_RESTARTS=0\nWIFI=ok\nWIFI_RECOVERS=0\nNETWATCH=off\nNETWATCH_TARGET=\nNETWATCH_FAILS=0\n')
    (RUN / 'wd.log').write_text('wd: hardware watchdog /dev/watchdog active (timeout=22s, feed=7s)\n')
    st, h, _ = s.req('POST', '/network/watchdog', {'t': tok, 'netwatch': 'on', 'target': 'bad;host', 'interval': '60', 'fails': '5'}, cookie=A)
    ok(st == 303 and h.get('location') == '/?m=badwd', 'bad watchdog target refused')
    st, h, _ = s.req('POST', '/network/watchdog', {'t': tok, 'netwatch': 'on', 'target': '198.51.100.1', 'interval': '10', 'fails': '5'}, cookie=A)
    ok(st == 303 and h.get('location') == '/?m=badwd', 'watchdog interval < 30 refused')
    st, h, _ = s.req('POST', '/network/watchdog', {'t': tok, 'netwatch': 'on', 'target': '198.51.100.1', 'interval': '90', 'fails': '4'}, cookie=A)
    nc2 = (ROM / 'network.conf').read_text()
    ok(st == 303 and h.get('location') == '/?m=wdsaved' and 'MODE=dhcp\n' in nc2
       and 'NETWATCH=on\n' in nc2 and 'NETWATCH_TARGET=198.51.100.1\n' in nc2
       and 'NETWATCH_INTERVAL=90\n' in nc2 and 'NETWATCH_FAILS=4\n' in nc2,
       'watchdog saved preserving MODE=dhcp in network.conf')
    st, _, sj_body3 = s.req('GET', '/status.json', cookie=A)
    sj3 = json.loads(sj_body3)
    ok(sj3.get('wd_wdt') == 'active' and sj3.get('wd_timeout') == 22 and sj3.get('wd_stream') == 'ok'
       and sj3.get('netwatch') == 'on' and sj3.get('netwatch_target') == '198.51.100.1'
       and sj3.get('netwatch_interval') == 90 and sj3.get('netwatch_fails') == 4,
       f'status.json exposes watchdog fields ({sj3})')
    st, _, diag3 = s.req('GET', '/diagnostics.txt', cookie=A)
    ok(st == 200 and '=== STATUS: wd.status ===' in diag3 and '=== LOG: wd.log ===' in diag3,
       'diagnostics.txt includes wd.status and wd.log')
    (RUN / 'wd.status').unlink()

    identity = 'parapet 26.12.0-rc1 g4294967295 ' + 'a'*40 + ' 20270101T010203Z'
    (APP / 'VERSION').write_text(identity + '\n')
    page = s.req('GET', '/', cookie=A)[2]
    ok('>26.12.0-rc1</td>' in page and '>g4294967295 ' in page and
       json.loads(s.req('GET', '/status.json', cookie=A)[2])['version'] == identity and
       'version: ' + identity in s.req('GET', '/diagnostics.txt', cookie=A)[2] and
       'version="' + identity + '"' in s.req('GET', '/metrics', cookie=A)[2],
       'calendar release on dashboard and full identity in status, diagnostics and metrics')

    # --- Prometheus /metrics & revocable read-only API token
    ok(s.req('GET', '/metrics')[0] == 401, '/metrics requires login or API token')
    st, h, body = s.req('GET', '/metrics', cookie=A)
    ok(st == 200 and 'text/plain; version=0.0.4' in h.get('content-type', '')
       and 'parapet_encoder_running 1\n' in body
       and 'parapet_stream_fps{channel="ch0"} 15.00\n' in body
       and 'parapet_stream_fps{channel="ch1"} 15.00\n' in body
       and 'parapet_stream_bitrate_kbps{channel="ch0"} 1320.0\n' in body
       and 'parapet_rtsp_connections{state="playing"} 2\n' in body
       and 'parapet_rtsp_connections{state="pending"} 1\n' in body and 'parapet_rtsp_rejections_total 37\n' in body
       and 'parapet_rtsp_clients{channel="total"} 5\n' in body
       and 'parapet_night_mode 1\n' in body and 'parapet_ir_led_on 1\n' in body
       and 'parapet_ae_percent 91.0\n' in body and 'parapet_memory_available_bytes ' in body
       and 'parapet_storage_free_bytes{mount="rom"} ' in body,
       f'/metrics exposes Prometheus 0.0.4 telemetry ({st})')
    st, h, _ = s.req('POST', '/access/token', {'t': tok}, cookie=A)
    api_tok = (ROM / 'api_token').read_text().strip() if (ROM / 'api_token').exists() else ''
    ok(st == 303 and h.get('location') == '/?m=tokgen' and re.fullmatch(r'[0-9a-f]{64}', api_tok)
       and stat.S_IMODE((ROM / 'api_token').stat().st_mode) == 0o600,
       'API token generated (64 hex, 0600)')
    # Token works via Bearer header and ?token= on /metrics and /status.json ONLY
    ok(s.req('GET', '/metrics', headers={'Authorization': f'Bearer {api_tok}'})[0] == 200,
       '/metrics accepts valid Bearer token')
    ok(s.req('GET', f'/metrics?token={api_tok}')[0] == 200, '/metrics accepts valid ?token=')
    ok(s.req('GET', '/status.json', headers={'Authorization': f'Bearer {api_tok}'})[0] == 200,
       '/status.json accepts valid Bearer token')
    ok(s.req('GET', '/metrics', headers={'Authorization': 'Bearer ' + '0' * 64})[0] == 401,
       '/metrics rejects wrong Bearer token')
    # Token MUST NOT grant access to logs, diagnostics, live stream, or admin POSTs
    ok(s.req('GET', '/logs.txt?src=boot', headers={'Authorization': f'Bearer {api_tok}'})[0] == 401,
       'API token rejected on /logs.txt')
    ok(s.req('GET', '/diagnostics.txt', headers={'Authorization': f'Bearer {api_tok}'})[0] == 401,
       'API token rejected on /diagnostics.txt')
    ok(s.req('POST', '/set', {'t': tok, 'k': 'LED', 'v': 'on'}, headers={'Authorization': f'Bearer {api_tok}', 'Accept': 'application/json'})[0] == 401,
       'API token rejected on POST /set')
    st, _, diag4 = s.req('GET', '/diagnostics.txt', cookie=A)
    ok(api_tok not in diag4, 'API token never appears in diagnostics.txt')
    # Revoke token -> immediately stops working
    st, h, _ = s.req('POST', '/access/token/revoke', {'t': tok}, cookie=A)
    ok(st == 303 and h.get('location') == '/?m=tokrev' and not (ROM / 'api_token').exists(), 'API token revoked')
    ok(s.req('GET', '/metrics', headers={'Authorization': f'Bearer {api_tok}'})[0] == 401,
       'revoked API token rejected on /metrics')

    # --- remote syslog over LAN UDP
    st, h, _ = s.req('POST', '/logs/syslog', {'t': tok, 'syslog': 'on', 'host': '', 'port': '514'}, cookie=A)
    ok(st == 303 and h.get('location') == '/?m=badsyslog', 'syslog on without host refused')
    st, h, _ = s.req('POST', '/logs/syslog', {'t': tok, 'syslog': 'on', 'host': 'bad;cmd', 'port': '514'}, cookie=A)
    ok(st == 303 and h.get('location') == '/?m=badsyslog', 'syslog with unsafe host refused')
    st, h, _ = s.req('POST', '/logs/syslog', {'t': tok, 'syslog': 'on', 'host': '198.51.100.98', 'port': '99999'}, cookie=A)
    ok(st == 303 and h.get('location') == '/?m=badsyslog', 'syslog with invalid port refused')
    st, h, _ = s.req('POST', '/logs/syslog', {'t': tok, 'syslog': 'on', 'host': '198.51.100.98', 'port': '5514'}, cookie=A)
    cc3 = (ROM / 'camera.conf').read_text()
    ok(st == 303 and h.get('location') == '/?m=syslogsaved' and 'NAME=porch-cam-1\n' in cc3
       and 'SYSLOG=on\n' in cc3 and 'SYSLOG_HOST=198.51.100.98\n' in cc3 and 'SYSLOG_PORT=5514\n' in cc3
       and hooklog()[-1] == 'syslog',
       'syslog saved preserving camera.conf keys, hook syslog called')
    st, _, sj_sl = s.req('GET', '/status.json', cookie=A)
    sjs = json.loads(sj_sl)
    ok(sjs.get('syslog') == 'on' and sjs.get('syslog_host') == '198.51.100.98' and sjs.get('syslog_port') == 5514,
       f'status.json exposes syslog fields ({sjs})')
    st, h, _ = s.req('POST', '/logs/syslog', {'t': tok, 'syslog': 'off', 'host': '', 'port': '514'}, cookie=A)
    ok(st == 303 and h.get('location') == '/?m=syslogsaved' and 'SYSLOG=off\n' in (ROM / 'camera.conf').read_text(),
       'syslog turned back off')

    # --- on-screen text: Live -> On-screen Text card, POST /video/osd -> camera.conf OSD* + hook osd
    st, _, body = s.req('GET', '/', cookie=A)
    card = body[body.find('id="osd-card"'):][:4000]
    ok('On-screen text' in card and '>OFF<' not in card and 'value="off" selected' in card and 'value="iso" selected' in card
       and 'value="main" selected' in card and 'value="tl" selected' in card, 'OSD card: off by default (ISO time, name, main, top left)')
    before = (ROM / 'camera.conf').read_text()
    for bad, why in (({'time': 'xx'}, 'unknown time format'), ({'pos': 'mid'}, 'unknown position'), ({'ch': 'ch1'}, 'unknown streams'),
                     ({'osd': 'yes'}, 'bad on/off'), ({'time': 'off', 'name': 'off'}, 'nothing to show')):
        f = {'t': tok, 'osd': 'on', 'time': 'iso', 'name': 'on', 'ch': 'main', 'pos': 'tl', **bad}
        st, h, _ = s.req('POST', '/video/osd', f, cookie=A)
        ok(st == 303 and h.get('location') == '/?m=badosd' and (ROM / 'camera.conf').read_text() == before, f'OSD refused: {why}')
    st, h, _ = s.req('POST', '/video/osd', {'osd': 'on', 'time': 'iso', 'name': 'on', 'ch': 'main', 'pos': 'tl'}, cookie=A)
    ok(st == 303 and (ROM / 'camera.conf').read_text() == before, 'OSD POST without the form token: ignored')
    st, h, _ = s.req('POST', '/video/osd', {'t': tok, 'osd': 'on', 'time': 'us', 'name': 'off', 'ch': 'both', 'pos': 'br'}, cookie=A)
    cc4 = (ROM / 'camera.conf').read_text()
    ok(st == 303 and h.get('location') == '/?m=osdsaved' and 'NAME=porch-cam-1\n' in cc4 and 'SYSLOG=off\n' in cc4
       and cc4.endswith('OSD=on\nOSD_TIME=us\nOSD_NAME=off\nOSD_CHANNELS=both\nOSD_POS=br\n') and hooklog()[-1] == 'osd',
       'OSD saved, other camera.conf keys kept, hook osd called')
    st, h, _ = s.req('POST', '/video/osd', {'t': tok, 'osd': 'on', 'time': 'off', 'name': 'on', 'ch': 'main', 'pos': 'tr'}, cookie=A)
    cc5 = (ROM / 'camera.conf').read_text()
    ok(h.get('location') == '/?m=osdsaved' and cc5.count('OSD=') == 1 and 'OSD_TIME=off\n' in cc5 and 'OSD_POS=tr\n' in cc5,
       'OSD saved again: name only, each key once')
    st, _, body = s.req('GET', '/?m=osdsaved', cookie=A)
    card = body[body.find('id="osd-card"'):][:4000]
    ok('On-screen text saved and applied.' in body and 'id="tab-live" class="tp on"' in body and 'Text overlay is not running.' in card
       and 'value="on" selected' in card and 'value="off" selected>None' in card and 'value="tr" selected' in card,
       'after saving: message on the Live tab; the form shows the settings; no daemon yet: NOT RUNNING')
    (RUN / 'osd.pid').write_text(f'{os.getpid()}\n')
    (RUN / 'osd.status').write_text('STATE=on\nCHANNELS=ch0\nTEXT=porch <cam> 1\nUPDATES=3\n')
    st, _, body = s.req('GET', '/', cookie=A)
    card = body[body.find('id="osd-card"'):][:4000]
    ok('>ON<' not in card and 'value="on" selected>On' in card and 'Showing: porch &lt;cam&gt; 1' in card, 'daemon running: ON and the text shown, escaped')
    (RUN / 'osd.status').write_text('STATE=waiting\n')
    st, _, body = s.req('GET', '/', cookie=A)
    ok('Waiting for video' in body[body.find('id="osd-card"'):][:2000], 'daemon waiting for the video pipeline: STARTING')
    st, h, _ = s.req('POST', '/video/osd', {'t': tok, 'osd': 'off', 'time': 'iso', 'name': 'on', 'ch': 'main', 'pos': 'tl'}, cookie=A)
    (RUN / 'osd.pid').unlink(); (RUN / 'osd.status').unlink()
    ok(h.get('location') == '/?m=osdsaved' and 'OSD=off\n' in (ROM / 'camera.conf').read_text(), 'OSD turned back off')

    # every dashboard view is sent whole (a page cut off at webd's buffer lost its script: v36 build, live test)
    for q in ('/', '/?tab=settings', '/?tab=status&sub=net-logs', '/?tab=settings&sub=acc-fw', '/?m=encsaved'):
        st, _, body = s.req('GET', q, cookie=A)
        ok(st == 200 and body.endswith('</script></body></html>\n') and len(body) < 90000, f'dashboard {q} complete ({len(body)} bytes)')
    # --- / stream encoding: Live -> Stream Encoding card, POST /video/encoding -> stream.conf CH*_ + hook stream-restart
    st, _, body = s.req('GET', '/', cookie=A)
    card = body[body.find('id="enc-card"'):][:6500]
    ok('Stream encoding' in card and '>DEFAULT<' not in card and 'value="1200" selected' in card and 'value="500" selected' in card
       and card.count('value="60" selected') == 2 and card.count('value="avbr" selected') == 2
       and 'id="enc-f1"' in card and 'value="15" selected>15 fps (full)<' in card and 'Now: main ' in card
       and 'action="/video/encoding"' in card, 'encoding card: stock defaults (1200/500 kbit/s, GOP 60, AVBR, ch1 15 fps), live figures')
    (ROM / 'stream.conf').write_text('FLAGS=253367\nCLIENT=192.0.2.102\n')
    for bad, why in (({'k0': '5000'}, 'main bitrate above 3000'), ({'k1': '32'}, 'sub bitrate below 64'), ({'g0': '7'}, 'GOP below 15'),
                     ({'g1': '600'}, 'GOP above 120'), ({'r0': 'qvbr'}, 'unknown rate control'), ({'k0': '1200x'}, 'not a number'),
                     ({'k0': '+1200'}, 'signed number'), ({'g1': ''}, 'empty'),
                     ({'f1': '0'}, 'sub fps below 1'), ({'f1': '16'}, 'sub fps above 15'), ({'f1': '5x'}, 'sub fps not a number')):
        f = {'t': tok, 'k0': '1200', 'g0': '60', 'r0': 'avbr', 'k1': '500', 'g1': '60', 'r1': 'avbr', 'f1': '15', **bad}
        st, h, _ = s.req('POST', '/video/encoding', f, cookie=A)
        ok(st == 303 and h.get('location') == '/?m=badenc' and (ROM / 'stream.conf').read_text() == 'FLAGS=253367\nCLIENT=192.0.2.102\n',
           f'encoding refused: {why}')
    st, h, _ = s.req('POST', '/video/encoding', {'k0': '800', 'g0': '30', 'r0': 'cbr', 'k1': '256', 'g1': '15', 'r1': 'vbr'}, cookie=A)
    ok((ROM / 'stream.conf').read_text() == 'FLAGS=253367\nCLIENT=192.0.2.102\n', 'encoding POST without the form token: ignored')
    st, h, _ = s.req('POST', '/video/encoding', {'t': tok, 'k0': '800', 'g0': '30', 'r0': 'cbr', 'k1': '256', 'g1': '15', 'r1': 'vbr'}, cookie=A)
    sc = (ROM / 'stream.conf').read_text()
    ok(st == 303 and h.get('location') == '/?m=encsaved' and sc == 'FLAGS=253367\nCLIENT=192.0.2.102\nCH0_KBPS=800\nCH0_GOP=30\nCH0_RC=cbr\n'
       'CH1_KBPS=256\nCH1_GOP=15\nCH1_RC=vbr\n' and hooklog()[-1] == 'stream-restart',
       'encoding saved after FLAGS/CLIENT (kept), default CH1_FPS omitted, hook stream-restart called')
    st, h, _ = s.req('POST', '/video/encoding', {'t': tok, 'k0': '1200', 'g0': '60', 'r0': 'avbr', 'k1': '500', 'g1': '60', 'r1': 'avbr', 'f1': '5'}, cookie=A)
    sc = (ROM / 'stream.conf').read_text()
    st_g, _, body_g = s.req('GET', '/', cookie=A)
    card_g = body_g[body_g.find('id="enc-card"'):][:6500]
    ok(st == 303 and h.get('location') == '/?m=encsaved' and 'CH1_FPS=5\n' in sc and '>CUSTOM<' not in card_g
       and 'value="5" selected>5 fps<' in card_g, 'CH1_FPS=5 saved, editor shows 5 fps selected')
    st, h, _ = s.req('POST', '/video/encoding', {'t': tok, 'k0': '3000', 'g0': '120', 'r0': 'avbr', 'k1': '1000', 'g1': '120', 'r1': 'avbr', 'f1': '15'}, cookie=A)
    sc = (ROM / 'stream.conf').read_text()
    ok(sc.count('CH0_KBPS=') == 1 and 'CH0_KBPS=3000\n' in sc and 'CH1_GOP=120\n' in sc and 'CH1_FPS=' not in sc and sc.startswith('FLAGS=253367\n'),
       'encoding saved again with f1=15: each key once, CH1_FPS=15 stripped')
    (ROM / 'stream.conf').write_text('FLAGS=253367\nCH0_KBPS=1500\nCH0_GOP=45\nCH1_RC=nonsense\nCH1_KBPS=99999\nCH1_FPS=7\n')
    st, _, body = s.req('GET', '/?m=encsaved', cookie=A)
    card = body[body.find('id="enc-card"'):][:6500]
    ok('Stream encoding saved; the streams restarted with it.' in body and 'id="tab-streams" class="tp on"' in body and '>CUSTOM<' not in card
       and 'value="1500" selected>1500 (custom)' in card and 'value="45" selected>45 frames<' in card
       and 'value="7" selected>7 fps<' in card
       and 'value="500" selected' in card and card.count('value="avbr" selected') == 2,
       'hand-edited stream.conf: in-range values (incl. CH1_FPS=7) shown as custom, out-of-range ones fall back to the defaults')
    (RUN / 'hook.rc').write_text('1')
    st, h, _ = s.req('POST', '/video/encoding', {'t': tok, 'k0': '1200', 'g0': '60', 'r0': 'avbr', 'k1': '500', 'g1': '60', 'r1': 'avbr'}, cookie=A)
    (RUN / 'hook.rc').unlink()
    ok(h.get('location') == '/?m=hook' and 'CH0_KBPS=1200\n' in (ROM / 'stream.conf').read_text(), 'stream restart failing: saved, reported')
    (ROM / 'stream.conf').write_text('FLAGS=253367\n')

    # --- microSD developer overrides: a banner on every page while they are in force
    st, _, body = s.req('GET', '/', cookie=A)
    ok('id="dev-override"' not in body, 'no microSD developer overrides: no banner')
    (RUN / 'dev-override').write_text('STACK=off\nWATCHDOG=off\nFLAGS=<23991>\n')
    st, _, body = s.req('GET', '/?tab=settings', cookie=A)
    ban = body[body.find('id="dev-override"'):][:400]
    ok('Developer overrides from the microSD card' in ban and '<code>STACK=off</code>, <code>WATCHDOG=off</code>, <code>FLAGS=&lt;23991&gt;</code>' in ban
       and 'parapet/dev.txt' in ban, 'microSD developer overrides: a warning banner listing them (escaped)')
    (RUN / 'dev-override').unlink()

    # Firmware trust has its own key format, authentication and settings.
    trust = Path(str(RUN) + '-trust')
    trust.write_text('1 Unsigned idle\n' + '0'*64 + ' Release\n' + 'a'*64 + ' Workshop\n')
    st, _, body = s.req('GET', '/?sub=acc-fw', cookie=A)
    ok(st == 200 and 'Firmware security' in body and 'Unsigned firmware is allowed' in body
       and 'Running firmware · <strong>Unsigned' in body and 'Built-in key · Release' in body
       and 'Owner key · Workshop' in body and 'trust-pending' not in body
       and 'Reset button' not in body and 'Changes take effect immediately.' in body,
       'firmware trust shows both key types, immediate changes and persistent warning')
    url = '/firmware/trust'
    n = len(hooklog())
    for fields, cookie in [({'action': 'on', 't': tok}, None), ({'action': 'on'}, A)]:
        s.req('POST', url, fields, cookie=cookie)
    key = subprocess.check_output(['openssl', 'genpkey', '-algorithm', 'Ed25519'])
    pub = subprocess.check_output(['openssl', 'pkey', '-pubout'], input=key)
    raw = subprocess.check_output(['openssl', 'pkey', '-pubout', '-outform', 'DER'], input=key)[-32:]
    for bad in (key, b'bad', pub+pub, pub+key):
        _, h, _ = s.req('POST', url, dict(t=tok, action='add', label='Fork', pem=bad), cookie=A)
        ok(h.get('location') == '/?m=trustbad', 'invalid or private firmware key refused')
    ok(len(hooklog()) == n, 'session, token and public key checked before calling selector')
    for fields, arg in [({'action':'add', 'label':'Fork', 'pem':pub}, f'add:{raw.hex()}:Fork'),
                        ({'action':'remove', 'fp':'a'*64}, 'remove:'+'a'*64), ({'action':'off'}, 'off')]:
        _, h, _ = s.req('POST', url, dict(t=tok, **fields), cookie=A)
        ok(h.get('location') == '/?m=trustsaved' and hooklog()[-1] == 'firmware-trust '+arg,
           'successful trust changes report an immediate save')
    for rc, expected in [(11, 'trustbad'), (12, 'trustbusy'), (13, 'trustunsafe'), (14, 'trustfailed')]:
        (RUN / 'hook.rc').write_text(str(rc))
        _, h, _ = s.req('POST', url, dict(t=tok, action='off'), cookie=A)
        ok(h.get('location') == '/?m='+expected, 'trust errors never report a successful save')
    (RUN / 'hook.rc').unlink()
    trust.unlink()

    # --- Re-run setup / Factory reset (Access -> Firmware & Power), each behind the current password
    st, _, body = s.req('GET', '/', cookie=A)
    fwp = body[body.find('id="acc-fw"'):]
    ok('id="rerun-setup"' in fwp and 'id="factory-reset"' in fwp and 'action="/system/setup"' in fwp
       and 'action="/system/reset"' in fwp and fwp.count('name="cur"') == 2 and 'Parapet-Setup-' in fwp,
       'Firmware & Power: Re-run setup and Factory reset forms, each asking for the current password')
    n = len(hooklog())
    st, h, _ = s.req('POST', '/system/reset', {'cur': PW}, cookie=A)
    ok(st == 303 and h.get('location') == '/' and len(hooklog()) == n, 'factory reset without the form token: ignored')
    st, h, _ = s.req('POST', '/system/reset', {'t': tok, 'cur': 'not the password'}, cookie=A)
    ok(st == 303 and h.get('location') == '/?m=resetpw' and len(hooklog()) == n, 'factory reset with a wrong password: refused')
    st, h, _ = s.req('POST', '/system/setup', {'t': tok}, cookie=A)
    ok(st == 303 and h.get('location') == '/?m=resetpw' and len(hooklog()) == n, 're-run setup without a password: refused')
    st, _, body = s.req('GET', '/?m=resetpw', cookie=A)
    ok('nothing was changed' in body and 'class="sp on" id="acc-reset"' in body and 'id="tab-settings" class="tp on"' in body,
       'the refusal shows on Settings -> Restart & reset')
    (RUN / 'hook.rc').write_text('1')
    st, h, _ = s.req('POST', '/system/reset', {'t': tok, 'cur': PW}, cookie=A)
    (RUN / 'hook.rc').unlink()
    ok(st == 303 and h.get('location') == '/?m=resetfail' and hooklog()[-1] == 'factory-reset', 'hook failure reported')
    st, h, body = s.req('POST', '/system/setup', {'t': tok, 'cur': PW}, cookie=A)
    ok(st == 200 and 'id="setup-done"' in body and 'Parapet-Setup-' in body and hooklog()[-1] == 'setup-request',
       're-run setup: hook setup-request, the page says which hotspot to join')
    st, h, body = s.req('POST', '/system/reset', {'t': tok, 'cur': PW}, cookie=A)
    ok(st == 200 and 'id="reset-done"' in body and 'erased' in body and hooklog()[-1] == 'factory-reset',
       'factory reset: hook factory-reset, the page says what happens next')

    (ROM / 'network.conf').unlink()
    (RUN / 'wifi-apply.state').unlink()
    (RUN / 'wpa_candidate.conf').unlink()
    (RUN / 'hook.log').unlink()

    # OTA uses a raw binary body, including the bytes received with its headers.
    (APP / 'ota-stage.sh').touch()
    stage = Path(str(RUN) + '-ota')
    upload = bytes(range(256)) * 130
    headers = {'Origin': f'http://127.0.0.1:{s.port}', 'X-CSRF-Token': tok}
    def ota(cookie, hdr, data=upload):
        return s.req('POST', '/firmware', raw_body=data, cookie=cookie, headers=hdr)[0]
    ok(ota(None, headers) == 403 and ota(A, {'Origin': headers['Origin']}) == 403
       and ota(A, dict(headers, Origin='http://elsewhere')) == 403 and not stage.exists(),
       'upload admission requires the session, origin and token before staging')
    ok(ota(A, headers) == 202 and (stage / 'upload').read_bytes() == upload
       and hooklog() == ['ota-check', 'ota-start'], 'streaming upload reaches the shared backend')
    ok(ota(A, headers) == 409, 'concurrent staging refused')
    (stage / 'upload').unlink(); stage.rmdir()
    for rc, status in ((10, 200), (1, 400)):
        (RUN / 'hook.rc').write_text(str(rc))
        ok(ota(A, headers) == status and hooklog()[-2:] == ['ota-check', 'ota-clean'],
           'already installed or invalid upload skips handoff')
        (stage / 'upload').unlink(); stage.rmdir()
    (RUN / 'hook.rc').unlink()
    (RUN / 'hook.log').unlink()

    # --- CSRF and origin
    st, h, _ = s.req('POST', '/set', {'k': 'DAYNIGHT', 'v': 'night'}, cookie=A)
    ok(st == 303 and not (ROM / 'dashboard.conf').exists(), 'POST without the form token: ignored')
    st, h, _ = s.req('POST', '/set', {'t': '1' * 32, 'k': 'DAYNIGHT', 'v': 'night'}, cookie=A)
    ok(st == 303 and not (ROM / 'dashboard.conf').exists(), 'POST with a wrong token: ignored')
    st, h, _ = s.req('POST', '/set', {'t': tok, 'k': 'DAYNIGHT', 'v': 'night'})
    ok(st == 303 and not (ROM / 'dashboard.conf').exists(), 'POST with the token but no session: ignored')
    st, h, _ = s.req('POST', '/set', {'t': tok, 'k': 'DAYNIGHT', 'v': 'night'}, cookie=A,
                     headers={'Origin': 'http://evil.example'})
    ok(st == 403 and not (ROM / 'dashboard.conf').exists(), 'POST from another origin: 403')
    st, h, _ = s.req('POST', '/login', {'pw': PW}, headers={'Origin': 'http://evil.example'})
    ok(st == 403 and 'set-cookie' not in h, 'login from another origin: 403')

    # --- settings
    st, h, _ = s.req('POST', '/set', {'t': tok, 'k': 'DAYNIGHT', 'v': 'night'}, cookie=A,
                     headers={'Origin': f'http://127.0.0.1:{s.port}'})
    conf = (ROM / 'dashboard.conf').read_text() if (ROM / 'dashboard.conf').exists() else ''
    ok(st == 303 and h.get('location') == '/?m=saved' and conf ==
       'DAYNIGHT=night\nDNSENS=normal\nIRLED=auto\nNIGHTPICTURE=mono\nORIENTATION=normal\nFLICKER=60hz\nWHITELIGHT=off\nLED=off\nSSHPW=off\n',
       'DAYNIGHT=night saved (all 9 keys written)')
    ok(stat.S_IMODE((ROM / 'dashboard.conf').stat().st_mode) == 0o600 and (RUN / 'replay.ctl').read_text() == conf,
       'dashboard.conf 0600, replay.ctl the same')
    ok(hooklog() == [], 'day/night needs no hook (the replay reads replay.ctl)')
    st, _, body = s.req('GET', '/?m=saved', cookie=A)
    ok('id="flash-msg" class="al ok f sb g8" data-code="saved"><span>Saved.</span>' in body
       and 'class="al-x"' in body and 'value="night" class="on"' in body
       and "searchParams.delete('m')" in body and 'replaceState' in body,
       'saved flash banner has dismiss button, data-code, URL cleanup, Night marked')
    st, _, body = s.req('GET', '/?m=<script>', cookie=A)
    ok('<script>' not in body.split('<main class="mw">', 1)[1].split('<section', 1)[0], 'unknown message codes show nothing')
    # AJAX /set returns JSON without redirect
    st, h, body = s.req('POST', '/set', {'t': tok, 'k': 'IRLED', 'v': 'off'}, cookie=A,
                        headers={'Accept': 'application/json', 'Origin': f'http://127.0.0.1:{s.port}'})
    j = json.loads(body)
    ok(st == 200 and j.get('ok') is True and j.get('code') == 'saved' and 'IRLED=off' in (ROM / 'dashboard.conf').read_text(),
       'AJAX /set returns 200 JSON and persists')
    st, _, body = s.req('POST', '/set', {'t': tok, 'k': 'IRLED', 'v': 'auto'}, cookie=A,
                        headers={'Accept': 'application/json'})
    ok(st == 200 and json.loads(body).get('ok') is True, 'AJAX /set back to auto')
    for k, v in (('ORIENTATION', '180'), ('ORIENTATION', 'mirror'), ('ORIENTATION', 'flip'), ('ORIENTATION', 'normal'),
                 ('FLICKER', '50hz'), ('FLICKER', 'off'), ('FLICKER', '60hz'),
                 ('DNSENS', 'early'), ('DNSENS', 'late'), ('DNSENS', 'normal')):
        st, _, body = s.req('POST', '/set', {'t': tok, 'k': k, 'v': v}, cookie=A,
                            headers={'Accept': 'application/json'})
        ok(st == 200 and json.loads(body).get('ok') is True and f'{k}={v}\n' in (RUN / 'replay.ctl').read_text(),
           f'AJAX /set {k}={v} written to replay.ctl')
    st, _, body = s.req('POST', '/set', {'t': tok, 'k': 'DAYNIGHT', 'v': 'bogus'}, cookie=A,
                        headers={'Accept': 'application/json'})
    ok(st == 400 and json.loads(body).get('ok') is False, 'AJAX /set invalid value -> 400 JSON')
    st, _, body = s.req('POST', '/set', {'t': '0' * 32, 'k': 'DAYNIGHT', 'v': 'day'}, cookie=A,
                        headers={'Accept': 'application/json'})
    ok(st == 403 and json.loads(body).get('code') == 'csrf', 'AJAX /set bad CSRF -> 403 JSON')
    st, _, body = s.req('POST', '/set', {'t': tok, 'k': 'DAYNIGHT', 'v': 'day'},
                        headers={'Accept': 'application/json'})
    ok(st == 401 and json.loads(body).get('login') is True, 'AJAX /set logged out -> 401 JSON')
    s.req('POST', '/set', {'t': tok, 'k': 'WHITELIGHT', 'v': 'on'}, cookie=A)
    s.req('POST', '/set', {'t': tok, 'k': 'LED', 'v': 'on'}, cookie=A)
    s.req('POST', '/set', {'t': tok, 'k': 'SSHPW', 'v': 'on'}, cookie=A)
    ok(hooklog() == ['whitelight on', 'led on', 'sshpw on'], 'WHITELIGHT, LED and SSH password login call the hook')
    st_m, _, mbody = s.req('GET', '/metrics', cookie=A)
    st_j, _, jbody = s.req('GET', '/status.json', cookie=A)
    ok(st_m == 200 and 'parapet_white_light_on 1\n' in mbody and st_j == 200 and json.loads(jbody)['whitelight'] == 'on',
       '/metrics and /status.json reflect WHITELIGHT=on')
    s.req('POST', '/set', {'t': tok, 'k': 'WHITELIGHT', 'v': 'off'}, cookie=A)
    ok(hooklog()[-1] == 'whitelight off', 'WHITELIGHT=off calls the hook')
    before = (ROM / 'dashboard.conf').read_text()
    for k, v in (('DAYNIGHT', 'dusk'), ('EVIL', 'x'), ('LED', 'on\nSSHPW=on'), ('DAYNIGHT', '')):
        st, h, _ = s.req('POST', '/set', {'t': tok, 'k': k, 'v': v}, cookie=A)
        ok(h.get('location') == '/?m=write' and (ROM / 'dashboard.conf').read_text() == before, f'refused: {k}={v!r}')
    (RUN / 'hook.rc').write_text('1')
    st, h, _ = s.req('POST', '/set', {'t': tok, 'k': 'LED', 'v': 'off'}, cookie=A)
    ok(h.get('location') == '/?m=hook' and 'LED=off' in (ROM / 'dashboard.conf').read_text(), 'hook fails: saved, reported')
    (RUN / 'hook.rc').unlink()

    # --- SSH keys
    K2, FP2 = keygen('phone')
    calls = len(hooklog())
    for bad in ('garbage', 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ== x', K2.split()[0] + ' ' + K2.split()[1][:-4] + ' x',
                K2 + '\nssh-ed25519 AAAA evil', K2.replace('phone', 'ph\x01one')):
        st, h, _ = s.req('POST', '/keys/add', {'t': tok, 'key': bad}, cookie=A)
        ok(h.get('location') == '/?m=badkey', f'bad key refused: {bad[:40]!r}')
    ok((ROM / 'authorized_keys').read_text() == K1 + '\n' and len(hooklog()) == calls, 'authorized_keys untouched')
    st, h, _ = s.req('POST', '/keys/add', {'t': tok, 'key': '  ' + K2 + '\r\n'}, cookie=A)
    ok(h.get('location') == '/?m=keyadded' and (ROM / 'authorized_keys').read_text() == f'{K1}\n{K2}\n'
       and hooklog()[-1] == 'keys' and stat.S_IMODE((ROM / 'authorized_keys').stat().st_mode) == 0o600,
       'key added (trimmed), hook keys, 0600')
    st, h, _ = s.req('POST', '/keys/add', {'t': tok, 'key': K2.rsplit(' ', 1)[0] + ' other-name'}, cookie=A)
    ok(h.get('location') == '/?m=dupkey', 'same key again refused')
    K3, _ = keygen('x')
    K3 = K3.rsplit(' ', 1)[0] + ' <script>alert(1)</script>'
    s.req('POST', '/keys/add', {'t': tok, 'key': K3}, cookie=A)
    st, _, body = s.req('GET', '/', cookie=A)
    ok('&lt;script&gt;alert(1)&lt;/script&gt;' in body and '<script>alert' not in body, 'key comment escaped on the page')
    for i in range(5):
        s.req('POST', '/keys/add', {'t': tok, 'key': keygen(f'k{i}')[0]}, cookie=A)
    st, h, _ = s.req('POST', '/keys/add', {'t': tok, 'key': keygen('k9')[0]}, cookie=A)
    ok(h.get('location') == '/?m=fullkeys' and len((ROM / 'authorized_keys').read_text().splitlines()) == 8, '8 keys at most')
    for bad in ('8', '-1', 'x', '1x'):
        st, h, _ = s.req('POST', '/keys/del', {'t': tok, 'n': bad}, cookie=A)
        ok(h.get('location') == '/?m=write', f'remove refused: n={bad}')
    st, h, _ = s.req('POST', '/keys/del', {'t': tok, 'n': '1'}, cookie=A)
    ok(h.get('location') == '/?m=keyremoved' and K2 not in (ROM / 'authorized_keys').read_text()
       and K1 in (ROM / 'authorized_keys').read_text(), 'key 1 removed, the others kept')
    s.req('POST', '/set', {'t': tok, 'k': 'SSHPW', 'v': 'off'}, cookie=A)
    while len((ROM / 'authorized_keys').read_text().splitlines()) > 1:
        s.req('POST', '/keys/del', {'t': tok, 'n': '0'}, cookie=A)
    st, h, _ = s.req('POST', '/keys/del', {'t': tok, 'n': '0'}, cookie=A)
    ok(h.get('location') == '/?m=lastkey' and len((ROM / 'authorized_keys').read_text().splitlines()) == 1,
       'last key kept while SSH password login is off')
    s.req('POST', '/set', {'t': tok, 'k': 'SSHPW', 'v': 'on'}, cookie=A)
    st, h, _ = s.req('POST', '/keys/del', {'t': tok, 'n': '0'}, cookie=A)
    ok(h.get('location') == '/?m=keyremoved' and (ROM / 'authorized_keys').read_text() == '', 'last key removed with password login on')
    st, h, _ = s.req('POST', '/set', {'t': tok, 'k': 'SSHPW', 'v': 'off'}, cookie=A)
    ok(h.get('location') == '/?m=nokeys' and 'SSHPW=on' in (ROM / 'dashboard.conf').read_text(),
       'password login stays on with no keys')

    # --- sessions: 4 at most, the least recently used goes
    B = s.login(PW)
    others = [s.login(PW) for _ in range(2)]   # A, B and 2 more: 4 sessions
    s.req('GET', '/', cookie=A)   # A used recently; B is the oldest now
    E = s.login(PW)
    st, _, body = s.req('GET', '/', cookie=B)
    st2, _, body2 = s.req('GET', '/', cookie=A)
    ok('action="/login"' in body and 'Settings' in body2 and E, '5th login ends the least recently used session')

    # --- live view: the browser's connection goes to streamd (here a fake on RUN/live.sock)
    st, h, body = s.req('GET', '/', cookie=A)
    ok('id="lv"' in body and 'id="lvb"' in body and 'media-src blob:' in h.get('content-security-policy', ''),
       'live view on the page; CSP lets the player use a blob: source')
    st, _, _ = s.req('GET', '/live.mp4')
    ok(st == 401, 'live.mp4 needs a login')
    st, _, _ = s.req('GET', '/live.mp4', cookie=A)
    ok(st == 503, 'live.mp4 with no streamd: 503')
    live_got = []
    us = socket.socket(socket.AF_UNIX); us.bind(str(RUN / 'live.sock')); us.listen(4)
    def fake_streamd():
        while True:
            try:
                c, _ = us.accept()
            except OSError:
                return
            msg, fds, _, _ = socket.recv_fds(c, 64, 2); c.close()
            live_got.append((msg, len(fds)))
            for fd in fds:
                with socket.socket(fileno=fd) as k:
                    k.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\nConnection: close\r\n\r\nFMP4DATA')
    threading.Thread(target=fake_streamd, daemon=True).start()
    st, h, body = s.req('GET', '/live.mp4', cookie=A)
    ok(st == 200 and h.get('content-type') == 'video/mp4' and body == 'FMP4DATA' and live_got == [(b'live 127.0.0.1\n', 1)],
       'live.mp4 (default ch0): the connection is handed over with the viewer\'s address; streamd answers on it')
    st, h, body = s.req('GET', '/live.mp4?ch=1', cookie=A)
    ok(st == 200 and body == 'FMP4DATA' and live_got[-1] == (b'live ch1 127.0.0.1\n', 1),
       'live.mp4?ch=1: hands over ch1 request to streamd')

    # --- JPEG snapshots: session or read-only API token; the connection goes to streamd as "jpeg chN IP"
    st, h, body = s.req('GET', '/ch0.jpg')
    ok(st == 401 and 'Bearer' in h.get('www-authenticate', '') and len(live_got) == 2, 'ch0.jpg needs a login or the token')
    st, h, body = s.req('GET', '/ch0.jpg', cookie=A)
    ok(st == 200 and body == 'FMP4DATA' and live_got[-1] == (b'jpeg ch0 127.0.0.1\n', 1), 'ch0.jpg: handed to streamd (jpeg ch0)')
    st, _, _ = s.req('GET', '/ch1.jpg', cookie=A)
    ok(st == 200 and live_got[-1] == (b'jpeg ch1 127.0.0.1\n', 1), 'ch1.jpg: jpeg ch1')
    st, _, _ = s.req('GET', '/snapshot.jpg', cookie=A)
    ok(st == 200 and live_got[-1] == (b'jpeg ch0 127.0.0.1\n', 1), 'snapshot.jpg: the main stream')
    n_live = len(live_got)
    st, _, _ = s.req('POST', '/ch0.jpg', {'t': tok}, cookie=A)
    ok(st in (404, 405) and len(live_got) == n_live, 'POST /ch0.jpg: not a snapshot')
    snap_tok = 'ab' * 32
    (ROM / 'api_token').write_text(snap_tok + '\n')
    st, _, _ = s.req('GET', f'/ch1.jpg?token={snap_tok}')
    st2, _, _ = s.req('GET', '/ch0.jpg', headers={'Authorization': f'Bearer {snap_tok}'})
    st3, _, _ = s.req('GET', f'/ch0.jpg?token={"cd" * 32}')
    ok(st == 200 and st2 == 200 and st3 == 401 and len(live_got) == n_live + 2, 'snapshots with the API token (?token= or Bearer); a wrong token: 401')
    st, h, body = s.req('GET', '/', cookie=A)
    card = body[body.find('id="snap-card"'):body.find('id="enc-card"')]
    snapshot_help = 'This snapshot uses your dashboard login. Other apps need an API token.'
    ok(card.count(snapshot_help) == 2, 'both JPEG snapshots explain access with a token configured')
    ok('/ch0.jpg</code>' in card and f'data-copy="http://' in card and f'/ch1.jpg?token={snap_tok}"' in card
       and f'?token={snap_tok}</code>' not in card and 'href="/ch0.jpg"' in card, 'JPEG URLs omit credentials by default, optional token copy, Open link')
    (ROM / 'api_token').unlink()
    st, h, body = s.req('GET', '/', cookie=A)
    card = body[body.find('id="snap-card"'):body.find('id="enc-card"')]
    ok('data-go="acc-api"' in card and '.jpg?token=' not in card, 'Snapshots card without a token: plain URLs and API link')
    ok(card.count(snapshot_help) == 2, 'both JPEG snapshots explain access before token setup')
    st, _, body = s.req('GET', '/?tab=settings&sub=acc-api', cookie=A)
    ok('/ch0.jpg and /ch1.jpg' in body, 'token scope names the snapshots')

    # --- password change
    st, h, _ = s.req('POST', '/password', {'t': tok, 'cur': 'nope', 'new': 'new-camera-pw', 'new2': 'new-camera-pw'}, cookie=A)
    ok(h.get('location') == '/?m=badpw', 'wrong current password refused')
    st, h, _ = s.req('POST', '/password', {'t': tok, 'cur': PW, 'new': 'new-camera-pw', 'new2': 'new-camera-px'}, cookie=A)
    ok(h.get('location') == '/?m=pwmatch', 'new passwords differ: refused')
    for bad in ('short', 'x' * 64, 'tab\there!'):
        st, h, _ = s.req('POST', '/password', {'t': tok, 'cur': PW, 'new': bad, 'new2': bad}, cookie=A)
        ok(h.get('location') == '/?m=pwrules', f'new password refused: {bad!r}')
    ok((ROM / 'password').read_text() == pwfile(PW), 'password file untouched so far')
    incomplete = pwfile(PW).replace('RTSP_USER=parapet\n', '')
    (ROM / 'password').write_text(incomplete)
    _, _, page = s.req('GET', '/', cookie=A)
    ok('RTSP unavailable' in page and 'rtsp://' not in page and 'stream-only' not in page,
       'an incomplete profile exposes no stream login')
    s.req('POST', '/password', {'t': tok, 'cur': PW, 'new': 'new-admin', 'new2': 'new-admin'}, cookie=A)
    ok((ROM / 'password').read_text() == incomplete, 'admin change cannot create shared credentials')
    (ROM / 'password').write_text(pwfile(PW))
    NEW = 'new camera pw 2'
    st, h, _ = s.req('POST', '/password', {'t': tok, 'cur': PW, 'new': NEW, 'new2': NEW}, cookie=A)
    txt = (ROM / 'password').read_text()
    m = re.fullmatch(r'SHADOW=(\$6\$([./0-9A-Za-z]{16})\$[./0-9A-Za-z]{86})', txt.splitlines()[0])
    ok(h.get('location') == '/?m=pwchanged' and m and hooklog()[-1] == 'password'
       and stat.S_IMODE((ROM / 'password').stat().st_mode) == 0o600, 'password changed: file 0600, hook password')
    ok(m and subprocess.run(['openssl', 'passwd', '-6', '-salt', m.group(2), '-stdin'], input=NEW, capture_output=True,
                            text=True).stdout.strip() == m.group(1)
       and txt.splitlines()[1:] == pwfile(PW).splitlines()[1:], 'admin password change preserves the stream account')
    st, _, body = s.req('GET', '/', cookie=E)
    st2, _, body2 = s.req('GET', '/', cookie=A)
    ok('action="/login"' in body and 'Settings' in body2, 'other sessions ended, this one kept')
    def drops(n):   # the fake streamd records on its own thread: give it a moment
        for _ in range(50):
            if live_got.count((b'drop\n', 0)) >= n:
                return True
            time.sleep(0.05)
        return False
    ok(drops(1), 'password change: live views dropped')
    ok(s.login(PW) is None and s.login(NEW), 'old password refused, new one works')

    # --- dedicated RTSP stream credentials (generate, custom override, admin password isolation, redaction)
    st, _, body = s.req('GET', '/?tab=settings', cookie=A)
    ok('Sign in to RTSP as root' not in body and 'Generate random password' in body
       and body.count('data-copy="rtsp://parapet:stream-only@') == 2 and NEW not in body,
       'both stream URLs include only the dedicated login')
    st, h, _ = s.req('POST', '/access/rtsp', {'t': tok, 'action': 'gen'}, cookie=A)
    ok(st == 303 and h.get('location') == '/?m=rtspgen', 'POST /access/rtsp action=gen generates dedicated creds')
    pwf_gen = dict(l.split('=', 1) for l in (ROM / 'password').read_text().splitlines())
    ok(stat.S_IMODE((ROM / 'password').stat().st_mode) == 0o600
       and pwf_gen.get('RTSP_USER') == 'parapet' and pwf_gen.get('RTSP_REALM') == 'parapet'
       and re.fullmatch(r'[a-z2-9]{4}(-[a-z2-9]{4}){3}', pwf_gen.get('RTSP_PASS', ''))
       and pwf_gen.get('RTSP_HA1') == hashlib.md5(f'parapet:parapet:{pwf_gen["RTSP_PASS"]}'.encode()).hexdigest()
       and pwf_gen['SHADOW'] == m.group(1),
       'generated dedicated parapet RTSP creds (0600, HA1 matches, SHADOW preserved)')
    st, _, body = s.req('GET', '/', cookie=A)
    streams = body[body.index('id="tab-streams"'):body.index('id="tab-settings"')]
    ok('id="stream-login"' not in streams and 'RTSP credentials' not in streams and 'data-go="acc-rtsp"' in streams
       and 'Copy RTSP with password' not in streams and 'Include credentials' not in streams
       and 'id="rtsp-pw-val"' not in streams and NEW not in body,
       'Streams links to settings without a duplicate credentials panel or admin password')

    def check_stream_urls(page, userinfo):
        urls = re.findall(r'<code>(rtsp://[^<]+)</code><button [^>]*data-copy="([^"]+)">Copy</button>', page)
        ok(len(urls) == 2 and page.count('data-copy="rtsp://') == 2 and
           all(url == copied and url.startswith('rtsp://' + userinfo + '@') and url.endswith('/ch' + str(i))
               for i, (url, copied) in enumerate(urls)), 'one matching, credentialed RTSP address and Copy button per channel')
        ok(len(re.findall(r'data-copy="http://[^@"?]*/ch[01]\.jpg"', page)) == 2, 'JPEG copy stays separate')

    check_stream_urls(body, 'parapet:' + pwf_gen['RTSP_PASS'])
    _, _, logged_out = s.req('GET', '/?tab=streams')
    ok(pwf_gen['RTSP_PASS'] not in logged_out and 'id="rtsp-pw-val"' not in logged_out, 'logged-out page has no stream password')
    # Dedicated passwords do not share the minimum for the camera login.
    ok('id="rtsp-p" name="pw" minlength="1" maxlength="63"' in body and 'id="new" name="new" autocomplete="new-password" minlength="8"' in body,
       'stream and camera password inputs have independent minimum lengths')
    for short in ('1', '1234', 'a' * 63):
        st, h, _ = s.req('POST', '/access/rtsp', {'t': tok, 'action': 'set', 'user': 'viewer', 'pw': short}, cookie=A)
        saved = dict(l.split('=', 1) for l in (ROM / 'password').read_text().splitlines())
        ok(h.get('location') == '/?m=rtspsaved' and saved['RTSP_PASS'] == short and saved['SHADOW'] == m.group(1)
           and saved['RTSP_HA1'] == hashlib.md5(f'viewer:parapet:{short}'.encode()).hexdigest(),
           'accept a dedicated password of length ' + str(len(short)) + ' without changing the admin login')
        check_stream_urls(s.req('GET', '/?tab=streams', cookie=A)[2], 'viewer:' + short)
    # Reject root, invalid names and passwords that cannot be stored safely.
    for bad_u, bad_p in (('root', 'validpass123'), ('ROOT', 'validpass123'), ('bad@u', 'validpass123'), ('viewer', ''), ('viewer', 'a' * 64), ('viewer', 'a\nb'), ('viewer', 'a\0b')):
        st, h, _ = s.req('POST', '/access/rtsp', {'t': tok, 'action': 'set', 'user': bad_u, 'pw': bad_p}, cookie=A)
        ok(st == 303 and h.get('location') == '/?m=badrtsp', f'bad RTSP creds refused: ({bad_u!r}, {bad_p!r})')
    # Custom username + password with URL-special characters
    CUST_U, CUST_P = 'frigate_cam', 'str!eam@pw#99'
    st, h, _ = s.req('POST', '/access/rtsp', {'t': tok, 'action': 'set', 'user': CUST_U, 'pw': CUST_P}, cookie=A)
    ok(st == 303 and h.get('location') == '/?m=rtspsaved', 'custom RTSP credentials saved')
    pwf_cust = dict(l.split('=', 1) for l in (ROM / 'password').read_text().splitlines())
    ok(pwf_cust.get('RTSP_USER') == CUST_U and pwf_cust.get('RTSP_PASS') == CUST_P
       and pwf_cust.get('RTSP_HA1') == hashlib.md5(f'{CUST_U}:parapet:{CUST_P}'.encode()).hexdigest()
       and pwf_cust['SHADOW'] == m.group(1),
       'custom RTSP user/pass stored with matching HA1 and untouched SHADOW')
    st, _, body = s.req('GET', '/', cookie=A)
    check_stream_urls(body, 'frigate_cam:str%21eam%40pw%2399')
    # Diagnostics and logs must never expose RTSP_PASS
    (RUN / 'boot.log').write_text(f'0.50 test\nRTSP_PASS={CUST_P}\n')
    st_l, _, lb = s.req('GET', '/logs.txt?src=boot', cookie=A)
    st_d, _, diag = s.req('GET', '/diagnostics.txt', cookie=A)
    ok(st_l == 200 and CUST_P not in lb and '[redacted]' in lb and st_d == 200 and CUST_P not in diag and 'RTSP_PASS' not in diag,
       'RTSP_PASS redacted from logs and excluded from diagnostics')
    # Changing admin password while dedicated RTSP creds are active preserves RTSP creds untouched!
    NEW2 = 'admin-pw-three-3'
    st, h, _ = s.req('POST', '/password', {'t': tok, 'cur': NEW, 'new': NEW2, 'new2': NEW2}, cookie=A)
    pwf_after = dict(l.split('=', 1) for l in (ROM / 'password').read_text().splitlines())
    ok(h.get('location') == '/?m=pwchanged' and pwf_after['SHADOW'] != m.group(1)
       and pwf_after.get('RTSP_USER') == CUST_U and pwf_after.get('RTSP_PASS') == CUST_P
       and pwf_after.get('RTSP_HA1') == pwf_cust['RTSP_HA1'],
       'changing admin password preserves dedicated RTSP credentials untouched')
    NEW = NEW2

    # --- logout, reboot, limits
    F = s.login(NEW); ftok = s.token(F)
    st, h, _ = s.req('POST', '/logout', {'t': ftok}, cookie=F)
    ok(st == 303 and 'Max-Age=0' in h.get('set-cookie', ''), 'logout clears the cookie')
    ok(drops(3), 'logout: live views dropped')
    st, _, body = s.req('GET', '/', cookie=F)
    ok('action="/login"' in body, 'after logout: login page')
    st, _, body = s.req('POST', '/reboot', {'t': tok}, cookie=A)
    for _ in range(40):   # the page goes out first, then the hook runs
        if hooklog()[-1:] == ['reboot']:
            break
        time.sleep(0.05)
    ok(st == 200 and 'Restarting' in body and hooklog()[-1] == 'reboot', 'reboot: page, then hook reboot')
    st, _, _ = s.req('POST', '/login', raw_body=b'pw=' + b'x' * 20000)
    ok(st == 413, 'body over 16 KiB: 413')
    st, _, _ = s.req('PUT', '/', cookie=A)
    ok(st == 405, 'PUT: 405')
    st, _, _ = s.req('GET', '/etc/passwd', cookie=A)
    ok(st == 404, 'unknown path: 404')
    k = socket.create_connection(('127.0.0.1', s.port)); k.sendall(b'NONSENSE\r\n\r\n')
    ok(k.recv(100).startswith(b'HTTP/1.1 400'), 'garbage request: 400'); k.close()
    k = socket.create_connection(('127.0.0.1', s.port)); t0 = time.time()
    k.sendall(b'GET / HTTP/1.1\r\n'); k.settimeout(10)
    try:
        r = k.recv(100)
    except OSError:
        r = b''
    ok(time.time() - t0 < 8, f'a silent client is cut off after ~5 s ({time.time() - t0:.1f} s)'); k.close()
    st, _, _ = s.req('GET', '/', cookie=A)
    ok(st == 200, 'still serving after that')
    lg = s.stop()
    ok(PW not in lg and NEW not in lg and CUST_P not in lg and 'wrong-password' not in lg, 'no password in the log')
    ok('login refused from 127.0.0.1' in lg and 'password changed' in lg and 'set DAYNIGHT=night' in lg, 'actions logged')

    # --- lock-out after 10 wrong passwords in a minute; idle expiry
    s = Server({'WEBD_IDLE': '1'})
    for i in range(10):
        s.req('POST', '/login', {'pw': f'wrong{i}'})
    st, h, body = s.req('POST', '/login', {'pw': NEW})
    ok(st == 429 and 'wait a minute' in body and 'set-cookie' not in h, '10 wrong passwords: logins locked, even the right one')
    lg = s.stop()
    ok('logins locked for 60 s' in lg, 'lock-out logged')
    s = Server({'WEBD_IDLE': '1'})
    G = s.login(NEW)
    time.sleep(2.2)
    st, _, body = s.req('GET', '/', cookie=G)
    ok(G and 'action="/login"' in body, 'idle session expires')
    s.stop()

    # --- no password file
    (ROM / 'password').unlink()
    s = Server()
    st, h, body = s.req('POST', '/login', {'pw': NEW})
    ok(st == 403 and 'no password yet' in body and 'set-cookie' not in h, 'no password file: no login')
    s.stop()
finally:
    subprocess.run(['pkill', '-f', str(T)])
    subprocess.run(['rm', '-rf', str(T)])
print('WEBD-TEST OK' if not FAIL else f'{len(FAIL)} failure(s)')
sys.exit(1 if FAIL else 0)
