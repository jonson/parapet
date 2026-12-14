#!/usr/bin/env python3
"""Flow test of firmware setup mode (firmware/appfs/setup.sh) on the camera's own shell.

  tests/integration/test_setup_flow.py          (run by tools/build/build-appfs.sh; prints SETUP-FLOW-TEST OK)

Runs the real hotspot/setup/commit functions and the boot-time commit recovery from firmware/appfs/setup.sh, plus the
real firmware/appfs/udhcpc.script, under the STOCK rootfs BusyBox (uClibc ARM, via binfmt + QEMU_LD_PREFIX) with a PATH of
stock BusyBox applets and stubs only: a command the camera lacks fails here too. The form server is the ARM
firmware/out/parapet-setupd; the radio tools (hostapd, wpa_supplicant, wpa_cli, udhcpc, udhcpd, ifconfig) are stubs that
model the outcomes. `sleep` is scaled x0.05. Test values only: no real network names or keys.
"""
import base64, hashlib, os, queue, re, shutil, signal, socket, stat, subprocess, sys, tempfile, threading, time
import urllib.parse
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
HERE = REPO / 'firmware'
ROOTFS = Path(os.environ['PARAPET_ROOTFS'])
BUSYBOX = ROOTFS / 'bin/busybox'
SETUPD = HERE / 'out/parapet-setupd'
sys.path.insert(0, str(REPO / 'tests/fixtures'))
from prepare_v0_settings import profile_files  # noqa: E402

KEY = 'ssh-ed25519 ' + base64.b64encode(b'\0\0\0\x0bssh-ed25519\0\0\0\x20' + bytes(range(1, 33))).decode()
MAC = '02:00:00:00:ab:cd'
fails = []


def ok(cond, msg):
    print(('ok   ' if cond else 'FAIL ') + msg)
    if not cond:
        fails.append(msg)


STUBS = {
    # ifconfig wlan0 [ADDR netmask M] [up|down]: the address lives in state/addr
    'ifconfig': r'''[ "$1" = wlan0 ] || exit 1
if [ $# -eq 1 ]; then a=$(cat "$ST/addr" 2>/dev/null); echo "wlan0     Link encap:Ethernet"; [ -n "$a" ] && echo "          inet addr:$a  Bcast:x  Mask:x"; exit 0; fi
case "$2" in 0.0.0.0) rm -f "$ST/addr" ;; [0-9]*) echo "$2" > "$ST/addr" ;; esac
exit 0''',
    'hostapd': r'''[ -f "$ST/hostapd_fail" ] && exit 1
while [ $# -gt 1 ]; do [ "$1" = -P ] && P=$2; shift; done
/bin/sleep 600 & echo $! > "$P"; echo hostapd >> "$ST/calls"''',
    # a config without a network is the setup page's scanner; otherwise the SSID (hex) picks the outcome
    'wpa_supplicant': r'''for a; do case "$a" in -c*) C=${a#-c} ;; -P*) P=${a#-P} ;; esac; done
s=$(sed -n 's/^ *ssid=//p' "$C")
case "$s" in "") m=scan ;; 6c61622d676f6f64) m=good ;; 6c61622d77726f6e6770617373) m=wrongpass ;; *) m=absent ;; esac
echo $m > "$ST/wpa_mode"; date +%s.%N > "$ST/wpa_t0"; /bin/sleep 600 & echo $! > "$P"; echo "wpa_supplicant $m" >> "$ST/calls"''',
    'wpa_cli': r'''case "$*" in
*"raw STATUS"*) printf 'state=ENABLED\nssid[0]=Parapet-Setup-ABCD\nnum_sta[0]=1\n'; exit 0 ;;
*" scan_results") [ "$(cat "$ST/wpa_mode")" = scan ] || exit 1
  printf 'bssid / frequency / signal level / flags / ssid\n'
  printf 'aa:00:00:00:00:01\t2437\t-52\t[WPA2-PSK-CCMP][ESS]\tlab-good\n'
  printf 'aa:00:00:00:00:02\t2412\t-70\t[WPA2-PSK-CCMP][ESS]\tlab-wrongpass\n'; exit 0 ;;
*" scan") [ "$(cat "$ST/wpa_mode")" = scan ] && echo OK; exit 0 ;;
*status*) [ -f "$ST/wpa_mode" ] || exit 1
  e=$(awk -v a="$(date +%s.%N)" -v b="$(cat "$ST/wpa_t0")" 'BEGIN{print int((a-b)*10)}')
  case $(cat "$ST/wpa_mode") in
  good) [ "$e" -ge 5 ] && echo wpa_state=COMPLETED || echo wpa_state=SCANNING ;;
  wrongpass) [ $((e % 2)) = 0 ] && echo wpa_state=4WAY_HANDSHAKE || echo wpa_state=DISCONNECTED ;;
  *) echo wpa_state=SCANNING ;;
  esac ;;
esac''',
    # udhcpc ... -s SCRIPT -p PIDFILE: run the real script (stock busybox sh) with the offer in state/dhcp_ip
    # (state/dhcp_none: no DHCP answer); -r (v0-v2's requested address) must no longer be passed
    'udhcpc': r'''for a; do [ "$a" = -r ] && echo "udhcpc -r" >> "$ST/calls"; case "$a" in hostname:*) echo "udhcpc $a" >> "$ST/calls" ;; esac; done
case " $* " in *" -O router "*) ;; *) exit 1 ;; esac
case " $* " in *" -O dns "*) ;; *) exit 1 ;; esac
while [ $# -gt 0 ]; do case "$1" in -s) S=$2; shift ;; -p) P=$2; shift ;; esac; shift; done
/bin/sleep 600 & echo $! > "$P"
[ -f "$ST/dhcp_none" ] && exit 0
ip=$(cat "$ST/dhcp_ip" 2>/dev/null || echo 192.0.2.106)
interface=wlan0 ip=$ip subnet=255.255.255.0 dns=192.0.2.53 "$BB/sh" "$S" bound''',
    # The flow sandbox has no network device. The real route table is exercised in test_dhcp_route.sh.
    'route': '[ "$1" = -n ]',
    'udhcpd': 'exec /bin/sleep 600',
    'dumpleases': 'echo "aa:bb:cc:dd:ee:ff 192.168.4.100 phone 00:09:59"',
    'sleep': 'exec /bin/sleep "$(/usr/bin/awk -v s="$1" \'BEGIN{print s*0.05}\')"',
    'dropbearmulti': r'''[ "$1 $2 $3 $4" = "dropbearkey -t ed25519 -f" ] || exit 1; echo TEST-HOSTKEY > "$5"''',
    # microSD: the card is state/card (read-only while "mounted" ro); state/card_fs (vfat|exfat|none) and
    # state/card_dev (the device path it is on); state/card_locked: the write-protect switch
    'mount': r'''case "$*" in
*remount,rw*) [ -f "$ST/card_locked" ] && exit 1; chmod -R u+w "$ST/card"; echo "mount remount,rw" >> "$ST/calls"; exit 0 ;;
*remount,ro*) chmod -R a-w "$ST/card"; echo "mount remount,ro" >> "$ST/calls"; exit 0 ;;
esac
[ "$1 $3 $4" = "-t -o ro" ] || exit 1
[ "$2" = "$(cat "$ST/card_fs" 2>/dev/null)" ] && [ "$5" = "$(cat "$ST/card_dev" 2>/dev/null)" ] || { echo "mount $2 $5 failed" >> "$ST/calls"; exit 1; }
rm -r "$6" && ln -s "$ST/card" "$6" && chmod -R a-w "$ST/card" && echo "mount $2 ro $5" >> "$ST/calls"''',
    'umount': r'''[ -L "$1" ] || exit 1; rm "$1" && mkdir "$1"; chmod -R u+w "$ST/card"; echo "umount" >> "$ST/calls"''',
}


class Camera:
    """One run of setup.sh's functions in a fresh sandbox."""

    def __init__(self, name, saved='full', setup_secs=600):
        """saved: 'full' (a provisioned v0-v2 profile, incl. the old network.conf), 'base' (a fresh camera with
        its install files: SSH key + stream receiver only), or None (nothing at all)."""
        self.t = Path(tempfile.mkdtemp(prefix=f'parapet-test-flow-{name}.'))
        t = self.t
        self.port = free_port()
        for d in ('bb', 'stub', 'state', 'sys', 'run', 'rom', 'ipc/parapet', 'dev'):
            (t / d).mkdir(parents=True)
        for a in subprocess.run([BUSYBOX, '--list'], capture_output=True, text=True,
                                env={'QEMU_LD_PREFIX': str(ROOTFS)}).stdout.split():
            (t / 'bb' / a).symlink_to(BUSYBOX)
        hdr = f'#!/bin/sh\nST={t}/state; BB={t}/bb; export PATH={t}/stub:{t}/bb\n'
        for n, body in STUBS.items():
            p = (t / 'ipc/parapet' if n == 'dropbearmulti' else t / 'stub') / n
            p.write_text(hdr + body + '\n'); p.chmod(0o755)
        shutil.copy(SETUPD, t / 'ipc/parapet/parapet-setupd')
        shutil.copy(HERE / 'appfs/udhcpc.script', t / 'ipc/parapet/udhcpc.script')
        (t / 'ipc/parapet/VERSION').write_text('parapet v99 test\n')
        (t / 'sys/address').write_text(MAC + '\n')
        src = (HERE / 'appfs/setup.sh').read_text()
        fns = src[src.index('\nAP_IP=192.168.4.1\n'):src.index('\nstep() {')]
        for a, b in (('/ipc/bin/', f'{t}/stub/'), ('/sys/class/net/wlan0/address', f'{t}/sys/address'),
                     ('AP_IP=192.168.4.1', 'AP_IP=127.0.0.1'), ('$AP_IP 80 ', f'$AP_IP {self.port} '),
                     ('SETUP_SECS=600 ', f'SETUP_SECS={setup_secs} '),
                     ('SD_DEVS="/dev/mmcblk0p1 /dev/mmcblk0"', f'SD_DEVS="{t}/dev/mmcblk0p1 {t}/dev/mmcblk0"'),
                     ('[ -b $dev ]', '[ -e $dev ]')):
            assert a in fns, a
            fns = fns.replace(a, b)
        (t / 'fns.sh').write_text(fns)
        rec = src[src.index('# a factory reset cut short'):src.index('[ -d $R ] && rm -rf $R.new $R.old\n') + 34]
        (t / 'recover.sh').write_text(rec)
        (t / 'run.sh').write_text(f'''PATH={t}/stub:{t}/bb
T={t}; R=$T/rom/parapet; RUN=$T/run; D=$T/ipc/parapet; LOG=$RUN/boot.log
say() {{ echo "parapet: $*"; }}
case "$1" in
setup) . $T/fns.sh; setup_mode; echo "setup_mode rc=$?"; [ -r $RUN/wpa.pid ] && echo "client left up" ;;
recover) . $T/recover.sh; echo "recover done" ;;
requested) . $T/fns.sh; setup_requested; echo "requested rc=$?" ;;
sd) . $T/fns.sh; sd_card; echo "sd rc=$? force=$FORCE_SETUP nostack=$DEV_NOSTACK nowd=$DEV_NOWD flags=$DEV_FLAGS"
    echo "note=$SETUP_NOTE"; profile_ok && echo "profile complete"; [ -r $RUN/wpa.pid ] && echo "client left up"; [ -L $RUN/sd ] && echo "card left mounted" ;;
esac
''')
        self.R = t / 'rom/parapet'
        if saved:
            self.R.mkdir()
            files = profile_files('192.0.2.106/24', '192.0.2.102', 253367, self.keyfile(), 'lab-good', 'test-passphrase')
            files['dropbear_ed25519_host_key'] = b'SAVED-HOSTKEY\n'
            files['authorized_keys'] = (KEY + ' test@example.invalid\n').encode()   # include a public key comment
            files['password'] = b'SHADOW=$6$abcdefghabcdefgh$x\nRTSP_USER=parapet\nRTSP_REALM=parapet\nRTSP_HA1=ca4b35be5e3fe19c5ecd02a2eff3a531\nRTSP_PASS=stream-only\n'   # v5: provisioned
            if saved == 'base':
                files = {n: files[n] for n in ('stream.conf', 'authorized_keys')}
            self.base_files = files
            for n, data in files.items():
                (self.R / n).write_bytes(data); (self.R / n).chmod(0o600)
        self.lines, self.q, self.p = [], queue.Queue(), None

    def keyfile(self):
        k = self.t / 'k.pub'; k.write_text(KEY + ' test\n'); return k

    def snapshot(self):
        return {p.name: hashlib.md5(p.read_bytes()).hexdigest() for p in sorted(self.R.iterdir())} if self.R.is_dir() else None

    def start(self, mode='setup'):
        env = {'QEMU_LD_PREFIX': str(ROOTFS), 'PATH': '/usr/bin:/bin', 'SETUPD_DNS_PORT': '0'}   # no port 53 on the host
        env['RESOLV_CONF'] = str(self.t / 'run/resolv.conf')
        self.p = subprocess.Popen([str(BUSYBOX), 'sh', str(self.t / 'run.sh'), mode], stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True, env=env, start_new_session=True)
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.p.stdout:
            self.lines.append(line.rstrip()); self.q.put(line.rstrip())

    def expect(self, pattern, timeout=90):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                line = self.q.get(timeout=max(0.1, end - time.monotonic()))
            except queue.Empty:
                break
            if re.search(pattern, line):
                return line
        return None

    def http(self, method, fields=None, path=None):
        body = urllib.parse.urlencode(fields).encode() if fields else b''
        path = path or ('/save' if method == 'POST' else '/')
        raw = (f'{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n'
               f'Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n\r\n').encode() + body
        for _ in range(100):
            try:
                s = socket.create_connection(('127.0.0.1', self.port), timeout=10); break
            except OSError:
                time.sleep(0.1)
        s.sendall(raw); out = b''
        while (b := s.recv(65536)):
            out += b
        s.close()
        head, _, page = out.partition(b'\r\n\r\n')
        return int(head.split()[1]), page.decode('utf-8', 'replace')

    def finish(self, timeout=60):
        try:
            self.p.wait(timeout)
        except subprocess.TimeoutExpired:
            ok(False, 'shell finished in time')
        time.sleep(0.3)
        return '\n'.join(self.lines)

    def cleanup(self):
        if self.p and self.p.poll() is None:
            os.killpg(self.p.pid, signal.SIGKILL)
        subprocess.run(['pkill', '-f', f'{self.t}/'], capture_output=True)
        pids = [l.split()[0] for l in subprocess.run(['ps', '-eo', 'pid,args'], capture_output=True, text=True).stdout.splitlines()]
        for f in self.t.rglob('*.pid'):
            try:
                os.kill(int(f.read_text().strip()), signal.SIGKILL)
            except (ValueError, OSError):
                pass
        shutil.rmtree(self.t, ignore_errors=True)


def free_port():
    s = socket.socket(); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); return p


def form(**kw):
    """The v3 page: a listed network (net=hex of its name) or net=other + ssid, and the password."""
    f = {'net': 'other', 'ssid': '', 'psk': ''}
    f.update(kw); return f


def alive(pidfile):
    try:
        os.kill(int(Path(pidfile).read_text()), 0); return True
    except (OSError, ValueError):
        return False


def scenario_forced_retry_then_keep():
    """Existing profile: forced setup, a wrong network first (must fail, nothing stored, hotspot back with the reason),
    then 'keep the saved Wi-Fi' (must store an identical profile, the old network.conf included)."""
    c = Camera('forced')
    try:
        before = c.snapshot(); c.start()
        ok(bool(c.expect(r'setup: Wi-Fi scan: 2 access points in range')), 'A: scan before the hotspot')
        ok(bool(c.expect(r'setup hotspot up: Parapet-Setup-ABCD at 127\.0\.0\.1 \(round 1\)')), 'A: hotspot round 1')
        calls = (c.t / 'state/calls').read_text().split('\n')
        ok(calls[:2] == ['wpa_supplicant scan', 'hostapd'], 'A: scanner first, then the hotspot')
        st, page = c.http('GET')
        ok(st == 200 and f'value="{"lab-good".encode().hex()}"' in page and 'lab-wrongpass' in page
           and 'name="keep"' not in page and 'name="camera"' not in page, 'A: scanned networks listed, Wi-Fi fields only')
        m = re.search(r'id="ttl" data-s="(\d+)"', page)
        ok(m and 590 <= int(m[1]) <= 600, f'A: saved profile: the page counts down to the hotspot close (SETUPD_LIMIT, {m and m[1]})')
        st, page = c.http('POST', form(ssid='lab-absent', psk='wrong-passphrase'))
        ok(st == 200 and 'id="connecting"' in page, 'A: candidate accepted by the form')
        ok(bool(c.expect(r'setup: settings received \(round 1\)')), 'A: shell got the candidate')
        ok(bool(c.expect(r'setup: attempt failed: the Wi-Fi network was not found')), 'A: "not found" reported')
        ok(c.snapshot() == before, 'A: saved profile untouched after the failed attempt')
        ok(bool(c.expect(r'setup hotspot up: .* \(round 2\)')), 'A: hotspot back for round 2')
        st, page = c.http('GET')
        ok('The last attempt failed:</b> the Wi-Fi network was not found' in page, 'A: reason shown on the page')
        ok(bool(c.expect(r'AP: page served \(1\)')), 'A: page count starts again each round')
        st, page = c.http('POST', form(keep='1', net=''))
        ok(st == 200, 'A: keep-saved accepted')
        ok(bool(c.expect(r'setup: the router gave 192\.0\.2\.106')), 'A: lease reported')
        ok('udhcpc hostname:parapet-abcd' in (c.t / 'state/calls').read_text(), 'A: default camera name sent to the router')
        conf = (c.t / 'run/ap/udhcpd.conf').read_text()
        ok('option router 127.0.0.1' in conf and 'option dns 127.0.0.1' in conf, 'A: hotspot DHCP names the camera as router + DNS')
        ok(bool(c.expect(r'setup saved: profile unchanged')), 'A: "profile unchanged"')
        out = c.finish()
        ok('setup_mode rc=0' in out and 'client left up' not in out, 'A: rc 0, client torn down for the normal start')
        ok((c.t / 'run/resolv.conf').read_text() == '', 'A: tearing down the candidate removes its DNS settings')
        ok(c.snapshot() == before, 'A: profile byte-identical afterwards')
        ok(not Path(str(c.R) + '.new').exists() and not Path(str(c.R) + '.old').exists(), 'A: no .new/.old left')
        ok(not any(alive(p) for p in c.t.rglob('*.pid')), 'A: no hotspot/client process left running')
        ok('lab-absent' not in out and 'wrong-passphrase' not in out, 'A: no Wi-Fi name/password on the console')
        ok('udhcpc -r' not in (c.t / 'state/calls').read_text(), 'A: no requested address sent to DHCP')
    finally:
        c.cleanup()


def scenario_fresh_camera():
    """A camera with only its install files (SSH key, stream receiver): wrong password, no DHCP answer, a rescan,
    then success on a listed network with whatever address the router gives."""
    c = Camera('fresh', saved='base')
    try:
        c.start()
        ok(bool(c.expect(r'\(round 1\)')), 'B: hotspot round 1 (no Wi-Fi saved)')
        before_b = c.snapshot()
        c.http('POST', form(net='lab-wrongpass'.encode().hex(), psk='test-passphrase', pw='fresh-camera-pw'))
        ok(bool(c.expect(r'attempt failed: the Wi-Fi network answered but the connection failed')), 'B: wrong password reported')
        ok(sorted(p.name for p in c.R.iterdir()) == ['authorized_keys', 'stream.conf'], 'B: nothing stored')
        ok(bool(c.expect(r'\(round 2\)')), 'B: round 2')
        (c.t / 'state/dhcp_none').write_text('1')
        c.http('POST', form(net='lab-good'.encode().hex(), psk='test-passphrase', pw='fresh-camera-pw'))
        ok(bool(c.expect(r'attempt failed: the camera joined the Wi-Fi but got no address from the router')), 'B: no lease reported')
        ok(bool(c.expect(r'\(round 3\)')), 'B: round 3')
        (c.t / 'state/dhcp_none').unlink()
        st, page = c.http('POST', path='/rescan')
        ok(st == 200 and bool(c.expect(r'setup: rescan requested \(round 3\)')), 'B: rescan asked for')
        ok(bool(c.expect(r'Wi-Fi scan: 2 access points')) and bool(c.expect(r'\(round 4\)')), 'B: scanned again, round 4')
        st, page = c.http('GET')
        ok('got no address from the router' in page, 'B: the last failure is still shown after a rescan')
        (c.t / 'state/dhcp_ip').write_text('192.0.2.50')
        ok('id="ttl"' not in page and 'action="/save"' in page, 'B: no profile: no countdown (no time limit); one-screen form')
        ok(c.snapshot() == before_b, 'B: nothing stored yet')
        c.http('POST', form(net='lab-good'.encode().hex(), psk='test-passphrase', name='Porch', tz='Europe/London', pw='fresh-camera-pw'))
        ok(bool(c.expect(r'setup: the router gave 192\.0\.2\.50')), 'B: any lease accepted')
        ok('udhcpc hostname:porch' in (c.t / 'state/calls').read_text(), 'B: the new camera name sent to the router')
        ok(bool(c.expect(r"creating this camera's SSH host key")), 'B: host key created')
        line = c.expect(r'setup saved: changed')
        ok(line and line.endswith('changed camera.conf dropbear_ed25519_host_key password wpa_supplicant.conf'),
           'B: Wi-Fi, camera name, password + host key new, install files kept')
        out = c.finish()
        ok('setup_mode rc=0' in out, 'B: rc 0')
        want = profile_files('192.0.2.106/24', '192.0.2.102', 253367, c.keyfile(), 'lab-good', 'test-passphrase')
        got = {p.name: p.read_bytes() for p in c.R.iterdir()}
        ok(sorted(got) == ['authorized_keys', 'camera.conf', 'dropbear_ed25519_host_key', 'password', 'stream.conf', 'wpa_supplicant.conf']
           and got['wpa_supplicant.conf'] == want['wpa_supplicant.conf']
           and got['password'].startswith(b'SHADOW=$6$')
           and b'fresh-camera-pw' not in got['password']
           and got['camera.conf'] == b'NAME=porch\nTIMEZONE=Europe/London\n'
           and all(got[n] == c.base_files[n] for n in ('authorized_keys', 'stream.conf')),
           'B: stored = install files as they were + the Wi-Fi (as prepare_v0_settings) + host key')
        ok(all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in c.R.iterdir()) and stat.S_IMODE(c.R.stat().st_mode) == 0o700,
           'B: 0600 files in a 0700 directory')
    finally:
        c.cleanup()


def scenario_not_ready():
    """v5: no install files at all: the page alone sets the camera up (Wi-Fi + password); no SSH key needed."""
    c = Camera('empty', saved=None)
    try:
        c.start()
        ok(bool(c.expect(r'\(round 1\)')), 'F: hotspot opens without any profile')
        st, page = c.http('GET')
        ok('not ready' not in page and 'name="pw"' in page, 'F: the full form, with the camera password')
        st, page = c.http('POST', form(net='lab-good'.encode().hex(), psk='test-passphrase'))
        ok(st == 400 and 'choose a camera password' in page and not c.R.exists(), 'F: no password: nothing stored')
        st, _ = c.http('POST', form(net='lab-good'.encode().hex(), psk='test-passphrase', pw='only-the-page'))
        line = c.expect(r'setup saved: changed')
        out = c.finish()
        got = sorted(p.name for p in c.R.iterdir()) if c.R.is_dir() else None
        ok(st == 200 and 'setup_mode rc=0' in out and got == ['dropbear_ed25519_host_key', 'password', 'wpa_supplicant.conf'],
           f'F: stored Wi-Fi + password + new host key, nothing else needed ({got})')
    finally:
        c.cleanup()


def scenario_forced_timeout():
    c = Camera('timeout', setup_secs=6)
    try:
        before = c.snapshot(); c.start()
        ok(bool(c.expect(r'no settings within 6s: keeping the saved profile')), 'C: forced setup times out')
        out = c.finish()
        ok('setup_mode rc=1' in out and c.snapshot() == before, 'C: rc 1, saved profile untouched')
    finally:
        c.cleanup()


def scenario_hotspot_fails_with_profile():
    c = Camera('nohostapd')
    try:
        (c.t / 'state/hostapd_fail').write_text('1'); c.start()
        ok(bool(c.expect(r'setup: hotspot failed: hostapd did not start')), 'D: hostapd failure reported')
        out = c.finish()
        ok('setup_mode rc=1' in out, 'D: falls back to the saved profile')
    finally:
        c.cleanup()


def scenario_recovery():
    """Power cut during a commit: every intermediate state ends with exactly one complete profile."""
    cases = {
        'after .complete, before any rename (old kept)': ({'': 'OLD', '.new': 'NEW+'}, 'OLD'),
        'between the renames (finish the new one)': ({'.new': 'NEW+', '.old': 'OLD'}, 'NEW'),
        'between the renames, new incomplete (roll back)': ({'.new': 'NEW', '.old': 'OLD'}, 'OLD'),
        'after both renames (drop .old)': ({'': 'NEW', '.old': 'OLD'}, 'NEW'),
        'partial .new, nothing else changed': ({'': 'OLD', '.new': 'NEW'}, 'OLD'),
    }
    for name, (dirs, want) in cases.items():
        c = Camera('recover', saved=None)
        try:
            for suffix, tag in dirs.items():
                d = Path(str(c.R) + suffix); d.mkdir()
                (d / 'network.conf').write_text(tag.rstrip('+'))
                if tag.endswith('+'):
                    (d / '.complete').write_text('')
            c.start('recover'); c.finish()
            left = sorted(p.name for p in c.R.parent.iterdir())
            ok(left == ['parapet'] and (c.R / 'network.conf').read_text() == want and not (c.R / '.complete').exists(),
               f'E: {name} -> {want}')
        finally:
            c.cleanup()

    c = Camera('unrelated-profile', saved=None)
    try:
        other = c.R.parent / 'defender'
        other.mkdir()
        (other / 'camera.conf').write_text('NAME=other\n')
        c.start('recover'); c.finish()
        ok(not c.R.exists() and (other / 'camera.conf').read_text() == 'NAME=other\n',
           'E: recovery leaves pre-Parapet settings alone')
    finally:
        c.cleanup()


def scenario_reset_and_request():
    """a factory reset cut short is finished at boot (only the RNG seed kept); the dashboard's setup request
    is consumed once."""
    for name, (with_r, seed) in {'after the move, before the new directory': (False, True),
                                 'new directory made, seed not moved yet': (True, True),
                                 'no seed at all': (False, False)}.items():
        c = Camera('reset', saved=None)
        try:
            old = Path(str(c.R) + '.reset'); old.mkdir()
            for n in ('wpa_supplicant.conf', 'password', 'dropbear_ed25519_host_key'):
                (old / n).write_text('OLD ' + n)
            if seed:
                (old / 'random-seed').write_bytes(b'S' * 32)
            if with_r:
                c.R.mkdir()
            c.start('recover'); out = c.finish()
            left = sorted(p.name for p in c.R.parent.iterdir())
            got = sorted(p.name for p in c.R.iterdir()) if c.R.is_dir() else None
            ok(left == ['parapet'] and got == (['random-seed'] if seed else []) and 'factory reset finished' in out
               and stat.S_IMODE(c.R.stat().st_mode) == 0o700, f'H: factory reset cut short {name}: finished ({got})')
        finally:
            c.cleanup()
    c = Camera('request')
    try:
        before = c.snapshot()
        c.start('requested'); out = c.finish()
        ok('requested rc=1' in out and c.snapshot() == before, 'H: no request: normal boot, nothing changed')
        (c.R / 'setup.request').write_text('')
        c.start('requested'); out = c.finish()
        ok('requested rc=0' in out and 'setup mode requested from the dashboard' in out and c.snapshot() == before,
           'H: request: setup mode, the flag consumed, the profile otherwise untouched')
    finally:
        c.cleanup()


def sd_camera(name, saved=None, fs='vfat', dev='mmcblk0p1', files=None, devs=('mmcblk0', 'mmcblk0p1'), locked=False):
    c = Camera(name, saved=saved)
    for d in devs:
        (c.t / 'dev' / d).write_text('')
    (c.t / 'state/card_fs').write_text(fs)
    (c.t / 'state/card_dev').write_text(str(c.t / 'dev' / dev))
    if locked:
        (c.t / 'state/card_locked').write_text('1')
    card = c.t / 'state/card'
    for rel, data in (files or {}).items():
        (card / rel).parent.mkdir(parents=True, exist_ok=True)
        (card / rel).write_text(data)
    return c, card


def tree(d):
    return {str(p.relative_to(d)): p.read_bytes().decode() for p in sorted(d.rglob('*')) if p.is_file()}


def calls(c):
    f = c.t / 'state/calls'
    return f.read_text().splitlines() if f.exists() else []


SETUP_TXT = 'WIFI_NAME=lab-good\r\nWIFI_PASSWORD=test-passphrase\r\nCAMERA_PASSWORD=card camera pw\r\nCAMERA_NAME=porch\r\n'


def scenario_sd_card():
    """microSD profile import (only without a complete profile, tried like a setup form, card marked) and the
    developer overrides (a whitelist, never stored)."""
    c = Camera('sd-none')
    try:
        before = c.snapshot(); c.start('sd'); out = c.finish()
        ok('sd rc=0 force= nostack= nowd= flags=' in out and 'microSD' not in out and not calls(c) and c.snapshot() == before,
           'I: no card: nothing happens')
    finally:
        c.cleanup()
    c, card = sd_camera('sd-recovery', saved='full', fs='none')
    try:
        c.start('sd'); out = c.finish()
        cl = calls(c)
        ok('is not FAT or exFAT: not used' in out and all(str(c.t / 'dev/mmcblk0p1') in l for l in cl if l.startswith('mount'))
           and len(cl) == 2 and 'card left mounted' not in out,
           f"I: a card whose p1 is not FAT (e.g. blank): FAT and exFAT tried on p1 only, never the whole card or ext4 ({cl})")
    finally:
        c.cleanup()
    c, card = sd_camera('sd-import', saved=None, files={'parapet/import/setup.txt': SETUP_TXT,
                                                         'parapet/import/dashboard.conf': 'LED=on\n', 'other/photo.jpg': 'x'})
    try:
        c.start('sd'); out = c.finish()
        got = sorted(p.name for p in c.R.iterdir()) if c.R.is_dir() else None
        ok('microSD: profile imported' in out and 'profile complete' in out and 'client left up' not in out
           and got == ['camera.conf', 'dashboard.conf', 'dropbear_ed25519_host_key', 'password', 'wpa_supplicant.conf']
           and (c.R / 'camera.conf').read_text() == 'NAME=porch\nTIMEZONE=\n' and (c.R / 'dashboard.conf').read_text() == 'LED=on\n'
           and b'card camera pw' not in (c.R / 'password').read_bytes(),
           f'I: new camera + import card: Wi-Fi tried, profile stored with a new host key ({got})')
        ok('udhcpc hostname:porch' in (c.t / 'state/calls').read_text(), 'I: the imported camera name sent to the router')
        t = tree(card)
        ok(sorted(t) == ['other/photo.jpg', 'parapet/import.done/dashboard.conf', 'parapet/import.done/result.txt']
           and t['parapet/import.done/result.txt'].startswith('imported by camera porch, parapet v99 test; setup.txt deleted'),
           f'I: card marked: setup.txt (clear passwords) deleted, import/ -> import.done/ with result.txt, nothing else touched ({sorted(t)})')
        cl = calls(c)
        ok([' '.join(l.split()[:2]) for l in cl if l.startswith(('mount', 'umount'))]
           == ['mount vfat', 'mount remount,rw', 'mount remount,ro', 'umount'] and 'card left mounted' not in out,
           'I: read-only until the import worked, then rw only to mark it, unmounted')
    finally:
        c.cleanup()
    c, card = sd_camera('sd-set-up', saved='full', files={'parapet/import/setup.txt': SETUP_TXT})
    try:
        before = c.snapshot(); c.start('sd'); out = c.finish()
        ok('profile import skipped: this camera is set up already' in out and c.snapshot() == before
           and tree(card) == {'parapet/import/setup.txt': SETUP_TXT} and not any('remount' in l for l in calls(c)),
           'I: a set-up camera ignores an import card (needs a factory reset first); card not written')
    finally:
        c.cleanup()
    for name, txt, why in (('wrongpass', SETUP_TXT.replace('lab-good', 'lab-wrongpass'), 'the Wi-Fi network answered but the connection failed'),
                           ('badfile', SETUP_TXT + 'WIFI_SSID=x\r\n', 'setup.txt line 5: unknown setting WIFI_SSID')):
        c, card = sd_camera(f'sd-{name}', saved=None, files={'parapet/import/setup.txt': txt})
        try:
            c.start('sd'); out = c.finish()
            t = tree(card)
            ok(f'microSD: import failed: {why}' in out and f"note=the microSD card's settings did not work: {why}" in out
               and not c.R.exists() and 'profile complete' not in out and 'client left up' not in out
               and sorted(t) == ['parapet/import-result.txt', 'parapet/import/setup.txt'] and t['parapet/import/setup.txt'] == txt
               and t['parapet/import-result.txt'].startswith(f'not imported: {why}'),
               f'I: import that does not work ({name}): nothing stored, reason on the card and for the setup page')
        finally:
            c.cleanup()
    c, card = sd_camera('sd-locked', saved=None, locked=True, files={'parapet/import/setup.txt': SETUP_TXT})
    try:
        c.start('sd'); out = c.finish()
        ok('microSD: profile imported' in out and 'the card is read-only: not marked' in out and 'profile complete' in out
           and tree(card) == {'parapet/import/setup.txt': SETUP_TXT}, 'I: write-protected card: imported, card left as it was')
    finally:
        c.cleanup()
    dev = ('﻿SETUP=force\r\nSTACK=off\r\nWATCHDOG=off\r\nFLAGS=23991\r\nFLAGS=12x\r\nSSHPW=on\r\nSTACK=on\r\n'
           '# a comment\r\nlower=1\r\n$(reboot)=1\r\n')
    c, card = sd_camera('sd-dev', saved='full', fs='exfat', dev='mmcblk0', devs=('mmcblk0',), files={'parapet/dev.txt': dev})
    try:
        before = c.snapshot(); c.start('sd'); out = c.finish()
        ov = (c.t / 'run/dev-override').read_text() if (c.t / 'run/dev-override').exists() else None
        ok('force=1 nostack=1 nowd=1 flags=23991' in out and ov == 'SETUP=force\nSTACK=off\nWATCHDOG=off\nFLAGS=23991\n',
           f'I: dev.txt on a card with no partition table (exFAT): the four overrides, BOM/CRLF handled ({ov!r})')
        ok('FLAGS is not a number: ignored' in out and 'SSHPW ignored' in out and 'STACK ignored' in out
           and 'lower' not in out and 'reboot' not in out and c.snapshot() == before and tree(card) == {'parapet/dev.txt': dev}
           and not any('remount' in l for l in calls(c)),
           'I: anything else ignored (logged by key only), nothing stored on /rom, card not written')
    finally:
        c.cleanup()


def scenario_boot_led_default():
    """setup.sh applies LED=off at boot when dashboard.conf is missing or has no LED=, and honors LED=on/off."""
    src = (HERE / 'appfs/setup.sh').read_text()
    m = re.search(r'(?m)^[ \t]+led=\$\(sed -n [^\n]+\n[ \t]+\$D/webd-hook\.sh led [^\n]+\n', src)
    ok(bool(m), 'G: boot LED snippet found in setup.sh')
    if not m:
        return
    snippet = m.group(0)
    cases = [
        ('missing dashboard.conf', None, 'led off'),
        ('dashboard.conf without LED=', 'DAYNIGHT=auto\n', 'led off'),
        ('dashboard.conf LED=on', 'DAYNIGHT=auto\nLED=on\n', 'led on'),
        ('dashboard.conf LED=off', 'LED=off\n', 'led off'),
    ]
    for label, conf, want in cases:
        t = Path(tempfile.mkdtemp(prefix='parapet-test-led.'))
        try:
            for d in ('bb', 'rom/parapet', 'ipc/parapet'):
                (t / d).mkdir(parents=True)
            for a in subprocess.run([BUSYBOX, '--list'], capture_output=True, text=True,
                                    env={'QEMU_LD_PREFIX': str(ROOTFS)}).stdout.split():
                (t / 'bb' / a).symlink_to(BUSYBOX)
            hook = t / 'ipc/parapet/webd-hook.sh'
            hook.write_text(f'#!{t}/bb/sh\necho "$*" > {t}/led.call\n')
            hook.chmod(0o755)
            if conf is not None:
                (t / 'rom/parapet/dashboard.conf').write_text(conf)
            script = f'PATH={t}/bb\nR={t}/rom/parapet\nD={t}/ipc/parapet\nsay() {{ echo "$*"; }}\n{snippet}'
            r = subprocess.run([str(BUSYBOX), 'sh', '-c', script], capture_output=True, text=True,
                               env={'QEMU_LD_PREFIX': str(ROOTFS), 'PATH': '/usr/bin:/bin'}, timeout=30)
            got = (t / 'led.call').read_text().strip() if (t / 'led.call').exists() else ''
            ok(r.returncode == 0 and got == want, f'G: {label} -> {got!r} (want {want!r})')
        finally:
            shutil.rmtree(t, ignore_errors=True)
    # fallback FLAGS without stream.conf must enable AUTONIGHT + NIGHTMONO + LIGHTLOG (253367)
    ok('FLAGS=${DEV_FLAGS:-${FLAGS:-253367}}' in src, 'G: setup.sh default FLAGS includes AUTONIGHT + NIGHTMONO + LIGHTLOG (253367)')
    # setup.sh applies WHITELIGHT=off at boot when unset, and honors WHITELIGHT=on/off
    mw = re.search(r'(?m)^[ \t]+wl=\$\(sed -n [^\n]+\n[ \t]+\$D/webd-hook\.sh whitelight [^\n]+\n', src)
    ok(bool(mw), 'G: boot WHITELIGHT snippet found in setup.sh')
    if mw:
        wsnip = mw.group(0)
        for label, conf, want in (
            ('missing dashboard.conf', None, 'whitelight off'),
            ('dashboard.conf without WHITELIGHT=', 'DAYNIGHT=auto\n', 'whitelight off'),
            ('dashboard.conf WHITELIGHT=on', 'WHITELIGHT=on\n', 'whitelight on'),
            ('dashboard.conf WHITELIGHT=off', 'WHITELIGHT=off\n', 'whitelight off'),
        ):
            t = Path(tempfile.mkdtemp(prefix='parapet-test-wl.'))
            try:
                for d in ('bb', 'rom/parapet', 'ipc/parapet'):
                    (t / d).mkdir(parents=True)
                for a in subprocess.run([BUSYBOX, '--list'], capture_output=True, text=True,
                                        env={'QEMU_LD_PREFIX': str(ROOTFS)}).stdout.split():
                    (t / 'bb' / a).symlink_to(BUSYBOX)
                hook = t / 'ipc/parapet/webd-hook.sh'
                hook.write_text(f'#!{t}/bb/sh\necho "$*" > {t}/wl.call\n')
                hook.chmod(0o755)
                if conf is not None:
                    (t / 'rom/parapet/dashboard.conf').write_text(conf)
                script = f'PATH={t}/bb\nR={t}/rom/parapet\nD={t}/ipc/parapet\nsay() {{ echo "$*"; }}\n{wsnip}'
                r = subprocess.run([str(BUSYBOX), 'sh', '-c', script], capture_output=True, text=True,
                                   env={'QEMU_LD_PREFIX': str(ROOTFS), 'PATH': '/usr/bin:/bin'}, timeout=30)
                got = (t / 'wl.call').read_text().strip() if (t / 'wl.call').exists() else ''
                ok(r.returncode == 0 and got == want, f'G: whitelight {label} -> {got!r} (want {want!r})')
            finally:
                shutil.rmtree(t, ignore_errors=True)


if __name__ == '__main__':
    if not SETUPD.is_file():
        sys.exit('build firmware/out/parapet-setupd first (tools/build/build-tools.sh)')
    for sc in (scenario_recovery, scenario_hotspot_fails_with_profile, scenario_forced_timeout,
               scenario_forced_retry_then_keep, scenario_fresh_camera, scenario_not_ready,
               scenario_boot_led_default, scenario_reset_and_request, scenario_sd_card):
        sc()
    if fails:
        print(f'{len(fails)} failure(s)'); sys.exit(1)
    print('SETUP-FLOW-TEST OK')
