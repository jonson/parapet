#!/usr/bin/env python3
"""Test of firmware/appfs/webd-hook.sh (firmware v6: applies the dashboard's changes, and SSH/password at boot) on the
camera's own shell: the STOCK rootfs BusyBox (uClibc ARM, via binfmt + QEMU_LD_PREFIX), PATH = stock applets plus
stubs for dropbear and reboot, so a command the camera lacks fails here too. Paths (/rom/parapet, /tmp/parapet,
/ipc/parapet, /etc/shadow, /sys/class/gpio) are moved into a scratch tree.

  tests/integration/test_webd_hook.py         prints WEBD-HOOK-TEST OK
"""
import os, re, shutil, socket, stat, struct, subprocess, sys, tempfile, threading, time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
HERE = REPO / 'firmware'
ROOTFS = Path(os.environ['PARAPET_ROOTFS'])
BUSYBOX = ROOTFS / 'bin/busybox'
for tool in ("ntp", "syslog", "mdns", "osd"):
    binary = HERE / "out" / ("parapet-" + tool)
    if not binary.is_file():
        sys.exit(f"Missing required ARM service {binary}")
FAIL = []


def ok(cond, msg):
    print(('ok   ' if cond else 'FAIL ') + msg)
    if not cond:
        FAIL.append(msg)


T = Path(tempfile.mkdtemp(prefix='parapet-test-hook.'))
try:
    for d in ('bb', 'stub', 'rom/parapet', 'run/root', 'ipc/parapet', 'ipc/bin', 'etc', 'sys/gpio', 'proc/sys/kernel'):
        (T / d).mkdir(parents=True)
    for a in subprocess.run([BUSYBOX, '--list'], capture_output=True, text=True,
                            env={'QEMU_LD_PREFIX': str(ROOTFS)}).stdout.split():
        (T / 'bb' / a).symlink_to(BUSYBOX)
    R, RUN, D = T / 'rom/parapet', T / 'run', T / 'ipc/parapet'
    src = (HERE / 'appfs/webd-hook.sh').read_text()
    for a, b in (('R=/rom/parapet', f'R={R}'), ('RUN=/tmp/parapet', f'RUN={RUN}'), ('D=/ipc/parapet', f'D={D}'),
                 ('WBIN=/ipc/bin', f'WBIN={T}/ipc/bin'),
                 ('/proc/sys/kernel/hostname', f'{T}/proc/sys/kernel/hostname'),
                 ('OTA=/tmp/parapet-ota', f'OTA={T}/ota'), ('/etc/shadow', f'{T}/etc/shadow'), ('/sys/class/gpio', f'{T}/sys/gpio')):
        assert a in src, a
        src = src.replace(a, b)
    src = src.replace('#!/bin/sh', f'#!{T}/bb/sh\nPATH={T}/stub:{T}/bb', 1)
    hook = T / 'hook.sh'; hook.write_text(src); hook.chmod(0o755)
    (T / 'proc/sys/kernel/hostname').write_text('cam-old\n')
    # Network stubs for (hostname, netmode, wifi-scan, wifi-apply commit & rollback)
    (T / 'stub/ifconfig').write_text(f'''#!{T}/bb/sh
echo "ifconfig $*" >> {T}/net.calls
if [ $# -eq 1 ]; then
    ip=$(cat {T}/ip.now 2>/dev/null)
    [ -n "$ip" ] && echo "          inet addr:$ip  Bcast:x  Mask:255.255.255.0"
    exit 0
fi
[ "$2" = up ] || echo "$2" > {T}/ip.now
''')
    (T / 'stub/ifconfig').chmod(0o755)
    (T / 'stub/route').write_text(f'#!{T}/bb/sh\necho "route $*" >> {T}/net.calls\n[ "$1" = del ] && exit 1\nexit 0\n')
    (T / 'stub/route').chmod(0o755)
    (T / 'stub/udhcpc').write_text(f'''#!{T}/bb/sh
echo "udhcpc $*" >> {T}/net.calls
while [ $# -gt 0 ]; do [ "$1" = -p ] && P=$2; shift; done
( sleep 60 ) &
echo $! > "$P"
[ -f {T}/dhcp_fail ] && rm -f {T}/ip.now || echo 10.1.2.3 > {T}/ip.now
''')
    (T / 'stub/udhcpc').chmod(0o755)
    (T / 'ipc/bin/wpa_supplicant').write_text(f'''#!{T}/bb/sh
for a; do case "$a" in -c*) C=${{a#-c}} ;; -P*) P=${{a#-P}} ;; esac; done
echo "wpa_supplicant $C" >> {T}/net.calls
cat "$C" > {T}/wpa.active
( sleep 60 ) &
echo $! > "$P"
''')
    (T / 'ipc/bin/wpa_supplicant').chmod(0o755)
    (T / 'ipc/bin/wpa_cli').write_text(f'''#!{T}/bb/sh
case "$*" in
*" scan_results")
    printf 'bssid / frequency / signal level / flags / ssid\\n'
    if [ -f {T}/scan_pending ]; then
        printf 'aa:bb:cc:dd:ee:02\\t2437\\t-52\\t[ESS]\\tOldNet\\n'
        [ -f {T}/scan_started ] && rm {T}/scan_pending
        exit 0
    fi
    printf 'aa:bb:cc:dd:ee:01\\t2437\\t-52\\t[WPA2-PSK-CCMP][ESS]\\tHomeNet\\n' ;;
*" scan")
    if [ -f {T}/scan_busy ]; then rm {T}/scan_busy; echo FAIL-BUSY
    elif [ -f {T}/scan_fail ]; then echo FAIL
    else echo started > {T}/scan_started; echo OK; fi ;;
*" status")
    if grep -q 'ssid=626164' {T}/wpa.active 2>/dev/null; then
        echo "wpa_state=SCANNING"
    else
        echo "bssid=aa:bb:cc:dd:ee:01"
        echo "wpa_state=COMPLETED"
    fi ;;
esac
''')
    (T / 'ipc/bin/wpa_cli').chmod(0o755)
    (D / 'udhcpc.script').write_text('#!/bin/sh\nexit 0\n'); (D / 'udhcpc.script').chmod(0o755)
    # dropbear stub: records its arguments, writes its pid file like dropbear -P, then stays up as the listener
    (D / 'dropbearmulti').write_text(f'''#!{T}/bb/sh
PATH={T}/bb
echo "$0 $*" >> {T}/dropbear.calls
while [ $# -gt 0 ]; do [ "$1" = -P ] && P=$2; shift; done
( trap 'exit 0' TERM; echo $$ > /dev/null; sleep 1000 & wait ) &
echo $! > $P
''')
    (D / 'dropbearmulti').chmod(0o755)
    (T / 'stub/reboot').write_text(f'#!{T}/bb/sh\necho reboot >> {T}/reboot.calls\n'); (T / 'stub/reboot').chmod(0o755)
    (T / 'stub/ping').write_text(f'#!{T}/bb/sh\necho "ping $*" >> {T}/net.calls\n[ -f {T}/ping.fail ] && exit 1\nexit 0\n')
    (T / 'stub/ping').chmod(0o755)
    # like the real one (v36): writes -p PIDFILE itself once it holds the port
    (D / 'parapet-streamd').write_text(f'#!{T}/bb/sh\necho "streamd $*" >> {T}/streamd.calls\n'
                                       'while [ $# -gt 0 ]; do [ "$1" = -p ] && echo $$ > "$2"; shift; done\nexec sleep 60\n')
    (D / 'parapet-streamd').chmod(0o755)
    env = {'QEMU_LD_PREFIX': str(ROOTFS), 'PATH': f'{T}/stub:{T}/bb',
           'RESOLV_CONF': str(T / 'etc/resolv.conf'), 'TZ_FILE': str(T / 'etc/TZ'),
           'WIFI_SCAN_WAIT': '0', 'WIFI_APPLY_DELAY': '0', 'WIFI_TRY_SECS': '2', 'DHCP_TRY_SECS': '2'}

    def run(*args):
        p = subprocess.run([str(hook), *args], capture_output=True, text=True, env=env, timeout=60)
        return p.returncode, p.stdout + p.stderr

    stage = T / 'ota'
    stage.mkdir()
    for name in ('board.conf', 'proc-mtd', 'parapet-ota'):
        (D / name).write_text(name)
    (D / 'ota-stage.sh').write_text(f'case "$1" in check) cat {T}/result;; start) echo yes > {T}/started;; esac')
    for result, expected in [('READY', 0), ('ALREADY', 10), ('INVALID', 1)]:
        (T / 'result').write_text(result)
        ok(run('ota-check')[0] == expected and (stage / 'board.conf').read_text() == 'board.conf',
           f'OTA preflight result {result} and staged copy')
    ok(run('ota-start')[0] == 0 and (T / 'started').is_file(), 'OTA start calls RAM stage')
    ok(run('ota-clean')[0] == 0 and not stage.exists(), 'OTA cleanup releases stage')

    # keys
    (R / 'authorized_keys').write_text('ssh-ed25519 AAAA one\n')
    rc, out = run('keys')
    k = RUN / 'root/.ssh/authorized_keys'
    ok(rc == 0 and k.read_text() == 'ssh-ed25519 AAAA one\n' and stat.S_IMODE(k.stat().st_mode) == 0o600
       and stat.S_IMODE((RUN / 'root/.ssh').stat().st_mode) == 0o700, f'keys: copied, 0600 in a 0700 dir ({out.strip()})')
    (R / 'authorized_keys').unlink()
    rc, out = run('keys')
    ok(rc == 0 and k.read_text() == '' and not (RUN / 'root/.ssh/authorized_keys.new').exists(), 'keys: none saved -> empty')

    # password
    h = '$6$abcdefghijklmnop$' + 'x' * 86
    (R / 'password').write_text(f'SHADOW={h}\nRTSP_USER=parapet\nRTSP_REALM=parapet\nRTSP_HA1=ca4b35be5e3fe19c5ecd02a2eff3a531\nRTSP_PASS=stream-only\n')
    rc, out = run('password')
    sh = T / 'etc/shadow'
    ok(rc == 0 and sh.read_text() == f'root:{h}:0:0:99999:7:::\n' and stat.S_IMODE(sh.stat().st_mode) == 0o600,
       f'password: root hash in /etc/shadow, 0600 ({out.strip()})')
    (R / 'password').write_text('SHADOW=plain\n')
    run('password')
    ok(sh.read_text() == 'root:*:0:0:99999:7:::\n', 'password: not a $6$ hash -> locked')
    (R / 'password').unlink()
    run('password')
    ok(sh.read_text() == 'root:*:0:0:99999:7:::\n', 'password: no file -> locked')

    # LED
    g = T / 'sys/gpio'
    (g / 'export').write_text('')
    (g / 'GPIO29').mkdir()
    rc, _ = run('led', 'on')
    ok(rc == 0 and (g / 'GPIO29/direction').read_text().strip() == 'out' and (g / 'GPIO29/value').read_text().strip() == '1',
       'led on: GPIO29 out, 1')
    rc, _ = run('led', 'off')
    ok(rc == 0 and (g / 'GPIO29/value').read_text().strip() == '0', 'led off: 0')
    rc, _ = run('led')
    ok(rc == 0 and (g / 'GPIO29/value').read_text().strip() == '0', 'led (empty): defaults to 0 (off)')

    # White spotlight (/): GPIO27 active-low (0 = on, 1 = off), turns IR LEDs (GPIO39) off first when enabling
    (g / 'GPIO27').mkdir()
    (g / 'GPIO39').mkdir()
    (g / 'GPIO39/value').write_text('1\n')
    rc, _ = run('whitelight', 'off')
    ok(rc == 0 and (g / 'GPIO27/direction').read_text().strip() in ('high', 'out')
       and (g / 'GPIO27/value').read_text().strip() == '1', 'whitelight off: GPIO27 active-low high (1)')
    rc, _ = run('whitelight', 'on')
    ok(rc == 0 and (g / 'GPIO27/direction').read_text().strip() in ('low', 'out')
       and (g / 'GPIO27/value').read_text().strip() == '0'
       and (g / 'GPIO39/value').read_text().strip() == '0',
       'whitelight on: GPIO27 active-low (0) and IR LEDs GPIO39 forced off (0)')
    rc, _ = run('whitelight')
    ok(rc == 0 and (g / 'GPIO27/value').read_text().strip() == '1', 'whitelight (empty): defaults to 1 (off)')

    # dropbear
    rc, out = run('sshd')
    calls = (T / 'dropbear.calls').read_text().splitlines() if (T / 'dropbear.calls').exists() else []
    pid1 = (RUN / 'dropbear.pid').read_text().strip() if (RUN / 'dropbear.pid').exists() else ''
    ok(rc == 0 and len(calls) == 1 and calls[0].endswith(' -s') and f'-r {R}/dropbear_ed25519_host_key -p 22' in calls[0]
       and pid1, f'sshd: dropbear with -s (no password logins) by default ({out.strip()})')
    ok(os.readlink(RUN / 'dropbear') == str(D / 'dropbearmulti'), 'sshd: runs as dropbear (multi-call link)')
    (R / 'dashboard.conf').write_text('DAYNIGHT=auto\nSSHPW=on\n')
    rc, out = run('sshpw', 'on')
    calls = (T / 'dropbear.calls').read_text().splitlines()
    pid2 = (RUN / 'dropbear.pid').read_text().strip()
    alive1 = subprocess.run(['kill', '-0', pid1], capture_output=True).returncode == 0
    ok(rc == 0 and len(calls) == 2 and not calls[1].endswith(' -s') and '-I 900' in calls[1] and pid2 != pid1 and not alive1,
       'sshpw on: old listener stopped, new one without -s')
    (R / 'dashboard.conf').write_text('SSHPW=off\n')
    run('sshpw', 'off')
    calls = (T / 'dropbear.calls').read_text().splitlines()
    ok(len(calls) == 3 and calls[2].endswith(' -s'), 'sshpw off: -s again')
    subprocess.run(['kill', (RUN / 'dropbear.pid').read_text().strip()])

    # reboot: returns at once, reboots ~2 s later
    t0 = time.time()
    rc, _ = run('reboot')
    ok(rc == 0 and time.time() - t0 < 1.5 and not (T / 'reboot.calls').exists(), 'reboot: the hook returns at once')
    time.sleep(3)
    ok((T / 'reboot.calls').exists(), 'reboot: called after ~2 s')

    # hostname, netmode (static & dhcp), wifi-scan, wifi-apply commit & rollback
    (R / 'camera.conf').write_text('NAME=porch-cam\n')
    rc, out = run('hostname', 'porch-cam')
    ok(rc == 0 and (T / 'proc/sys/kernel/hostname').read_text().strip() == 'porch-cam'
       and 'hostname:porch-cam' in (T / 'net.calls').read_text(), f'hostname: applied + DHCP renewed ({out.strip()})')

    (R / 'network.conf').write_text('MODE=static\nIP=10.2.3.4\nNETMASK=255.255.255.0\nGATEWAY=10.2.3.1\nDNS=10.2.3.53\n')
    rc, out = run('netmode')
    ok(rc == 0 and (T / 'ip.now').read_text().strip() == '10.2.3.4'
       and 'nameserver 10.2.3.53' in (T / 'etc/resolv.conf').read_text()
       and 'route add default gw 10.2.3.1 dev wlan0' in (T / 'net.calls').read_text(),
       f'netmode static: IP, gateway, DNS applied ({out.strip()})')
    (R / 'network.conf').write_text('MODE=dhcp\n')
    rc, out = run('netmode')
    ok(rc == 0 and (T / 'ip.now').read_text().strip() == '10.1.2.3', f'netmode dhcp: back to DHCP ({out.strip()})')

    rc, out = run('wifi-scan')
    ok(rc == 0 and 'HomeNet' in (RUN / 'wifi-scan.txt').read_text()
       and 'bssid=aa:bb:cc:dd:ee:01' in (RUN / 'wifi-status.txt').read_text(), 'wifi-scan: wrote scan & status')
    (T / 'scan_busy').touch()
    (T / 'scan_started').unlink()
    (T / 'scan_pending').touch()
    rc, _ = run('wifi-scan')
    ok(rc == 0 and 'HomeNet' in (RUN / 'wifi-scan.txt').read_text(), 'wifi-scan retries busy and cached results')
    (T / 'scan_fail').touch()
    rc, _ = run('wifi-scan')
    ok(rc != 0, 'wifi-scan reports a rejected scan even when wpa_cli exits zero')

    # Rewrite a stale control socket in RAM without changing the saved profile.
    orig_wpa = 'ctrl_interface=/tmp/stale/wpa\nnetwork={\n    ssid=6f726967\n    psk=' + '1' * 64 + '\n}\n'
    (R / 'wpa_supplicant.conf').write_text(orig_wpa)
    # Rollback case: candidate ssid=626164 ("bad") fails association -> must roll back and leave ROM intact
    bad_wpa = 'ctrl_interface=/tmp/parapet/wpa\nnetwork={\n    ssid=626164\n    psk=' + '2' * 64 + '\n}\n'
    (RUN / 'wpa_candidate.conf').write_text(bad_wpa)
    rc, _ = run('wifi-apply')
    ok(rc == 0, 'wifi-apply (bad) detached cleanly')
    for _ in range(40):
        if (RUN / 'wifi-apply.state').exists() and (RUN / 'wifi-apply.state').read_text().startswith('rolled-back'):
            break
        time.sleep(0.2)
    st_bad = (RUN / 'wifi-apply.state').read_text().strip() if (RUN / 'wifi-apply.state').exists() else ''
    ok(st_bad.startswith('rolled-back:') and (R / 'wpa_supplicant.conf').read_text() == orig_wpa
       and f'ctrl_interface={RUN}/wpa\n' in (T / 'wpa.active').read_text()
       and 'ssid=6f726967\n' in (T / 'wpa.active').read_text()
       and not (RUN / 'wpa_candidate.conf').exists(),
       f'wifi-apply rollback: ROM untouched, previous Wi-Fi restored with rewritten ctrl_interface ({st_bad})')

    # Commit case: candidate ssid=676f6f64 ("good") associates + gets IP -> committed to ROM
    good_wpa = 'ctrl_interface=/tmp/parapet/wpa\nnetwork={\n    ssid=676f6f64\n    psk=' + '3' * 64 + '\n}\n'
    (RUN / 'wpa_candidate.conf').write_text(good_wpa)
    (RUN / 'wifi-apply.state').write_text('testing\n')
    rc, _ = run('wifi-apply')
    for _ in range(40):
        if (RUN / 'wifi-apply.state').read_text().strip() == 'committed':
            break
        time.sleep(0.2)
    st_good = (RUN / 'wifi-apply.state').read_text().strip()
    ok(rc == 0 and st_good == 'committed' and (R / 'wpa_supplicant.conf').read_text() == good_wpa
       and stat.S_IMODE((R / 'wpa_supplicant.conf').stat().st_mode) == 0o600
       and not (RUN / 'wpa_candidate.conf').exists(),
       f'wifi-apply commit: new config persisted 0600 ({st_good})')

    # tz (IANA -> POSIX /etc/TZ) and ntp-sync (real ARM parapet-ntp against local stub SNTP server)
    for iana, want_tz in (('America/New_York', 'EST5EDT,M3.2.0,M11.1.0'),
                          ('Europe/Berlin', 'CET-1CEST,M3.5.0,M10.5.0/3'),
                          ('UTC', 'UTC0'),
                          ('Mars/Olympus', 'UTC0')):
        (R / 'camera.conf').write_text(f'NAME=porch-cam\nTIMEZONE={iana}\n')
        rc, out = run('tz')
        got_tz = (T / 'etc/TZ').read_text().strip() if (T / 'etc/TZ').exists() else ''
        ok(rc == 0 and got_tz == want_tz, f'tz {iana} -> {want_tz} (got {got_tz!r})')

    ntp_arm = HERE / 'out/parapet-ntp'
    if ntp_arm.exists():
        shutil.copy2(ntp_arm, D / 'parapet-ntp')
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(('127.0.0.1', 0)); nport = sock.getsockname()[1]; sock.settimeout(0.2)
        stop_ev = threading.Event()
        def ntp_stub():
            while not stop_ev.is_set():
                try:
                    data, addr = sock.recvfrom(128)
                except OSError:
                    continue
                if len(data) < 48: continue
                now = time.time(); sec = int(now) + 2208988800; frac = int((now - int(now)) * (1 << 32)) & 0xffffffff
                rep = bytearray(48); rep[0] = (4 << 3) | 4; rep[1] = 2; rep[24:32] = data[40:48]
                struct.pack_into('!II', rep, 32, sec, frac); struct.pack_into('!II', rep, 40, sec, frac)
                sock.sendto(bytes(rep), addr)
        thr = threading.Thread(target=ntp_stub, daemon=True); thr.start()
        try:
            (R / 'camera.conf').write_text('NAME=porch-cam\nTIMEZONE=America/New_York\nNTP=127.0.0.1\n')
            env2 = dict(env, NTP_SET_FLAG='', NTP_EXTRA_ARGS=f'-p {nport} -t 1000')
            p = subprocess.run([str(hook), 'ntp-sync'], capture_output=True, text=True, env=env2, timeout=30)
            st_txt = (RUN / 'ntp.status').read_text() if (RUN / 'ntp.status').exists() else ''
            ok(p.returncode == 0 and 'STATE=synced\n' in st_txt and 'SERVER=127.0.0.1\n' in st_txt,
               f'ntp-sync hook ran parapet-ntp and wrote ntp.status ({p.returncode}: {st_txt!r})')
        finally:
            stop_ev.set(); sock.close(); thr.join(timeout=1)

    # led-pattern, wifi-check, wifi-recover, netwatch-ping, stream-restart
    for pat in ('boot', 'setup', 'wifi'):
        rc, _ = run('led-pattern', pat)
        lp = (RUN / 'led-pattern.pid').read_text().strip() if (RUN / 'led-pattern.pid').exists() else ''
        ok(rc == 0 and lp.isdigit() and subprocess.run(['kill', '-0', lp], capture_output=True).returncode == 0,
           f'led-pattern {pat}: started background blinker ({lp})')
    rc, _ = run('led', 'off')
    ok(rc == 0 and not (RUN / 'led-pattern.pid').exists() and (g / 'GPIO29/value').read_text().strip() == '0',
       'led off stops active led-pattern and sets GPIO29=0')

    rc, _ = run('wifi-check')
    ok(rc == 0, 'wifi-check passes when COMPLETED + IPv4 present')
    (T / 'ip.now').write_text('')
    rc, _ = run('wifi-check')
    ok(rc != 0, 'wifi-check fails when IPv4 missing')
    rc, _ = run('wifi-recover')
    ok(rc == 0 and (T / 'ip.now').read_text().strip() == '10.1.2.3', 'wifi-recover restores Wi-Fi + IPv4')

    rc, _ = run('netwatch-ping', '10.1.2.1')
    ok(rc == 0 and 'ping -c 1 -W 3 10.1.2.1' in (T / 'net.calls').read_text(), 'netwatch-ping invokes ping -c 1 -W 3')
    (T / 'ping.fail').touch()
    rc, _ = run('netwatch-ping', '10.1.2.1')
    ok(rc != 0, 'netwatch-ping returns non-zero on unreachable host')

    old = subprocess.Popen(['sleep', '60']); (RUN / 'serve.pid').write_text(f'{old.pid}\n')
    rc, _ = run('stream-restart')
    for _ in range(25):
        if (T / 'streamd.calls').exists() and (RUN / 'serve.pid').read_text().strip() != str(old.pid):
            break
        time.sleep(0.1)
    spid = (RUN / 'serve.pid').read_text().strip() if (RUN / 'serve.pid').exists() else ''
    old.wait(5)
    scalls = (T / 'streamd.calls').read_text() if (T / 'streamd.calls').exists() else ''
    ok(rc == 0 and spid.isdigit() and spid != str(old.pid) and old.returncode is not None and 'streamd -r 554' in scalls
       and f'-c {R}/stream.conf -p {RUN}/serve.pid' in scalls,
       f'stream-restart stops the old streamd and starts one with -c stream.conf -p serve.pid, which names itself ({spid})')
    if spid.isdigit():
        subprocess.run(['kill', spid], capture_output=True)

    # syslog hook starts/stops real ARM parapet-syslog forwarding to a local UDP listener
    sl_arm = HERE / 'out/parapet-syslog'
    if sl_arm.exists():
        shutil.copy2(sl_arm, D / 'parapet-syslog')
        us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        us.bind(('127.0.0.1', 0)); uport = us.getsockname()[1]; us.settimeout(2.0)
        try:
            (RUN / 'boot.log').write_text('0.50 parapet v24 syslog hook test\n')
            (R / 'camera.conf').write_text(f'NAME=porch-cam\nSYSLOG=on\nSYSLOG_HOST=127.0.0.1\nSYSLOG_PORT={uport}\n')
            rc, _ = run('syslog')
            slpid = (RUN / 'syslog.pid').read_text().strip() if (RUN / 'syslog.pid').exists() else ''
            pkt = b''
            try:
                pkt, _ = us.recvfrom(2048)
            except OSError:
                pass
            ok(rc == 0 and slpid.isdigit() and b'syslog hook test' in pkt,
               f'syslog hook started parapet-syslog and forwarded boot.log ({pkt!r})')
            (R / 'camera.conf').write_text('NAME=porch-cam\nSYSLOG=off\n')
            rc2, _ = run('syslog')
            ok(rc2 == 0 and not (RUN / 'syslog.pid').exists(), 'syslog hook stopped parapet-syslog when disabled')
        finally:
            us.close()

    # mdns hook starts the real ARM parapet-mdns with the camera name, restarts it, stops it (MDNS=off)
    md_arm = HERE / 'out/parapet-mdns'
    if md_arm.exists():
        import struct
        shutil.copy2(md_arm, D / 'parapet-mdns')
        mport = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); mport.bind(('127.0.0.1', 0)); mp = mport.getsockname()[1]; mport.close()
        grp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); grp.bind(('127.0.0.1', 0)); gp = grp.getsockname()[1]
        env['MDNS_EXTRA_ARGS'] = f'-a 127.0.0.1 -p {mp} -g 127.0.0.1 -G {gp}'
        def ask(name):
            q = struct.pack('>6H', 7, 0, 1, 0, 0, 0) + b''.join(bytes([len(l)]) + l.encode() for l in name.split('.')) + b'\0\0\1\0\1'
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(1)
            try:
                for _ in range(20):
                    u.sendto(q, ('127.0.0.1', mp))
                    try:
                        return u.recv(1500)
                    except OSError:
                        pass
                return b''
            finally:
                u.close()
        try:
            (R / 'camera.conf').write_text('NAME=porch-cam\n')
            rc, _ = run('mdns')
            p1 = (RUN / 'mdns.pid').read_text().strip() if (RUN / 'mdns.pid').exists() else ''
            r = ask('porch-cam.local')
            grp.settimeout(5); ann = b''
            try:
                ann = grp.recv(2000)
            except OSError:
                pass
            ok(rc == 0 and p1.isdigit() and r[:2] == b'\0\x07' and r.endswith(bytes([127, 0, 0, 1]))
               and b'_http' in ann and b'_rtsp' in ann and b'_parapet-cam' not in ann and not (RUN / 'mdns.peers').exists(),
               f'mdns hook started parapet-mdns: porch-cam.local answered, announced HTTP and RTSP (pid {p1})')
            rc, _ = run('mdns')
            p2 = (RUN / 'mdns.pid').read_text().strip() if (RUN / 'mdns.pid').exists() else ''
            ok(rc == 0 and p2.isdigit() and p2 != p1 and subprocess.run(['kill', '-0', p1], capture_output=True).returncode != 0
               and ask('porch-cam.local'), 'mdns hook restarts it (old one gone, new one answers)')
            (R / 'camera.conf').write_text('NAME=yard-cam\n')
            rc, out = run('hostname', 'yard-cam')
            p3 = (RUN / 'mdns.pid').read_text().strip() if (RUN / 'mdns.pid').exists() else ''
            ok(rc == 0 and p3.isdigit() and p3 != p2 and subprocess.run(['kill', '-0', p3], capture_output=True).returncode == 0
               and ask('yard-cam.local'), f'hostname restarts mdns under the new name ({out.strip()!r}, pid {p3})')
            (R / 'camera.conf').write_text('NAME=porch-cam\n')
            rc, out = run('hostname', 'porch-cam')
            p4 = (RUN / 'mdns.pid').read_text().strip() if (RUN / 'mdns.pid').exists() else ''
            ok(rc == 0 and p4.isdigit() and subprocess.run(['kill', '-0', p4], capture_output=True).returncode == 0
               and ask('porch-cam.local'), f'hostname back: mdns running again ({out.strip()!r}, pid {p4})')
            p2 = p4
            (R / 'camera.conf').write_text('NAME=porch-cam\nMDNS=off\n')
            rc, _ = run('mdns')
            ok(rc == 0 and not (RUN / 'mdns.pid').exists() and subprocess.run(['kill', '-0', p2], capture_output=True).returncode != 0,
               'mdns hook stops it with MDNS=off')
        finally:
            grp.close(); env.pop('MDNS_EXTRA_ARGS', None)

    # osd hook starts the real ARM parapet-osd (test mode: no devices) from camera.conf, restarts it for a new name,
    # starts nothing with nothing to show, stops it with OSD=off (layers off first)
    od_arm = HERE / 'out/parapet-osd'
    if od_arm.exists():
        shutil.copy2(od_arm, D / 'parapet-osd')
        OT = T / 'osd-test'; OT.mkdir()
        (OT / 'TZ').write_text('UTC0\n')
        env['OSD_EXTRA_ARGS'] = f'-T {OT} -z {OT / "TZ"}'
        def osd_state(want, secs=8):
            t0 = time.time()
            while time.time() - t0 < secs:
                f = RUN / 'osd.status'
                st = dict(l.split('=', 1) for l in f.read_text().splitlines() if '=' in l) if f.exists() else {}
                if want(st):
                    return st
                time.sleep(0.1)
            return st
        def opid():
            return (RUN / 'osd.pid').read_text().strip() if (RUN / 'osd.pid').exists() else ''
        try:
            (R / 'camera.conf').write_text('NAME=porch-cam\n')
            rc, _ = run('osd')
            ok(rc == 0 and not opid(), 'osd hook: nothing started without OSD=on (off by default)')
            (R / 'camera.conf').write_text('NAME=porch-cam\nOSD=on\nOSD_TIME=eu\nOSD_NAME=on\nOSD_CHANNELS=both\nOSD_POS=br\n')
            rc, _ = run('osd')
            q1 = opid()
            st = osd_state(lambda st: st.get('STATE') == 'on')
            ok(rc == 0 and q1.isdigit() and re.fullmatch(r'\d\d\.\d\d\.20\d\d \d\d:\d\d:\d\d  porch-cam', st.get('TEXT', ''))
               and st.get('CHANNELS') == 'ch0,ch1' and st.get('POSITION') == 'br', f'osd hook started parapet-osd: EU time, name, both, br ({st})')
            (R / 'camera.conf').write_text('NAME=yard-cam\nOSD=on\nOSD_TIME=eu\nOSD_NAME=on\nOSD_CHANNELS=both\nOSD_POS=br\n')
            rc, out = run('hostname', 'yard-cam')
            q2 = opid()
            st = osd_state(lambda st: st.get('TEXT', '').endswith('yard-cam'))
            ok(rc == 0 and q2.isdigit() and q2 != q1 and subprocess.run(['kill', '-0', q1], capture_output=True).returncode != 0
               and st.get('TEXT', '').endswith('  yard-cam'), f'hostname restarts osd with the new name ({st.get("TEXT")!r})')
            run('hostname', 'porch-cam')
            (R / 'camera.conf').write_text('NAME=porch-cam\nOSD=on\nOSD_TIME=off\nOSD_NAME=off\n')
            rc, _ = run('osd')
            ok(rc == 0 and not opid(), 'osd hook: no time and no name: nothing started')
            (R / 'camera.conf').write_text('NAME=porch-cam\nOSD=on\nOSD_TIME=off\nOSD_NAME=on\n')
            rc, _ = run('osd')
            q3 = opid()
            st = osd_state(lambda st: st.get('STATE') == 'on')
            ok(rc == 0 and q3.isdigit() and st.get('TEXT') == 'porch-cam' and st.get('CHANNELS') == 'ch0' and st.get('POSITION') == 'tl',
               f'name only, defaults main stream and top left ({st})')
            (R / 'camera.conf').write_text('NAME=porch-cam\nOSD=off\n')
            rc, _ = run('osd')
            st = osd_state(lambda st: st.get('STATE') == 'off', 3)
            ok(rc == 0 and not opid() and subprocess.run(['kill', '-0', q3], capture_output=True).returncode != 0
               and st.get('STATE') == 'off' and 'enable=0' in (OT / 'ch0.cfg').read_text(), 'OSD=off: stopped, its layer turned off first')
        finally:
            env.pop('OSD_EXTRA_ARGS', None)

    # Re-run setup and Factory reset from the dashboard
    saved = {p.name: p.read_bytes() for p in R.iterdir()}
    (T / 'reboot.calls').unlink(missing_ok=True)
    rc, _ = run('setup-request')
    ok(rc == 0 and (R / 'setup.request').exists() and not (T / 'reboot.calls').exists(), 'setup-request: flag stored, returns at once')
    time.sleep(3)
    ok((T / 'reboot.calls').exists() and all((R / n).read_bytes() == b for n, b in saved.items()),
       'setup-request: reboot after ~2 s, every saved file kept')
    (R / 'setup.request').unlink()
    (T / 'reboot.calls').unlink()
    (R / 'random-seed').write_bytes(b'S' * 32)
    (R / 'wpa_supplicant.conf').write_text('network={}\n'); (R / 'password').write_text('SHADOW=$6$x$y\n')
    rc, _ = run('factory-reset')
    left = sorted(p.name for p in R.iterdir())
    ok(rc == 0 and left == ['random-seed'] and (R / 'random-seed').read_bytes() == b'S' * 32
       and stat.S_IMODE(R.stat().st_mode) == 0o700 and not Path(str(R) + '.reset').exists(),
       f'factory-reset: only the RNG seed left, 0700, no .reset ({left})')
    time.sleep(3)
    ok((T / 'reboot.calls').exists(), 'factory-reset: reboot after ~2 s')
    (R / 'random-seed').unlink(); (T / 'reboot.calls').unlink()
    rc, _ = run('factory-reset')
    ok(rc == 0 and list(R.iterdir()) == [], 'factory-reset without a seed: empty profile directory')
    for n, b in saved.items():
        (R / n).write_bytes(b); (R / n).chmod(0o600)
    time.sleep(3); (T / 'reboot.calls').unlink(missing_ok=True)

    rc, out = run('nonsense')
    ok(rc == 2 and 'usage' in out, 'unknown action: usage, exit 2')
finally:
    subprocess.run(['pkill', '-f', str(T)])
    subprocess.run(['rm', '-rf', str(T)])
print('WEBD-HOOK-TEST OK' if not FAIL else f'{len(FAIL)} failure(s)')
sys.exit(1 if FAIL else 0)
