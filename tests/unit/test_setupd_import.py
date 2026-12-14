#!/usr/bin/env python3
"""Host test of `parapet-setupd import` (one-shot profile import from a microSD card).

  tests/unit/test_setupd_import.py [WRAPPER...] BINARY   (tests/unit/test_setupd.sh natively; tools/build/build-tools.sh: qemu-arm-static
                                                 firmware/out/parapet-setupd). Prints SETUPD-IMPORT-TEST OK.

The card's setup.txt carries the setup page's fields (Wi-Fi name and password, camera password, optional name and
time zone) and is checked as the page checks them; the candidate must be what the page writes for the same values
(wpa_supplicant.conf byte-identical to tests/fixtures/prepare_v0_settings). The dashboard's camera.conf, dashboard.conf,
stream.conf and authorized_keys are taken from the card when present. Test values only.
"""
import base64, hashlib, os, stat, subprocess, sys, tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'fixtures'))
from prepare_v0_settings import profile_files  # noqa: E402

BIN = sys.argv[1:]
MAC = '02:00:00:00:ab:cd'
KEY = 'ssh-ed25519 ' + base64.b64encode(b'\0\0\0\x0bssh-ed25519\0\0\0\x20' + bytes(range(1, 33))).decode()
fails = []


def ok(cond, msg):
    print(('ok   ' if cond else 'FAIL ') + msg)
    if not cond:
        fails.append(msg)


T = Path(tempfile.mkdtemp(prefix='parapet-test-setupd-import.'))
n = 0


def run(card, saved=None):
    """card: {name: bytes|str}; saved: the camera's profile files. -> (rc, stdout line, candidate files or None)"""
    global n
    n += 1
    d = T / f'c{n}'
    for sub in ('card', 'saved', 'out'):
        (d / sub).mkdir(parents=True)
    for name, data in card.items():
        (d / 'card' / name).write_bytes(data.encode() if isinstance(data, str) else data)
    for name, data in (saved or {}).items():
        (d / 'saved' / name).write_bytes(data.encode() if isinstance(data, str) else data)
    r = subprocess.run(BIN + ['import', str(d / 'saved'), str(d / 'out'), MAC, str(d / 'card')], capture_output=True, text=True)
    new = d / 'out/new'
    files = {p.name: p.read_bytes() for p in new.iterdir()} if new.is_dir() else None
    return r.returncode, r.stdout.strip(), files, new


def wpa(ssid, psk):
    kf = T / 'k.pub'; kf.write_text(KEY + ' x\n')
    return profile_files('192.0.2.106/24', '192.0.2.102', 23991, kf, ssid, psk)['wpa_supplicant.conf']


try:
    BASIC = 'WIFI_NAME=lab-good\nWIFI_PASSWORD=test-passphrase\nCAMERA_PASSWORD=card camera pw\n'
    rc, out, got, new = run({'setup.txt': BASIC})
    ok(rc == 0 and out == 'ok' and sorted(got) == ['password', 'wpa_supplicant.conf'], f'minimal setup.txt: Wi-Fi + password ({out})')
    ok(got['wpa_supplicant.conf'] == wpa('lab-good', 'test-passphrase'), 'wpa_supplicant.conf as the setup page writes it')
    pwf = dict(l.split('=', 1) for l in got['password'].decode().splitlines())
    salt = pwf['SHADOW'].split('$')[2]
    want = subprocess.run(['openssl', 'passwd', '-6', '-salt', salt, '-stdin'], input='card camera pw', capture_output=True,
                          text=True).stdout.strip()
    ok(pwf['SHADOW'] == want and b'card camera pw' not in got['password'], 'password: SHA-512 crypt of CAMERA_PASSWORD, never in clear')
    ok(all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in new.iterdir()) and stat.S_IMODE(new.stat().st_mode) == 0o700,
       'candidate: 0600 files in a 0700 directory')

    # Windows editors: BOM, CRLF, comments, blank lines; a name and time zone
    rc, out, got, _ = run({'setup.txt': '﻿# porch camera\r\n\r\nWIFI_NAME=Café Net 2\r\nWIFI_PASSWORD=test-passphrase\r\n'
                                        'CAMERA_PASSWORD=card camera pw\r\nCAMERA_NAME=Porch-Cam\r\nTIMEZONE=Europe/London\r\n'})
    ok(rc == 0 and got['wpa_supplicant.conf'] == wpa('Café Net 2', 'test-passphrase')
       and got['camera.conf'] == b'NAME=porch-cam\nTIMEZONE=Europe/London\n',
       'BOM, CRLF, comments and blank lines; UTF-8 network name; name lower-cased, time zone kept')

    # a 64-hex PSK as it is
    hexpsk = 'ab' * 32
    rc, out, got, _ = run({'setup.txt': f'WIFI_NAME=Lab\nWIFI_PASSWORD={hexpsk}\nCAMERA_PASSWORD=card camera pw\n'})
    ok(rc == 0 and f'psk={hexpsk}\n'.encode() in got['wpa_supplicant.conf'], '64-hex WIFI_PASSWORD used as the key')

    # the dashboard's own files from the card
    cam = 'NAME=from-card\nTIMEZONE=UTC\nOSD=on\nOSD_TIME=iso\nMDNS=off\n'
    rc, out, got, _ = run({'setup.txt': BASIC, 'camera.conf': cam, 'dashboard.conf': 'LED=on\r\nDAYNIGHT=auto\r\n',
                           'stream.conf': 'FLAGS=253367\n', 'authorized_keys': f'# laptop\n{KEY} user@example.invalid\r\n\n'})
    ok(rc == 0 and got['camera.conf'] == b'NAME=from-card\nTIMEZONE=UTC\nOSD=on\nOSD_TIME=iso\nMDNS=off\n'
       and got['dashboard.conf'] == b'LED=on\nDAYNIGHT=auto\n' and got['stream.conf'] == b'FLAGS=253367\n'
       and got['authorized_keys'] == f'{KEY} user@example.invalid\n'.encode(),
       f'camera.conf, dashboard.conf, stream.conf, authorized_keys from the card, line ends normalised ({sorted(got)})')
    rc, out, got, _ = run({'setup.txt': BASIC + 'CAMERA_NAME=yard\n', 'camera.conf': cam})
    ok(rc == 0 and got['camera.conf'] == b'NAME=yard\nTIMEZONE=UTC\nOSD=on\nOSD_TIME=iso\nMDNS=off\n',
       "setup.txt's CAMERA_NAME wins over camera.conf's NAME; the rest of camera.conf kept")
    rc, out, got, _ = run({'setup.txt': BASIC, 'camera.conf': 'OSD=on\n'})
    ok(rc == 0 and got['camera.conf'] == b'NAME=parapet-abcd\nTIMEZONE=\nOSD=on\n', 'camera.conf without a name: the default name')

    # a partly set-up camera: its saved password counts (as on the page)
    rc, out, got, _ = run({'setup.txt': 'WIFI_NAME=lab-good\nWIFI_PASSWORD=test-passphrase\n'},
                          saved={'password': 'SHADOW=$6$saltsaltsaltsalt$hash\nRTSP_USER=parapet\nRTSP_REALM=parapet\nRTSP_HA1=ca4b35be5e3fe19c5ecd02a2eff3a531\nRTSP_PASS=stream-only\n'})
    ok(rc == 0 and sorted(got) == ['wpa_supplicant.conf'], 'saved password kept when setup.txt has none')

    # refusals: nothing written, one line saying why
    bad = [
        ({}, 'setup.txt is missing'),
        ({'setup.txt': 'WIFI_PASSWORD=test-passphrase\nCAMERA_PASSWORD=card camera pw\n'}, 'WIFI_NAME is missing'),
        ({'setup.txt': BASIC.replace('CAMERA_PASSWORD=card camera pw\n', '')}, 'choose a camera password'),
        ({'setup.txt': BASIC + 'WIFI_SSID=x\n'}, 'setup.txt line 4: unknown setting WIFI_SSID'),
        ({'setup.txt': BASIC + 'WIFI_NAME=other\n'}, 'setup.txt line 4: WIFI_NAME given twice'),
        ({'setup.txt': BASIC + 'just words\n'}, 'setup.txt line 4: not a SETTING=value line'),
        ({'setup.txt': BASIC.replace('test-passphrase', 'short')}, 'the Wi-Fi password must be 8 to 63'),
        ({'setup.txt': BASIC.replace('test-passphrase', 'a' * 70)}, 'WIFI_PASSWORD: the Wi-Fi password must be'),
        ({'setup.txt': BASIC.replace('test-passphrase', 'ab' * 32 + 'cd')}, 'WIFI_PASSWORD: the Wi-Fi password must be'),
        ({'setup.txt': BASIC.replace('lab-good', 'x' * 33)}, 'WIFI_NAME: the Wi-Fi network name must be 1 to 32 bytes'),
        ({'setup.txt': BASIC.replace('card camera pw', 'p' * 64)}, 'CAMERA_PASSWORD: the camera password must be 8 to 63'),
        ({'setup.txt': BASIC.replace('card camera pw', 'p' * 100)}, 'CAMERA_PASSWORD: the camera password must be'),
        ({'setup.txt': BASIC + 'CAMERA_NAME=-bad\n'}, 'the camera name must be'),
        ({'setup.txt': BASIC + 'TIMEZONE=../etc\n'}, 'the time zone must look like'),
        ({'setup.txt': BASIC + 'x' * 5000}, 'setup.txt is missing, unreadable or over 4 KB'),
        ({'setup.txt': BASIC, 'authorized_keys': 'ssh-rsa AAAAB3 x\n'}, 'authorized_keys line 1: not one of up to 8 ssh-ed25519 keys'),
        ({'setup.txt': BASIC, 'authorized_keys': (KEY + '\n') * 9}, 'authorized_keys line 9'),
        ({'setup.txt': BASIC, 'dashboard.conf': 'LED=on\nled=off\n'}, 'dashboard.conf line 2: not a SETTING=value line'),
        ({'setup.txt': BASIC, 'stream.conf': 'FLAGS=1\n' * 300}, 'stream.conf is unreadable or over 2 KB'),
        ({'setup.txt': BASIC, 'camera.conf': 'NAME=Bad_Name\n'}, 'camera.conf: NAME must be'),
        ({'setup.txt': BASIC + 'CAMERA_NAME=a\x01b\n'}, 'setup.txt line 4: not a SETTING=value line'),
    ]
    for card, why in bad:
        rc, out, got, _ = run(card)
        ok(rc == 1 and out.startswith(why) and got is None and '\n' not in out and 'card camera pw' not in out,
           f'refused: {why} ({out!r})')

    d = T / 'usage'; d.mkdir()
    for args in (['import', str(d), str(d / 'missing'), MAC, str(d)], ['import', str(d), str(d), 'bad', str(d)], ['import', str(d)]):
        ok(subprocess.run(BIN + args, capture_output=True).returncode == 2, f'usage refused: {args[2:]}')
finally:
    subprocess.run(['rm', '-rf', str(T)])
if fails:
    print(f'{len(fails)} failure(s)'); sys.exit(1)
print('SETUPD-IMPORT-TEST OK')
