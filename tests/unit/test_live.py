#!/usr/bin/env python3
"""Host test of the dashboard's live view (firmware v7) in a real browser: parapet-streamd (synthetic H.264 at the
camera's size, 2304x1296 Main, 15 fps) + parapet-webd, and headless Chromium driven over the DevTools protocol.
It logs in, presses Watch live, and checks that the video plays near the live edge, survives streamd ending the
view (STREAMD_LIVE_MAX: the page reconnects through the login), and stops cleanly.

  tests/unit/test_live.py STREAMD WEBD [SHOT.png]     (native builds; WRAP="qemu-arm-static" for ARM builds)

Test values only. Prints LIVE-TEST OK on success.
"""
import base64, gzip, json, os, re, shlex, socket, struct, subprocess, sys, tempfile, time, urllib.parse, urllib.request, hashlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'fixtures'))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools/packaging'))
import local_reuse as lr
from inspector_checks import inspector_checks
from cdp_mini import CDP, chromium, LIVE_PROBE  # noqa: E402

if len(sys.argv) < 3:
    sys.exit(__doc__)
WRAP = shlex.split(os.environ.get('WRAP', ''))
STREAMD, WEBD = WRAP + [sys.argv[1]], WRAP + [sys.argv[2]]
SHOT = sys.argv[3] if len(sys.argv) > 3 else None
T = Path(tempfile.mkdtemp(prefix='parapet-test-live.'))
FAIL = []


def ok(cond, msg):
    print(('ok   ' if cond else 'FAIL ') + msg)
    if not cond:
        FAIL.append(msg)


def free_port():
    s = socket.socket(); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); return p


def wait_for(fn, secs, step=0.25):
    end = time.time() + secs
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(step)
    return fn()


procs = []
try:
    rom, run, app = T / 'rom', T / 'run', T / 'app'
    for d in (rom, run, app):
        d.mkdir()
    PW = 'live-test-pw'
    h = subprocess.run(['openssl', 'passwd', '-6', '-stdin'], input=PW, capture_output=True, text=True, check=True).stdout.strip()
    stream_pw = 'x' * 63
    digest = hashlib.md5(f'viewer:parapet:{stream_pw}'.encode()).hexdigest()
    (rom / 'password').write_text(f'SHADOW={h}\nRTSP_USER=viewer\nRTSP_REALM=parapet\n'
                                  f'RTSP_HA1={digest}\nRTSP_PASS={stream_pw}\n')
    (app / 'VERSION').write_text('parapet v22 test\n')
    (app / 'ota-stage.sh').touch()
    hook = T / 'hook.sh'
    stage = T / 'run-ota'
    hook.write_text(f'#!/bin/sh\ncase "$1" in\nota-check) cmp -s {stage}/upload {T}/accepted.ota;;\n'
                    f'ota-clean) rm -rf {stage};;\n*) exit 0;;\nesac\n')
    hook.chmod(0o755)
    fixture = T / 'cam.h264'
    fixture1 = T / 'cam1.h264'
    subprocess.run(['ffmpeg', '-v', 'error', '-f', 'lavfi', '-i', 'testsrc2=size=2304x1296:rate=15', '-t', '8',
                    '-c:v', 'libx264', '-preset', 'ultrafast', '-g', '45', '-bf', '0', '-profile:v', 'main', '-b:v', '1400k',
                    '-pix_fmt', 'yuv420p', '-x264-params', 'repeat-headers=1', '-f', 'h264', str(fixture)], check=True)
    subprocess.run(['ffmpeg', '-v', 'error', '-f', 'lavfi', '-i', 'testsrc2=size=640x360:rate=15', '-t', '8',
                    '-c:v', 'libx264', '-preset', 'ultrafast', '-g', '45', '-bf', '0', '-profile:v', 'main', '-b:v', '400k',
                    '-pix_fmt', 'yuv420p', '-x264-params', 'repeat-headers=1', '-f', 'h264', str(fixture1)], check=True)
    slog = open(T / 'streamd.log', 'w+'); wlog = open(T / 'webd.log', 'w+')
    procs.append(subprocess.Popen(STREAMD + ['-r', str(free_port()), '-s', str(run / 'streamd.status'), '-l',
                                             str(run / 'live.sock'), '-f', str(fixture), '-F', str(fixture1)], stderr=slog,
                                  env={**os.environ, 'STREAMD_LIVE_MAX': '12'}))
    wport = free_port()
    procs.append(subprocess.Popen(WEBD + ['-r', str(rom), '-t', str(run), '-a', str(app), '-x', str(hook), '-l', '127.0.0.1',
                                          '-p', str(wport)], stderr=wlog))
    cr, b = chromium(T / 'chromium'); procs.append(cr)
    base = f'http://127.0.0.1:{wport}/'
    b.call('Page.enable')
    b.call('Page.addScriptToEvaluateOnNewDocument', source="""
        window.__errs=[];
        window.addEventListener('error', e => __errs.push(e.message));
        window.addEventListener('unhandledrejection', e => __errs.push(String(e.reason)));
    """)
    b.call('Page.navigate', url=base)
    wait_for(lambda: b.js("!!document.getElementById('pw')"), 15)
    def check_password(ident, visible=False):
        ok(b.js("""((id,visible)=>{
          const el=document.getElementById(id), button=el.nextElementSibling
          const original=el.value, initial=visible?'text':'password'
          if(el.type!==initial||!button||button.type!=='button'||button.getAttribute('aria-controls')!==id ||
             button.textContent!==(visible?'Hide':'Show')) return false
          el.value='example input'
          button.click()
          const changed=el.type!==initial && button.textContent===(visible?'Show':'Hide') &&
            new FormData(el.form).get(el.name)===el.value && el.value==='example input'
          button.click()
          el.value=original
          return changed && el.type===initial
        })""" + f"({json.dumps(ident)},{json.dumps(visible)})"), f'{ident} visibility toggles without submitting or changing input')

    wait_for(lambda: b.js("!!document.querySelector('.secret button')"), 5)
    check_password('pw')
    b.js(f"document.getElementById('pw').value={json.dumps(PW)};document.querySelector('form').submit()")
    ok(wait_for(lambda: b.js("!!document.getElementById('lvb')"), 15), 'logged in: the dashboard with Watch live')
    ok(b.js("MediaSource.isTypeSupported('video/mp4; codecs=\"avc1.4d0033\"')"),
       'this Chromium plays H.264 through Media Source (otherwise the test proves nothing)')
    ok(b.js("typeof document.getElementById('lvb').onclick") == 'function', 'the page script ran (live controls wired)')

    probe = LIVE_PROBE
    def check_channel(ch, label):
        w, h = [(2304, 1296), (640, 360)][ch]
        def playing():
            p = b.js(probe)
            return (p and p['w'] == w and p['h'] == h and p['t'] > 0.5 and not p['paused']
                    and p['status'] == 'Live' and p['btn'] == 'Pause')
        ok(wait_for(playing, 20), f'{label} plays ch{ch} at {w}x{h}')
        ok(b.js(f"""document.querySelector('#ch-seg button.on[aria-pressed=true]').dataset.ch === '{ch}' &&
            document.getElementById('hud-ch').textContent.startsWith('{w} × {h}') &&
            document.getElementById('snapshot').pathname === '/ch{ch}.jpg' &&
            document.getElementById('snapshot').download === 'ch{ch}.jpg'"""),
           f'{label} matches the selector, resolution and snapshot')

    def reload_dashboard(ch):
        ok(b.js("localStorage.getItem('parapet-live-channel')") == str(ch), f'ch{ch} saved in local storage')
        errors = b.js('window.__errs')
        ok(errors == [], f'no script errors before reload ({errors})')
        b.js('window.oldPage=true')
        b.call('Page.reload')
        ok(wait_for(lambda: b.js("!window.oldPage && !!document.getElementById('lvb')"), 15), 'dashboard reloaded')

    ok(b.js("document.querySelector('#ch-seg button').textContent") == 'Main', 'Main comes first')
    check_channel(0, 'fresh browser')
    b.js("document.querySelector('#ch-seg button[data-ch=\"1\"]').click()")
    check_channel(1, 'switch to Sub')
    reload_dashboard(1)
    check_channel(1, 'saved Sub preference')

    # AJAX toggle does not interrupt live video
    b.js("document.querySelector('form.set input[value=LED]').parentNode.querySelector('button[value=on]').click()")
    ok(wait_for(lambda: 'LED=on' in ((rom / 'dashboard.conf').read_text() if (rom / 'dashboard.conf').exists() else ''), 5),
       'AJAX toggle saves LED=on without page reload')
    ok(b.js(probe)['status'] == 'Live' and b.js(probe)['w'] == 640, 'live view stays running through AJAX toggle')

    b.js("const orient=document.querySelector('select[aria-label=Orientation]');orient.value='mirror';orient.dispatchEvent(new Event('change'))")
    ok(wait_for(lambda: 'ORIENTATION=mirror' in (rom / 'dashboard.conf').read_text(), 5),
       'orientation select saves while streaming')
    b.js("document.querySelector('[data-panel=text]').click();const osdToggle=document.getElementById('osd-en');"
         "osdToggle.value='on';osdToggle.dispatchEvent(new Event('change',{bubbles:true}))")
    ok(b.js("!!document.getElementById('preview').offsetWidth && !document.getElementById('preview-note').hidden"),
       'Text preview on the player before saving')
    b.js("document.querySelector('[data-panel=picture]').click()")
    ok(b.js("document.getElementById('preview').hidden"), 'leaving Text hides the preview')

    # Switch to Main (ch0) 2304x1296
    b.js("document.querySelector('#ch-seg button[data-ch=\"0\"]').click()")
    check_channel(0, 'switch back to Main')
    reload_dashboard(0)
    check_channel(0, 'saved Main preference')
    p1 = wait_for(lambda: (lambda p: p if p and p['w'] == 2304 and p['t'] > 1 else None)(b.js(probe)), 20)
    time.sleep(3)
    p2 = b.js(probe)
    print('     ', p1, '\n     ', p2)
    ok(p1 and p2 and p2['w'] == 2304 and p2['h'] == 1296 and not p2['paused'] and p2['status'] == 'Live'
       and p2['btn'] == 'Pause', 'switched to ch0 2304x1296; the page says Live')
    ok(p1 and p2 and 2.0 < p2['t'] - p1['t'] < 4.0 and p2['frames'] - p1['frames'] >= 30,
       f"time and frames move on ({p2['t'] - p1['t']:.2f} s, {p2['frames'] - p1['frames']} frames in 3 s)" if p1 and p2 else 'moves on')
    ok(p2 and 0 <= p2['lag'] < 1.5, f"near the live edge ({p2['lag']:.2f} s buffered ahead)" if p2 else 'live edge')
    def browser_upload(path):
        b.js("document.querySelector('[data-tab=settings]').click();document.querySelector('[data-sub=acc-fw]').click()")
        ok(b.js("!!document.querySelector('#otaimg').offsetWidth"), 'Firmware upload is visible')
        root = b.call('DOM.getDocument')['result']['root']['nodeId']
        node = b.call('DOM.querySelector', nodeId=root, selector='#otaimg')['result']['nodeId']
        b.call('DOM.setFileInputFiles', nodeId=node, files=[str(path)])
        b.js("window.confirm=text=>{window.previewText=text;return true};document.querySelector('#otaform button').click()")

    bad = T / 'bad.ota'
    bad.write_bytes(bytes(64) + b'GO2KUNS1' + (48).to_bytes(4, 'little') + bytes(32768))
    browser_upload(bad)
    ok(wait_for(lambda: b.js("otaresult.textContent.includes('refused')"), 8),
       'browser upload displays preflight refusal')
    ok(b.js("window.previewText.includes('UNSIGNED') && window.previewText.includes('Generation 48')"),
       'preview calls out unsigned firmware before upload')
    ok(b.js(probe)['hidden'], 'leaving Live releases the stream during upload')
    b.js("document.querySelector('[data-tab=live]').click()")
    ok(wait_for(lambda: b.js(probe)['w'] == 2304 and b.js(probe)['status']=='Live', 12),
       'returning from a refused upload resumes the main stream')
    if SHOT:
        b.call('Emulation.setDeviceMetricsOverride', width=412, height=900, deviceScaleFactor=2, mobile=True)
        time.sleep(1)
        Path(SHOT).write_bytes(base64.b64decode(b.call('Page.captureScreenshot')['result']['data']))
        print(f'      screenshot {SHOT}')
        b.call('Emulation.clearDeviceMetricsOverride')

    # streamd ends the view after 12 s; the page reconnects through webd (login checked again) and plays on
    before_reconnect = wlog.seek(0, 2)
    time.sleep(15)
    p3 = b.js(probe); time.sleep(2); p4 = b.js(probe)
    wlog.seek(before_reconnect); nlive = wlog.read().count('live view for 127.0.0.1')
    ok(nlive >= 1 and p4['t'] > p3['t'] + 1 and p4['status'] == 'Live' and p4['lag'] < 2.5,
       f"after streamd ends the view: reconnected ({nlive} hand-overs) and playing again")

    errs = b.js("__errs")
    ok(errs == [], f'no script errors on the page ({errs})')
    b.js("document.getElementById('lvb').click()")
    p5 = b.js(probe)
    ok(p5['hidden'] and p5['btn'] == 'Watch live', 'Stop: the video goes away')
    st = wait_for(lambda: 'live_clients=0' in (run / 'streamd.status').read_text(), 12)
    ok(st, 'Stop: streamd has no live client left')
    widths = inspector_checks(b, ((1280, 720), (800, 900), (412, 850), (320, 700)))
    b.js("document.querySelector('[data-tab=settings]').click();document.querySelector('[data-sub=network]').click();"
         "document.querySelector('[data-edit=wifi-edit]').click()")
    check_password('wpass', visible=True)
    for ident in ('cur', 'new', 'new2', 'rtsp-p', 'cur-setup', 'cur-reset'):
        check_password(ident)
    ok(b.js("document.querySelector('#wifi-edit .secret button').offsetHeight>=44 && document.documentElement.scrollWidth<=innerWidth"),
       'Wi-Fi visibility control fits narrow phones')
    scan_header = 'bssid / frequency / signal level / flags / ssid\n'
    for results, expected in (('FAIL\n', 'Wi-Fi scan failed'), (scan_header, 'No visible 2.4 GHz networks'),
                              (scan_header + 'aa:00:00:00:00:01\t2437\t-70\t[WPA2-PSK-CCMP][ESS]\tExample\n', 'Example')):
        (run / 'wifi-scan.txt').write_text(results)
        b.js("document.getElementById('scan-btn').click()")
        ok(wait_for(lambda: b.js("!document.getElementById('scan-btn').disabled && "
                                 f"document.getElementById('scan-list').textContent.includes({json.dumps(expected)})"), 5),
           f'Wi-Fi scan button reports {expected} and allows retry')
    b.js("document.querySelector('#scan-list button').click()")
    ok(b.js("document.getElementById('wssid').value") == 'Example' and not (run / 'wpa_candidate.conf').exists(),
       'choosing a scan result only fills the network name')
    (run / 'wifi-scan.txt').write_text(scan_header + ''.join(
        f'aa:11:00:00:00:{i:02x}\t2437\t-{40+i}\t[WPA2-PSK-CCMP][ESS]\tGarden {i}\n' for i in range(18)
    ) + 'aa:11:00:00:00:ff\t2412\t-20\t[ESS]\tOpen\n')
    b.js("document.getElementById('scan-btn').click()")
    ok(wait_for(lambda: b.js("document.querySelectorAll('#scan-rows button').length===19"), 5),
       'busy scan finished')
    ok(b.js("""(()=>{
        const el=id=>document.getElementById('scan-'+id), rows=el('rows'), q=el('filter')
        if(!q.offsetWidth || rows.clientHeight>216 || rows.scrollHeight<=rows.clientHeight ||
            !rows.lastChild.disabled || rows.firstChild.firstChild.textContent!=='Garden 0' ||
            document.documentElement.scrollWidth>innerWidth) return false
        q.value='absent';q.oninput()
        if(!el('empty').offsetHeight || !el('manual').offsetHeight)return false
        q.value='GARDEN 17';q.oninput()
        rows.querySelector('button:not([hidden])').click()
        return !el('panel').offsetHeight && document.getElementById('wssid').value==='Garden 17'
    })()"""), 'network list scrolls internally, filters and collapses on selection at 320px')
    b.js("document.getElementById('scan-browse').click();document.getElementById('scan-manual').click()")
    ok(b.js("document.activeElement.id==='wssid' && !document.getElementById('wifi-save').disabled"),
       'manual network entry stays available')
    b.js("document.querySelector('[data-edit=wifi-edit]').click()")
    # Use the narrowest viewport and keep the synthetic URLs off the host clipboard.
    b.js("document.querySelector('[data-tab=streams]').click()")
    ok(b.js("""(async () => {
        const row = document.querySelector('#addresses .ur');
        const code = row.querySelector('code'), button = row.querySelector('.copy-btn');
        const style = getComputedStyle(code);
        const size = () => [row.offsetHeight, code.offsetWidth, button.offsetWidth].join(',');
        const before = size();
        let copied;
        Object.defineProperty(navigator, 'clipboard', {configurable: true, value: {
            writeText: async text => { copied = text }
        }});
        try {
            button.click();
            await Promise.resolve();
            if (button.textContent !== 'Copied!' || size() !== before) return false;
            button.click();
            await new Promise(resolve => setTimeout(resolve, 1500));
            return button.textContent === 'Copy' && size() === before &&
                style.whiteSpace === 'nowrap' && style.textOverflow === 'ellipsis' &&
                code.scrollWidth > code.clientWidth && copied === code.textContent &&
                copied.startsWith('rtsp://viewer:' + 'x'.repeat(63) + '@') && copied.endsWith('/ch0');
        } finally {
            delete navigator.clipboard;
        }
    })()"""), 'Long stream URL stays on one line and copies in full through repeated clicks')
    b.js("document.querySelector('[data-tab=live]').click()")
    ok(b.js(probe)['hidden'] and len(widths)==4, 'Inspector navigation preserves manual pause')
    accepted = T / 'accepted.ota'
    key = T / 'test.pem'
    lr.run('openssl', 'genpkey', '-algorithm', 'Ed25519', '-out', key)
    files = {'parapet/VERSION': (b'parapet 26.12-SNAPSHOT g49 test 20261212T120000Z\n', 0o644),
             'setup.sh': (os.urandom(65536), 0o755)}
    package = lr.slot_package(files, b'hsqs'.ljust(lr.BASE, b'\xff'), key, 49)
    accepted.write_bytes(package)
    ok(b.js('typeof DecompressionStream') == 'function', 'browser supports release inspection')
    def preview(blob, generation=49):
        prefix = base64.b64encode(blob[:4240]).decode()
        js = f"new Blob([Uint8Array.from(atob('{prefix}'),x=>x.charCodeAt(0))])"
        return b.js(f'otaRelease({js},{generation})')

    ok(preview(package) == '26.12-SNAPSHOT' and preview(package, 50) == '' and preview(package[:180]) == '',
       'preview requires matching generation and a complete first entry')
    for label in ('26.12.0-rc1', '26.12.0', '26.12.1', '27.03.0', '26.13.0', '26.12.0-rc0', 'v26.12.0'):
        line = f'parapet {label} g49 test 20261212T120000Z\n'.encode()
        payload = gzip.compress(lr.tar_bytes({'parapet/VERSION': (line, 0o644)}))
        expected = label if label in ('26.12.0-rc1', '26.12.0', '26.12.1', '27.03.0') else ''
        ok(preview(package[:144] + payload) == expected, f'preview validation for {label}')
    b.js("window.savedDS=window.DecompressionStream;window.DecompressionStream=undefined")
    ok(preview(package) == '', 'older browsers fall back to generation')
    b.js("window.DecompressionStream=window.savedDS")
    browser_upload(accepted)
    ok(wait_for(lambda: b.js("otaresult.textContent.includes('restarting')"), 8),
       'browser shows accepted upload and restart status')
    ok(b.js("window.previewText.includes('26.12-SNAPSHOT') && window.previewText.includes('Unverified') && window.previewText.includes('Signature will be verified') && window.previewText.includes('Generation 49')"),
       'preview defers signature verification to the camera')
    slog.seek(0); sl = slog.read()
    ok('live client 127.0.0.1 connected' in sl and 'falls behind' not in sl and 'too slow' not in sl,
       'streamd: no skipping or dropping for the local browser')
finally:
    for p in procs[::-1]:
        p.terminate()
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            p.kill()
    subprocess.run(['rm', '-rf', str(T)])
print('LIVE-TEST OK' if not FAIL else f'{len(FAIL)} failure(s)')
sys.exit(1 if FAIL else 0)
