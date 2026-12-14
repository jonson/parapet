"""Minimal Chrome DevTools Protocol client for local Chromium tests."""
import base64, json, os, socket, struct, subprocess, time, urllib.parse, urllib.request
from pathlib import Path


class CDP:
    """just enough of a WebSocket client (RFC 6455) for the DevTools protocol"""
    def __init__(self, url):
        u = urllib.parse.urlparse(url)
        self.s = socket.create_connection((u.hostname, u.port), timeout=60)
        key = base64.b64encode(os.urandom(16)).decode()
        self.s.sendall(f'GET {u.path} HTTP/1.1\r\nHost: {u.netloc}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                       f'Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n'.encode())
        self.buf = b''
        while b'\r\n\r\n' not in self.buf:
            self.buf += self.s.recv(4096)
        head, self.buf = self.buf.split(b'\r\n\r\n', 1)
        assert b' 101 ' in head.split(b'\r\n')[0], head
        self.id = 0

    def _read(self, n):
        while len(self.buf) < n:
            d = self.s.recv(65536)
            if not d:
                raise EOFError('DevTools closed')
            self.buf += d
        d, self.buf = self.buf[:n], self.buf[n:]
        return d

    def _recv(self):
        msg = b''
        while True:
            b0, b1 = self._read(2)
            n = b1 & 0x7f
            if n == 126:
                n = struct.unpack('>H', self._read(2))[0]
            elif n == 127:
                n = struct.unpack('>Q', self._read(8))[0]
            d = self._read(n)
            if b0 & 0x0f in (0, 1, 2):
                msg += d
                if b0 & 0x80:
                    return msg

    def call(self, method, **params):
        self.id += 1
        data = json.dumps({'id': self.id, 'method': method, 'params': params}).encode()
        h = bytearray([0x81]); n = len(data); mask = os.urandom(4)
        if n < 126:
            h.append(0x80 | n)
        elif n < 65536:
            h.append(0x80 | 126); h += struct.pack('>H', n)
        else:
            h.append(0x80 | 127); h += struct.pack('>Q', n)
        self.s.sendall(bytes(h) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))
        while True:
            m = json.loads(self._recv())
            if m.get('id') == self.id:
                return m

    def js(self, expr):
        r = self.call('Runtime.evaluate', expression=expr, awaitPromise=True, returnByValue=True)
        return r.get('result', {}).get('result', {}).get('value')


def chromium(profile, size='412,900'):
    """Start headless Chromium with a fresh profile; returns (process, CDP client for its page)."""
    p = subprocess.Popen(['chromium', '--headless', '--no-sandbox', '--disable-gpu', '--mute-audio', '--no-first-run',
                          '--remote-debugging-port=0', f'--user-data-dir={profile}', f'--window-size={size}', 'about:blank'],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    f = Path(profile) / 'DevToolsActivePort'
    for _ in range(120):
        if f.exists() and f.read_text().split('\n')[0]:
            break
        time.sleep(0.25)
    time.sleep(0.5)
    pages = json.load(urllib.request.urlopen(f'http://127.0.0.1:{f.read_text().split(chr(10))[0]}/json/list'))
    return p, CDP(next(x for x in pages if x['type'] == 'page')['webSocketDebuggerUrl'])


# Probe the live view in firmware/services/webd/main.zig (#lv video, #lvs status, #lvb button).
LIVE_PROBE = ("(function(){var v=document.getElementById('lv'),n=v.buffered.length,q=v.getVideoPlaybackQuality();"
              "return {t:v.currentTime,frames:q.totalVideoFrames,dropped:q.droppedVideoFrames,w:v.videoWidth,h:v.videoHeight,"
              "lag:n?v.buffered.end(n-1)-v.currentTime:-1,paused:v.paused,hidden:v.hidden,"
              "status:document.getElementById('lvs').textContent,btn:document.getElementById('lvb').textContent}})()")
