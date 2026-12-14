#!/bin/sh
# Host test for firmware/services/parapet-setupd.c (native build, real sockets on 127.0.0.1): step-1 `serve` here, the step-2
# setup form in test_setupd_form.py. Prints SETUPD-TEST OK.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d "${TMPDIR:-/tmp}/parapet-test-setupd.XXXXXX")
trap 'kill $PID 2>/dev/null || true; rm -rf "$T"' EXIT
cc -std=c11 -O1 -Wall -Wextra -Werror ${EXTRA_CFLAGS:-} -o "$T/setupd" -I"$HERE/../../firmware/common" "$HERE/../../firmware/services/parapet-setupd.c" -lcrypt
printf '<html><body>Parapet-Setup-TEST page</body></html>\n' > "$T/page.html"
# usage errors and an oversize page are refused before listening
"$T/setupd" serve 127.0.0.1 2>/dev/null && { echo "usage not refused"; exit 1; } || true
"$T/setupd" serve 300.1.1.1 80 "$T/page.html" 2>/dev/null && { echo "bad address accepted"; exit 1; } || true
head -c 70000 /dev/zero > "$T/big.html"
"$T/setupd" serve 127.0.0.1 1 "$T/big.html" 2>/dev/null && { echo "oversize page accepted"; exit 1; } || true
PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
SETUPD_DNS_PORT=0 "$T/setupd" serve 127.0.0.1 "$PORT" "$T/page.html" 2> "$T/log" & PID=$!
python3 - "$PORT" "$T/page.html" <<'EOF'
import socket, sys, time
port, page = int(sys.argv[1]), open(sys.argv[2], 'rb').read()
def req(raw, wait=6):
    for _ in range(50):
        try:
            s = socket.create_connection(('127.0.0.1', port), timeout=wait); break
        except ConnectionRefusedError:
            time.sleep(0.1)
    s.sendall(raw); out = b''
    while True:
        try:
            b = s.recv(65536)
        except ConnectionResetError:  # server closed with our unread bytes pending
            break
        if not b: break
        out += b
    s.close(); return out
def ok(cond, msg):
    if not cond: print('FAIL:', msg); sys.exit(1)
r = req(b'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
ok(r.startswith(b'HTTP/1.0 200 OK\r\n') and r.endswith(page) and b'Content-Length: %d\r\n' % len(page) in r, 'GET /')
r = req(b'GET /generate_204 HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\n\r\n')
ok(r.startswith(b'HTTP/1.0 302') and b'Location: http://127.0.0.1:%d/\r\n' % port in r, 'captive-portal probe redirected to the page')
r = req(b'HEAD / HTTP/1.1\r\n\r\n')
ok(r.startswith(b'HTTP/1.0 200 OK') and r.endswith(b'\r\n\r\n'), 'HEAD has no body')
r = req(b'POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc')
ok(r.startswith(b'HTTP/1.0 405'), 'POST refused')
r = req(b'GET /' + b'a' * 9000 + b' HTTP/1.1\r\n\r\n')
ok(r == b'', 'oversize request dropped without a reply')
r = req(b'\r\n\r\n')
ok(r.startswith(b'HTTP/1.0 400'), 'garbage request -> 400')
# a stalled client must not wedge the server: it is dropped after 5 s, then the next client is served
st = socket.create_connection(('127.0.0.1', port)); st.sendall(b'GET / HT')
t0 = time.monotonic(); r = req(b'GET /after HTTP/1.0\r\n\r\n', wait=10); dt = time.monotonic() - t0
st.close()
ok(r.endswith(page) and 4 <= dt <= 8, f'served after the stalled client timed out ({dt:.1f}s)')
EOF
kill $PID; wait $PID 2>/dev/null || true
grep -q 'GET / 200' "$T/log" && grep -q 'POST / 405' "$T/log" && grep -q 'no complete request' "$T/log" \
    || { echo "log lines missing"; cat "$T/log"; exit 1; }
python3 "$HERE/test_setupd_form.py" "$T/setupd"
python3 "$HERE/test_setupd_import.py" "$T/setupd" | tail -1 | grep -qx 'SETUPD-IMPORT-TEST OK' \
    || { echo "setupd import test failed"; exit 1; }
echo SETUPD-TEST OK
