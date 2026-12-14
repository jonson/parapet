#!/usr/bin/env python3
"""Host and ARM-QEMU tests for firmware/services/parapet-syslog.c (LAN UDP syslog forwarder)."""
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


def main():
    cmd = sys.argv[1:]
    if not cmd:
        sys.exit("usage: test_syslog.py [qemu-arm-static] path/to/parapet-syslog")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.settimeout(0.2)
    got = []
    stop_ev = threading.Event()

    def recv_loop():
        while not stop_ev.is_set():
            try:
                data, _ = sock.recvfrom(2048)
                got.append(data.decode("utf-8", "replace"))
            except socket.timeout:
                continue
            except OSError:
                break

    thr = threading.Thread(target=recv_loop, daemon=True)
    thr.start()

    try:
        with tempfile.TemporaryDirectory(prefix="parapet-syslog-test.") as td:
            run = Path(td)
            (run / "boot.log").write_text("0.42 parapet v24\n")
            (run / "webd.log").write_text("old line before start\n")

            p = subprocess.Popen(
                cmd + ["-t", str(run), "-h", "127.0.0.1", "-p", str(port), "-i", "100"],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
            )
            try:
                # 1. boot.log initial tail forwarded, webd.log pre-existing lines skipped
                for _ in range(30):
                    if any("parapet-boot: 0.42 parapet v24" in m for m in got):
                        break
                    time.sleep(0.1)
                assert any("parapet-boot: 0.42 parapet v24" in m and m.startswith("<30>") for m in got), got
                # The initial boot packet may arrive before webd.log's starting
                # offset is recorded. A second boot packet proves a full pass.
                with (run / "boot.log").open("a") as f:
                    f.write("poll ready\n")
                for _ in range(30):
                    if any("parapet-boot: poll ready" in m for m in got):
                        break
                    time.sleep(0.1)
                assert any("parapet-boot: poll ready" in m for m in got), got
                assert not any("old line before start" in m for m in got), got

                # 2. New lines + secret redaction + severity tagging
                with (run / "webd.log").open("a") as f:
                    f.write("webd: set DAYNIGHT=night\n")
                    f.write("SHADOW=$6$secret_hash_never_send\n")
                    f.write("webd: ERROR disk full\n")
                for _ in range(30):
                    if any("ERROR disk full" in m for m in got):
                        break
                    time.sleep(0.1)
                assert any("parapet-webd: webd: set DAYNIGHT=night" in m for m in got), got
                assert any("parapet-webd: [redacted]" in m for m in got), got
                assert not any("secret_hash_never_send" in m for m in got), got
                assert any(m.startswith("<27>") and "ERROR disk full" in m for m in got), got

                # 3. Log truncation/rotation recovery
                (run / "webd.log").write_text("webd: after rotation\n")
                for _ in range(30):
                    if any("after rotation" in m for m in got):
                        break
                    time.sleep(0.1)
                assert any("parapet-webd: webd: after rotation" in m for m in got), got

                p.terminate()
                assert p.wait(timeout=5) == 0
            finally:
                if p.poll() is None:
                    p.kill(); p.wait(timeout=5)
    finally:
        stop_ev.set()
        sock.close()
        thr.join(timeout=1)

    print("SYSLOG-TEST OK")


if __name__ == "__main__":
    main()
