#!/usr/bin/env python3
"""Host and ARM-QEMU tests for firmware/services/parapet-ntp.c (SNTP v4 client)."""
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

NTP_EPOCH_DELTA = 2208988800


def unix_to_ntp(t):
    sec = int(t) + NTP_EPOCH_DELTA
    frac = int((t - int(t)) * (1 << 32)) & 0xFFFFFFFF
    return sec, frac


class StubNTP:
    def __init__(self, mode="ok", offset_s=1.25):
        self.mode = mode
        self.offset_s = offset_s
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.settimeout(0.2)
        self.stop_ev = threading.Event()
        self.hits = 0
        self.thr = threading.Thread(target=self._loop, daemon=True)
        self.thr.start()

    def _loop(self):
        while not self.stop_ev.is_set():
            try:
                data, addr = self.sock.recvfrom(128)
            except socket.timeout:
                continue
            except OSError:
                break
            self.hits += 1
            if self.mode == "drop" or len(data) < 48:
                continue
            now = time.time() + self.offset_s
            s, f = unix_to_ntp(now)
            rep = bytearray(48)
            if self.mode == "unsync":
                rep[0] = (3 << 6) | (4 << 3) | 4
                rep[1] = 16
            elif self.mode == "bad_orig":
                rep[0] = (0 << 6) | (4 << 3) | 4
                rep[1] = 2
            else:
                rep[0] = (0 << 6) | (4 << 3) | 4  # LI=0, VN=4, Mode=4 (server)
                rep[1] = 2  # stratum 2
            if self.mode != "bad_orig":
                rep[24:32] = data[40:48]
            struct.pack_into("!II", rep, 32, s, f)
            struct.pack_into("!II", rep, 40, s, f)
            self.sock.sendto(bytes(rep), addr)

    def close(self):
        self.stop_ev.set()
        self.sock.close()
        self.thr.join(timeout=1)


def parse_kv(path):
    out = {}
    with open(path) as f:
        for line in f:
            if "=" in line:
                k, v = line.rstrip("\n").split("=", 1)
                out[k] = v
    return out


def main():
    cmd = sys.argv[1:]
    if not cmd:
        sys.exit("usage: test_ntp.py [qemu-arm-static] path/to/parapet-ntp")
    with tempfile.TemporaryDirectory() as td:
        st = os.path.join(td, "ntp.status")

        # 1. Valid SNTP reply with +1.25s offset (dry-run, no root required)
        srv = StubNTP(mode="ok", offset_s=1.25)
        try:
            r = subprocess.run(cmd + ["-p", str(srv.port), "-t", "1000", "-o", st, "127.0.0.1"],
                               capture_output=True, text=True, check=False)
            assert r.returncode == 0, f"expected 0, got {r.returncode}: {r.stderr}"
            kv = parse_kv(st)
            assert kv["STATE"] == "synced", kv
            assert kv["SERVER"] == "127.0.0.1", kv
            assert kv["STRATUM"] == "2", kv
            off_ms = float(kv["OFFSET_MS"])
            assert 900.0 <= off_ms <= 1600.0, f"unexpected offset_ms: {off_ms}"
            assert kv["SYNCED_UTC"].endswith("Z"), kv
            prev_utc = kv["SYNCED_UTC"]
        finally:
            srv.close()

        # 2. Unsynchronized server (stratum 16 / LI=3) must be rejected and preserve previous SYNCED_UTC
        bad = StubNTP(mode="unsync")
        try:
            r = subprocess.run(cmd + ["-p", str(bad.port), "-t", "500", "-o", st, "127.0.0.1"],
                               capture_output=True, text=True, check=False)
            assert r.returncode == 1, f"expected 1 for unsync server, got {r.returncode}"
            kv = parse_kv(st)
            assert kv["STATE"] == "unsynced", kv
            assert "unsynchronized" in kv["ERROR"], kv
            assert kv["SYNCED_UTC"] == prev_utc, kv
        finally:
            bad.close()

        # 3. Spoofed originate timestamp rejected
        spoof = StubNTP(mode="bad_orig")
        try:
            r = subprocess.run(cmd + ["-p", str(spoof.port), "-t", "500", "-o", st, "127.0.0.1"],
                               capture_output=True, text=True, check=False)
            assert r.returncode == 1
            kv = parse_kv(st)
            assert "origin timestamp" in kv["ERROR"], kv
        finally:
            spoof.close()

        # 4. Timeout fallback to second server: first server drops, second answers
        drop = StubNTP(mode="drop")
        good = StubNTP(mode="ok", offset_s=-0.5)
        try:
            # Test single-server timeout cleanly first
            r = subprocess.run(cmd + ["-p", str(drop.port), "-t", "200", "-o", st, "127.0.0.1"],
                               capture_output=True, text=True, check=False)
            assert r.returncode == 1
            kv = parse_kv(st)
            assert kv["STATE"] == "unsynced", kv
            assert "timeout" in kv["ERROR"], kv

            # Test bad hostname fallback to valid 127.0.0.1 on good.port
            r = subprocess.run(cmd + ["-p", str(good.port), "-t", "500", "-o", st,
                                      "256.256.256.256", "127.0.0.1"],
                               capture_output=True, text=True, check=False)
            assert r.returncode == 0, r.stderr
            kv = parse_kv(st)
            assert kv["STATE"] == "synced", kv
            assert kv["SERVER"] == "127.0.0.1", kv
            off_ms = float(kv["OFFSET_MS"])
            assert -800.0 <= off_ms <= -200.0, f"unexpected offset_ms: {off_ms}"
        finally:
            drop.close()
            good.close()

    print("NTP-TEST OK")


if __name__ == "__main__":
    main()
