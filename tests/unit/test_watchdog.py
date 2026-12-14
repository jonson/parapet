#!/usr/bin/env python3
"""Host and ARM-QEMU unit tests for firmware/services/parapet-wd.c.

Verifies:
1. Healthy RTSP OPTIONS probe + fresh streamd.status + advancing replay FRAME= -> STREAM=ok, zero restarts.
2. RTSP outage while encoder frames still advance -> bounded stream-restart via hook, then recovers.
3. Encoder frame stall -> escalates after 3 checks to dry-run reboot ("encoder frame stall").
4. Wi-Fi loss -> drives led-pattern wifi + wifi-recover hook, then restores saved LED on recovery.
5. Opt-in gateway-ping watchdog (NETWATCH=on) -> triggers wifi-recover at fail 2 and reboot at fail 3.
6. OTA directory present -> pauses all restarts/reboots cleanly.
"""
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


class StubRTSP:
    def __init__(self):
        self.alive = True
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self.stop_ev = threading.Event()
        self.thr = threading.Thread(target=self._loop, daemon=True)
        self.thr.start()

    def _loop(self):
        while not self.stop_ev.is_set():
            try:
                c, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                c.settimeout(1.0)
                data = c.recv(512)
                if self.alive and data.startswith(b"OPTIONS "):
                    c.sendall(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nPublic: OPTIONS\r\n\r\n")
            except OSError:
                pass
            finally:
                c.close()

    def close(self):
        self.stop_ev.set()
        self.sock.close()
        self.thr.join(timeout=1)


def parse_kv(p):
    out = {}
    if not p.exists():
        return out
    for line in p.read_text().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


def publish_status(path, contents):
    # Like streamd and replay, never let the watchdog read a truncated status file.
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(contents)
    tmp.replace(path)


def make_hook(td):
    hook = td / "hook.sh"
    hook.write_text(f"""#!/bin/sh
echo "$*" >> "{td}/hook.log"
case "$1" in
  wifi-check)
    [ -f "{td}/wifi.down" ] && exit 1
    exit 0 ;;
  netwatch-ping)
    [ -f "{td}/ping.down" ] && exit 1
    exit 0 ;;
  *) exit 0 ;;
esac
""")
    hook.chmod(0o755)
    return hook


def main():
    cmd = sys.argv[1:]
    if not cmd:
        sys.exit("usage: test_watchdog.py [qemu-arm-static] path/to/parapet-wd")

    with tempfile.TemporaryDirectory(prefix="parapet-wd-test.") as tdir:
        td = Path(tdir)
        rom, run = td / "rom", td / "run"
        rom.mkdir(); run.mkdir()
        hook = make_hook(td)
        (rom / "dashboard.conf").write_text("LED=on\n")
        publish_status(run / "streamd.status", "encoder=running\nfps=15.0\n")
        frame = [100]
        stop_bg = threading.Event()
        freeze_frame = [False]

        def pump_files():
            while not stop_bg.is_set():
                if not freeze_frame[0]:
                    frame[0] += 15
                    publish_status(run / "replay.status", f"DAYNIGHT=day\nFRAME={frame[0]}\n")
                publish_status(run / "streamd.status", "encoder=running\nfps=15.0\n")
                time.sleep(0.4)

        bg = threading.Thread(target=pump_files, daemon=True)
        bg.start()
        rtsp = StubRTSP()
        try:
            # --- Scenario 1 & 2 & 4: healthy -> RTSP outage -> restart -> Wi-Fi drop/recover -> OTA pause -> SIGTERM
            p = subprocess.Popen(
                cmd + ["-r", str(rom), "-t", str(run), "-x", str(hook), "-w", "none",
                       "-p", str(rtsp.port), "-i", "1", "-g", "0", "-m", "0",
                       "-O", str(td / "ota"), "-N"],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
            )
            try:
                # 1. Healthy state
                time.sleep(2.5)
                kv = parse_kv(run / "wd.status")
                assert kv.get("STREAM") == "ok" and kv.get("RTSP_OK") == "1" and kv.get("WIFI") == "ok", kv

                # 2. Break RTSP while frames keep advancing -> should call stream-restart
                rtsp.alive = False
                for _ in range(30):
                    hlog = (td / "hook.log").read_text().splitlines() if (td / "hook.log").exists() else []
                    if "stream-restart" in hlog:
                        break
                    time.sleep(0.3)
                hlog = (td / "hook.log").read_text().splitlines()
                assert "stream-restart" in hlog, f"expected stream-restart in {hlog}"
                rtsp.alive = True
                time.sleep(2.2)
                kv = parse_kv(run / "wd.status")
                assert kv.get("STREAM") == "ok" and int(kv.get("STREAM_RESTARTS", "0")) >= 1, kv

                # 3. Wi-Fi drop -> led-pattern wifi + wifi-recover; then recover -> led on (saved setting)
                (td / "wifi.down").touch()
                for _ in range(20):
                    hlog = (td / "hook.log").read_text().splitlines()
                    if "wifi-recover" in hlog:
                        break
                    time.sleep(0.3)
                hlog = (td / "hook.log").read_text().splitlines()
                assert "led-pattern wifi" in hlog and "wifi-recover" in hlog, hlog
                (td / "wifi.down").unlink()
                for _ in range(20):
                    hlog = (td / "hook.log").read_text().splitlines()
                    if "led on" in hlog:
                        break
                    time.sleep(0.3)
                hlog = (td / "hook.log").read_text().splitlines()
                assert "led on" in hlog, f"expected saved LED restored: {hlog}"

                # 4. OTA dir present pauses liveness checks even if frames freeze
                (td / "ota").mkdir()
                freeze_frame[0] = True
                time.sleep(3.5)
                assert p.poll() is None and not (run / "wd.reboot").exists(), "should not reboot during OTA"
                (td / "ota").rmdir()

                # 5. Clean SIGTERM shutdown
                p.terminate()
                assert p.wait(timeout=5) == 0
            finally:
                if p.poll() is None:
                    p.kill(); p.wait(timeout=5)

            # --- Scenario 6: Encoder frame stall -> escalates to reboot (dry-run writes wd.reboot)
            (run / "wd.reboot").unlink(missing_ok=True)
            freeze_frame[0] = True
            p2 = subprocess.Popen(
                cmd + ["-r", str(rom), "-t", str(run), "-x", str(hook), "-w", "none",
                       "-p", str(rtsp.port), "-i", "1", "-g", "0", "-m", "0",
                       "-O", str(td / "ota"), "-N"],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
            )
            assert p2.wait(timeout=15) == 0
            assert (run / "wd.reboot").read_text().strip() == "encoder frame stall", (run / "wd.reboot").read_text()

            # --- Scenario 7: Opt-in NETWATCH=on -> gateway ping fails -> wifi-recover at 2, reboot at 3
            freeze_frame[0] = False
            (run / "wd.reboot").unlink(missing_ok=True)
            (td / "hook.log").unlink(missing_ok=True)
            (td / "ping.down").touch()
            (rom / "network.conf").write_text("MODE=dhcp\nNETWATCH=on\nNETWATCH_TARGET=10.0.0.1\nNETWATCH_INTERVAL=1\nNETWATCH_FAILS=3\n")
            p3 = subprocess.Popen(
                cmd + ["-r", str(rom), "-t", str(run), "-x", str(hook), "-w", "none",
                       "-p", str(rtsp.port), "-i", "1", "-g", "0", "-m", "0",
                       "-O", str(td / "ota"), "-N"],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
            )
            assert p3.wait(timeout=15) == 0
            assert (run / "wd.reboot").read_text().strip() == "gateway ping watchdog"
            hlog = (td / "hook.log").read_text().splitlines()
            assert hlog.count("netwatch-ping 10.0.0.1") >= 3 and "wifi-recover" in hlog, hlog
        finally:
            stop_bg.set()
            rtsp.close()
            bg.join(timeout=2)

    print("WATCHDOG-TEST OK")


if __name__ == "__main__":
    main()
