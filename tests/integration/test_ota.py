#!/usr/bin/env python3
"""Exercise the release preflight and flash script in an isolated stock ARM userspace."""
import hashlib
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import sys
import os
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools/update'))
from ota_flash import FW, STAGE
from make_ota import board_files, PART_SIZE
from board import MTDPARTS
ROOTFS = Path(os.environ['PARAPET_ROOTFS'])
BACKUP = Path(os.environ['PARAPET_INPUTS'])
CMDLINE = 'console=ttyS0,115200 root=/dev/mtdblock3 rw rootfstype=squashfs mem=37M mtdparts=' + MTDPARTS
MEMINFO = 'MemTotal:          32632 kB\nMemFree:           24100 kB\nMemAvailable:      26800 kB\n'


class Ota(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = r = Path(tmp.name)
        for directory in ('proc/sys/kernel/random', 'sys/class/mtd/mtd5', 'dev', 'tmp', 'ipc/parapet', 'rom/parapet'):
            (r / directory).mkdir(parents=True)
        self.stage = r / STAGE[1:]
        self.stage.mkdir()
        for name, data in board_files().items():
            (self.stage / name).write_bytes(data)
        for name, value in [('proc/cmdline', CMDLINE), ('proc/mtd', board_files()['proc-mtd'].decode()),
                            ('proc/meminfo', MEMINFO), ('proc/mounts', 'tmpfs /tmp tmpfs rw 0 0\n/dev/mtdblock5 /ipc squashfs ro 0 0\n'),
                            ('sys/class/mtd/mtd5/name', 'appfs'), ('sys/class/mtd/mtd5/flags', '0xc00'),
                            ('sys/class/mtd/mtd5/size', str(PART_SIZE)), ('sys/class/mtd/mtd5/erasesize', '65536')]:
            (r / name).write_text(value)
        for n in range(3):
            (r / f'dev/mtd{n}').write_bytes(bytes([n]) * 65536)
        for n, name in enumerate(('rootfs', 'kernel', 'appfs'), 3):
            shutil.copyfile(BACKUP / f'mtd{n}-{name}.bin', r / f'dev/mtd{n}')
        self.initial = self.hashes()
        # test_local_reuse exercises the real selector, including interrupted updates.
        slot = r / 'ipc/slot'
        slot.write_text('#!/bin/sh\ncase "$1" in check) echo READY;; update) echo STAGED;; esac\n')
        slot.chmod(0o755)
        (r / 'tmp/slot-active').write_text('0\n')
        shutil.copy2(FW / 'out/parapet-ota', self.stage)
        shutil.copy2(FW / 'appfs/ota-stage.sh', self.stage)
        (self.stage / 'upload').write_bytes(b'slot fixture')
        self.busy = False
        self.keep_mount = False

    def hashes(self):
        return [hashlib.md5((self.root / f'dev/mtd{i}').read_bytes()).digest() for i in range(6)]

    def shell(self, script, data=None, check=False):
        r = self.root
        cmd = ['bwrap', '--unshare-all', '--die-with-parent', '--ro-bind', str(ROOTFS / 'lib'), '/lib', '--clearenv',
               '--setenv', 'PATH', '/bin:/sbin', '--dev', '/dev']
        for d in ('proc', 'sys', 'tmp', 'ipc', 'rom'):
            cmd += ['--bind', str(r / d), '/' + d]
        for p in (r / 'dev').glob('mtd*'):
            cmd += ['--bind', str(p), '/dev/' + p.name]
        (r / 'console').touch()
        cmd += ['--bind', str(r / 'console'), '/dev/console']
        # Stub kernel operations only. The actual stock shell, md5sum, awk, etc.
        # run under QEMU.
        for name, body in [('umount', 'exit 1' if self.busy else 'exit 0' if self.keep_mount else "sed -i '/mtdblock5/d' /proc/mounts"),
                           ('sleep', 'exit 0'), ('reboot', 'echo rebooted > /tmp/rebooted')]:
            f = r / name
            f.write_text('#!/bin/sh\n' + body + '\n'); f.chmod(0o755)
            # BusyBox symlinks resolve to the same binary: bind onto a fresh /sbin and
            # use a private /bin populated with the stock symlinks.
        for d in ('bin', 'sbin'):
            dst = r / d
            if not dst.exists():
                shutil.copytree(ROOTFS / d, dst, symlinks=True)
            cmd += ['--ro-bind', str(dst), '/' + d]
        for name, dest in [('sleep','bin'), ('umount','bin'), ('reboot','sbin')]:
            p = r / dest / name
            p.unlink(missing_ok=True); shutil.copy2(r / name, p)
        return subprocess.run([*cmd, '--', '/bin/sh', '-c', script], input=data, capture_output=True,
                              check=check, timeout=60)

    def stage_cmd(self, action):
        return self.shell('sh ' + STAGE + '/ota-stage.sh ' + action)

    def test_requires_slot(self):
        for path in ('ipc/slot', 'tmp/slot-active'):
            f = self.root / path
            f.rename(f.with_suffix('.missing'))
            self.assertNotEqual(self.stage_cmd('check').returncode, 0)
            self.assertNotEqual(self.stage_cmd('start').returncode, 0)
            self.assertEqual(self.hashes(), self.initial)
            f.with_suffix('.missing').rename(f)

    def test_busy_mount(self):
        self.assertEqual(self.stage_cmd('check').stdout.strip(), b'READY')
        self.busy = True
        self.stage_cmd('flash')
        self.assertIn('busy', (self.root / 'console').read_text())
        self.assertEqual(self.hashes(), self.initial)

    def test_incompatible_camera(self):
        for path in ('dev/mtd4', 'dev/mtd3', 'proc/mtd', 'proc/cmdline', 'proc/mounts', 'proc/meminfo'):
            f = self.root / path
            original = f.read_bytes()
            f.write_bytes(original.replace(b'4608k', b'4096k') if path.endswith('cmdline') else b'invalid')
            before = self.hashes()
            self.assertNotEqual(self.stage_cmd('check').returncode, 0)
            self.assertEqual(self.hashes(), before)
            f.write_bytes(original)


if __name__ == '__main__':
    unittest.main()
