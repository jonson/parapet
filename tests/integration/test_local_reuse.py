"""Exercise the ARM assembly, boot selector and OTA with a file-backed NOR."""
import io
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools/update'))
from test_ota import BACKUP, CMDLINE, MEMINFO, ROOTFS
import local_reuse as lr
import ota_flash
import recover_local
from make_ota import board_files

STOCK = BACKUP / 'mtd5-appfs.bin'


def extract(image, dst):
    lr.run('unsquashfs', '-strict-errors', '-n', '-q', '-d', dst, image)


class Reuse(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.t = t = Path(tmp.name)
        cls.key = t / 'test.pem'
        lr.run('openssl', 'genpkey', '-algorithm', 'Ed25519', '-out', cls.key)
        cls.public = t / 'test.pub'
        lr.run('openssl', 'pkey', '-in', cls.key, '-pubout', '-out', cls.public)
        cls.out = t / 'build'
        cls.tree = t / 'tree'
        extract(Path(os.environ['PARAPET_IMAGE']), cls.tree)
        (cls.tree / 'parapet/VERSION').write_text('parapet 26.12-SNAPSHOT g47 test 20260101T000000Z\n')
        lr.compile_helper(cls.public, cls.tree / 'parapet/parapet-trust', sim=True, trust_only=True)
        cls.initial = lr.build(cls.tree, cls.out, cls.key, 47, STOCK, sim=True).ljust(lr.PART_SIZE, b'\xff')
        cls.dl = cls.out / 'downloads'
        extract(cls.out / 'initial.sqfs', t / 'ipc')
        for d in ['bin', 'sbin']:
            shutil.copytree(ROOTFS / d, t / d, symlinks=True)
        for path, body in {
            'bin/umount': 'sed -i "/mtdblock5/d" /proc/mounts',
            'bin/sleep': '''case "$1" in
                180) /bin/busybox sleep 5 ;;
                5) /bin/busybox sleep 1 ;;
                esac''',
            'sbin/reboot': 'echo reboot > /tmp/rebooted',
        }.items():
            f = t / path
            f.unlink(missing_ok=True)
            f.write_text('#!/bin/sh\n' + body + '\n')
            f.chmod(0o755)

    @classmethod
    def files(cls, n, release="26.12-SNAPSHOT"):
        files = lr.application(cls.tree)
        files['parapet/VERSION'] = (f'parapet {release} g{n} test 20261212T120000Z\n'.encode(), 0o644)
        return files

    @classmethod
    def package(cls, n):
        return lr.slot_package(cls.files(n), cls.initial[:lr.BASE], cls.key, n)

    def test_file_assembly_map(self):
        image = (self.out / 'initial.sqfs').read_bytes()
        recipe = self.r / 'compatible.map'
        recipe.write_bytes(lr.recipe(self.tree, image, self.key))
        self.assertEqual(recover_local.reconstruct(STOCK, recipe, self.public), image)
        truncated = self.r / 'short'
        truncated.write_bytes(STOCK.read_bytes()[:-1])
        with self.assertRaisesRegex(ValueError, 'factory'):
            recover_local.reconstruct(truncated, recipe, self.public)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.r = r = Path(tmp.name)
        for d in ['dev', 'tmp', 'proc/sys/vm', 'sys/class/mtd', 'rom/parapet', 'etc']:
            (r / d).mkdir(parents=True)
        for n in range(3):
            (r / f'dev/mtd{n}').write_bytes(bytes([n]) * lr.BLOCK)
        for n, name in enumerate(('rootfs', 'kernel'), 3):
            shutil.copyfile(BACKUP / f'mtd{n}-{name}.bin', r / f'dev/mtd{n}')
        mtd = r / 'sys/class/mtd/mtd5'
        mtd.mkdir()
        for k, v in dict(name='appfs', size=lr.PART_SIZE, erasesize=lr.BLOCK, flags='0xc00').items():
            (mtd / k).write_text(f'{v}\n')
        (r / 'proc/mtd').write_bytes(board_files()['proc-mtd'])
        (r / 'proc/cmdline').write_text(CMDLINE)
        (r / 'proc/uptime').write_text('2 3\n')
        (r / 'proc/meminfo').write_text(MEMINFO)
        (r / 'proc/mounts').write_text('tmpfs /tmp tmpfs rw 0 0\n/dev/mtdblock5 /ipc squashfs ro 0 0\n')
        (r / 'dev/console').write_text('q\n')
        self.flash = r / 'dev/mtd5'
        self.flash.write_bytes(self.initial)
        self.ipc = self.t / 'ipc'
        self.ram = r / 'tmp'
        self.upload = self.ram / 'upload'
        self.upload.write_bytes(self.package(48))

    def shell(self, cmd, *, cut=0, ok=True, data=None):
        c = ['bwrap', '--unshare-all', '--die-with-parent', '--new-session', '--clearenv',
             '--setenv', 'PATH', '/bin:/sbin', '--dev', '/dev', '--ro-bind', ROOTFS / 'lib', '/lib']
        c += ['--ro-bind', self.ipc, '/ipc']
        for d in ('bin', 'sbin'):
            c += ['--ro-bind', self.t / d, '/' + d]
        for d in ('proc', 'sys', 'etc', 'tmp', 'rom'):
            c += ['--bind', self.r / d, '/' + d]
        for f in (self.r / 'dev').iterdir():
            c += ['--bind', f, '/dev/' + f.name]
        if cut:
            c += ['--setenv', 'REUSE_CUT', str(cut)]
        p = subprocess.run([*c, '--', '/bin/sh', '-c', cmd], input=data, capture_output=True, timeout=100)
        if ok:
            self.assertEqual(p.returncode, 0, (p.stdout, p.stderr))
        else:
            self.assertNotEqual(p.returncode, 0, p.stdout)
        return p

    def restart(self):
        for name in ('slot-active', 'application.tgz'):
            (self.ram / name).unlink(missing_ok=True)

    def boot(self, expected):
        self.restart()
        self.assertEqual(self.shell('/ipc/slot boot').stdout.strip().decode(), expected)

    def signer(self, name):
        private = self.r / (name + '.pem')
        lr.run('openssl', 'genpkey', '-algorithm', 'Ed25519', '-out', private)
        raw = lr.run('openssl', 'pkey', '-in', private, '-pubout', '-outform', 'DER')[-32:]
        return private, f'add:{raw.hex()}:{name}', 'remove:' + lr.sha(raw).hex()

    def change(self, request, *, cut=0):
        # No GPIO fixture. Success means the policy and snapshot are already durable/visible.
        result = self.shell(f'sh /ipc/parapet/webd-hook.sh firmware-trust "{request}"',
                            cut=cut, ok=not cut)
        if cut:
            self.assertEqual(result.returncode, 77)
        else:
            self.assertTrue((self.r / 'rom/parapet.trust').is_file())
            self.assertIn(' idle', (self.ram / 'parapet-trust').read_text())

    def fork(self, key, generation=48):
        files = lr.application(self.tree)
        files['parapet/VERSION'] = (f'parapet 26.12-SNAPSHOT g{generation} fork 20261212T120000Z\n'.encode(), 0o644)
        base = lr.pinned_base(self.out / 'base.sqfs', self.public)
        return lr.slot_package(files, base, key, generation, unsigned=key is None)

    def both(self, blob, allowed):
        # Exercise both real preflights against the same booted partition.
        before = self.flash.read_bytes()
        stage = self.ram / 'parapet-ota'
        stage.mkdir()
        (stage / 'upload').write_bytes(blob)
        self.shell('sh /ipc/parapet/webd-hook.sh ota-check', ok=allowed)
        shutil.rmtree(stage)
        def ssh(cmd, data=None):
            return self.shell(cmd, data=data, ok=allowed).stdout
        result = ota_flash.upload(ssh, blob, True)
        self.assertEqual(result, ['READY'] if allowed else [])
        self.assertFalse(stage.exists())
        if not allowed:
            self.upload.write_bytes(blob)
            self.shell('/ipc/slot update /tmp/upload', ok=False)
        self.assertEqual(before, self.flash.read_bytes())

    def test_fork_cli(self):
        base = self.r / 'base.sqfs'
        base.write_bytes(self.initial[:lr.BASE])
        (self.r / 'downloads').mkdir()
        # Only the official header is available, just as on a running camera.
        (self.r / 'downloads/application.ota').write_bytes(self.initial[lr.BASE:lr.BASE+144])
        key, _, _ = self.signer('Owner')
        for signing in (['--unsigned'], ['--key', key]):
            out = self.r / signing[0]
            lr.run(sys.executable, lr.ROOT / 'tools/packaging/local_reuse.py', self.tree, out,
                   '--generation', '47', '--base', base, '--base-public', self.public, *signing)
            package = out / 'application.ota'
            blob, _ = ota_flash.inspect(package)
            self.assertEqual(blob[80:112], lr.sha(base.read_bytes()))
            self.assertEqual(blob[:64] == bytes(64), len(signing) == 1)
            self.assertEqual(blob[64:72], b'GO2KUNS1' if len(signing) == 1 else b'GO2KAPP1')
            package.write_bytes((bytes(64) if len(signing) == 2 else b'x'*64) + blob[64:])
            with self.assertRaises(ValueError):
                ota_flash.inspect(package)
        with self.assertRaises(ValueError):
            lr.slot_package({}, base.read_bytes(), None, 48)

    def test_dashboard_install_fork(self):
        self.shell('sh /ipc/setup.sh')
        key, add, _ = self.signer('Workshop')
        self.change(add)
        self.change('on')
        for n, blob in [(48, self.fork(key)), (49, self.fork(None, 49)), (50, self.package(50))]:
            stage = self.ram / 'parapet-ota'
            stage.mkdir()
            (stage / 'upload').write_bytes(blob)
            self.shell('sh /ipc/parapet/webd-hook.sh ota-check')
            self.shell('sh /tmp/parapet-ota/ota-stage.sh flash')
            self.assertIn('OTA verified', (self.r / 'dev/console').read_text())
            (self.r / 'dev/console').write_text('')
            shutil.rmtree(stage)
            with (self.r / 'proc/mounts').open('a') as mounts:
                mounts.write('/dev/mtdblock5 /ipc squashfs ro 0 0\n')
            self.boot(f'trial {1-n%2} {n}')
            self.shell('/ipc/slot confirm')
            self.boot(f'good {1-n%2} {n}')
            self.assertIn('Unsigned' if n == 49 else 'Signed', (self.ram / 'parapet-trust').read_text())

    def test_trust_matrix(self):
        self.shell('sh /ipc/setup.sh')
        a, add_a, remove_a = self.signer('Alpha')
        b, add_b, remove_b = self.signer('Beta')
        unknown = self.fork(self.signer('Unknown')[0])
        official, alpha, beta, unsigned = self.package(48), self.fork(a), self.fork(b), self.fork(None)
        other = bytearray(self.initial[:lr.BASE])
        other[-1] ^= 1
        wrong = lr.slot_package(self.files(48), other, self.key, 48)
        bad = [wrong, self.package(46), official[:-1], official+b'x', official[:-1]+bytes([official[-1]^1]),
               bytes(64)+official[64:], official[:64]+unsigned[64:], b'x'*64+official[64:], unknown]
        for i, change in enumerate([None, add_a, add_b, 'on', remove_a, 'off']):
            if change:
                self.change(change)
            self.boot('good 0 47')
            self.both(official, True)
            self.both(alpha, i in (1, 2, 3))
            self.both(beta, i >= 2)
            self.both(unsigned, i in (3, 4))
            if i in (0, 2, 3):
                for blob in bad:
                    self.both(blob, False)
        self.upload.write_bytes(beta)
        self.shell('/ipc/slot update /tmp/upload')
        self.shell('/ipc/slot trust on', ok=False)
        self.boot('trial 1 48')
        self.shell('/ipc/slot trust on', ok=False)
        self.shell('/ipc/slot confirm')
        self.boot('good 1 48')
        self.assertEqual(self.shell('/ipc/slot trust '+remove_b, ok=False).returncode, 13)
        self.shell('/ipc/slot reset', ok=False)
        self.both(self.package(49), True)
        self.upload.write_bytes(self.package(49))
        self.shell('/ipc/slot update /tmp/upload')
        self.boot('trial 0 49')
        self.shell('/ipc/slot confirm')
        self.change(remove_b)
        self.boot('good 0 49')

    def test_unsigned_return_and_damage(self):
        self.shell('sh /ipc/setup.sh')
        self.change('on')
        self.both(self.fork(None), True)
        self.upload.write_bytes(self.fork(None))
        self.assertEqual(ota_flash.inspect(self.upload)[0], self.upload.read_bytes())
        self.shell('/ipc/slot check /tmp/upload')
        self.change('off')
        self.shell('/ipc/slot update /tmp/upload', ok=False)
        self.assertEqual(self.flash.read_bytes(), self.initial)
        self.change('on')
        self.shell('/ipc/slot update /tmp/upload')
        self.boot('trial 1 48')
        self.boot('good 0 47')
        for n, index in [(48, 1), (49, 0)]:
            self.upload.write_bytes(self.fork(None, n))
            self.shell('/ipc/slot update /tmp/upload')
            self.boot(f'trial {index} {n}')
            self.shell('/ipc/slot confirm')
            self.boot(f'good {index} {n}')
            self.assertIn('1 Unsigned', (self.ram / 'parapet-trust').read_text())
            self.shell('/ipc/slot trust off', ok=False)
            self.shell('/ipc/slot reset', ok=False)
            policy = self.r / 'rom/parapet.trust'
            saved = policy.read_bytes()
            for damage in (None, saved[:-1], saved[:-1]+bytes([saved[-1]^1])):
                if damage:
                    policy.write_bytes(damage)
                else:
                    policy.unlink()
                if n == 48:
                    self.boot('good 0 47')
                else:
                    self.restart()
                    self.shell('/ipc/slot boot', ok=False)
            policy.write_bytes(saved)
            self.boot(f'good {index} {n}')
        self.both(self.package(50), True)
        self.upload.write_bytes(self.package(50))
        self.shell('/ipc/slot update /tmp/upload')
        self.boot('trial 1 50')
        self.shell('/ipc/slot confirm')
        self.change('off')
        self.boot('good 1 50')
        self.both(self.fork(None, 51), False)
        self.both(self.package(51), True)

    def test_immediate_trust_reset_and_interrupt(self):
        self.shell('sh /ipc/setup.sh')
        _, add, _ = self.signer('Lab')
        release = lr.run('openssl', 'pkey', '-pubin', '-in', self.public, '-outform', 'DER')[-32:]
        for request in ('add:bad', 'add:'+'00'*32+':Zero', 'add:'+release.hex()+':Release',
                        'add:'+'ff'*32+':Bad', add+'!', 'remove:unknown'):
            self.assertEqual(self.shell('/ipc/slot trust '+request, ok=False).returncode, 11)
        self.shell('/ipc/parapet/parapet-trust update /tmp/upload', ok=False)
        self.assertEqual(self.flash.read_bytes(), self.initial)
        self.shell('mkdir /tmp/parapet-ota')
        self.shell('sh /ipc/parapet/webd-hook.sh firmware-trust on', ok=False)
        (self.ram / 'parapet-ota').rmdir()
        policy = self.r / 'rom/parapet.trust'
        self.assertFalse(policy.exists())
        self.change(add)
        self.assertEqual(self.shell('/ipc/slot trust '+add, ok=False).returncode, 11)
        self.assertIn(' Lab', (self.ram / 'parapet-trust').read_text())
        saved = policy.read_bytes()
        self.change('on', cut=1)
        self.assertEqual(saved, policy.read_bytes())
        self.boot('good 0 47')
        self.both(self.fork(None), False)
        self.change('on')
        self.shell('sh /ipc/parapet/webd-hook.sh factory-reset')
        self.assertFalse(policy.exists())
        (self.ram / 'slot-reset').unlink()
        self.boot('good 0 47')
        self.assertNotIn('Lab', (self.ram / 'parapet-trust').read_text())
        self.both(self.fork(None), False)

    def test_downloads(self):
        forbidden = [(self.tree / name).read_bytes() for name in lr.FACTORY]
        for p in self.dl.iterdir():
            data = p.read_bytes()
            for binary in forbidden:
                self.assertNotIn(binary, data, p.name)
        with tarfile.open(fileobj=io.BytesIO(self.upload.read_bytes()[144:])) as tf:
            self.assertEqual(sorted(tf.getnames()), sorted(lr.APP_PATHS))
            for entry in tf:
                self.assertTrue(entry.isfile())
                self.assertNotIn(tf.extractfile(entry).read(), forbidden)
        for name in lr.FACTORY:
            self.assertEqual((self.t / 'ipc' / name).read_bytes(), (self.tree / name).read_bytes())

    def test_boot(self):
        self.shell('sh /ipc/setup.sh')
        self.assertEqual((self.ram / 'slot-state').read_text(), 'good 0 47\n')
        for name in lr.APP_PATHS:
            self.assertEqual((self.ram / 'application' / name).read_bytes(), (self.tree / name).read_bytes())
        self.assertEqual(self.flash.read_bytes(), self.initial)

    def test_calendar_upgrades(self):
        self.boot('good 0 47')
        for n, release in enumerate(('26.12.0-rc1', '26.12.0', '26.12.1'), 48):
            self.upload.write_bytes(lr.slot_package(self.files(n, release), self.initial[:lr.BASE], self.key, n))
            self.assertIn(f'{release} g{n} ', ota_flash.inspect(self.upload)[1])
            self.shell('/ipc/slot update /tmp/upload')
            self.boot(f'trial {1-n%2} {n}')
            self.shell('/ipc/slot confirm')
            self.boot(f'good {1-n%2} {n}')
            for stale in (n, n-1):
                self.upload.write_bytes(self.package(stale))
                self.shell('/ipc/slot update /tmp/upload', ok=False)

    def test_roundtrip(self):
        self.boot('good 0 47')
        self.shell('/ipc/slot update /tmp/upload')
        self.assertEqual(self.initial[:lr.BASE+lr.SLOT], self.flash.read_bytes()[:lr.BASE+lr.SLOT])
        self.boot('trial 1 48')
        self.shell('/ipc/slot update /tmp/upload', ok=False)
        self.boot('good 0 47')
        self.shell('/ipc/slot confirm', ok=False)
        self.shell('/ipc/slot update /tmp/upload')
        self.boot('trial 1 48')
        self.shell('/ipc/slot confirm')
        self.boot('good 1 48')
        self.assertEqual(self.shell('/ipc/slot check /tmp/upload').stdout, b'ALREADY\n')
        self.upload.write_bytes(self.package(49))
        self.shell('/ipc/slot update /tmp/upload')
        self.boot('trial 0 49')
        self.shell('/ipc/slot confirm')
        self.boot('good 0 49')
        data = bytearray(self.flash.read_bytes())
        data[lr.BASE+1000] ^= 1
        self.flash.write_bytes(data)
        self.boot('good 1 48')

    def test_reject(self):
        self.boot('good 0 47')
        original = self.upload.read_bytes()
        for bad in [original[:-1], original+b'x', bytes(64)+original[64:], self.package(46),
                    original[:-1]+bytes([original[-1]^1]), self.package(47)]:
            self.upload.write_bytes(bad)
            self.shell('/ipc/slot update /tmp/upload', ok=False)
            self.assertEqual(self.flash.read_bytes(), self.initial)
        other = bytearray(self.initial[:lr.BASE])
        other[-1] ^= 1
        self.upload.write_bytes(lr.slot_package(self.files(48), bytes(other), self.key, 48))
        self.shell('/ipc/slot update /tmp/upload', ok=False)
        self.assertEqual(self.flash.read_bytes(), self.initial)
        self.flash.write_bytes(other + self.initial[lr.BASE:])
        self.restart()
        self.shell('/ipc/slot boot', ok=False)
        self.assertFalse((self.ram / 'application.tgz').exists())

    def test_interrupt(self):
        self.boot('good 0 47')
        count = 18 + (self.upload.stat().st_size - 144 + lr.BLOCK-1)//lr.BLOCK + 1
        for cut in range(1, count+1):
            self.flash.write_bytes(self.initial)
            p = self.shell('/ipc/slot update /tmp/upload', cut=cut, ok=False)
            self.assertEqual(p.returncode, 77)
            self.assertEqual(self.flash.read_bytes()[:lr.BASE+lr.SLOT], self.initial[:lr.BASE+lr.SLOT])
            self.boot('good 0 47')
        for cmd in ['boot','confirm']:
            self.shell('/ipc/slot update /tmp/upload')
            self.restart()
            if cmd=='confirm':
                self.boot('trial 1 48')
            self.assertEqual(self.shell('/ipc/slot '+cmd, cut=1, ok=False).returncode, 77)
            self.boot('good 0 47')

    def test_reuse_previously_confirmed_slot(self):
        self.boot('good 0 47')
        self.shell('/ipc/slot update /tmp/upload')
        self.boot('trial 1 48')
        self.shell('/ipc/slot confirm')
        self.boot('good 1 48')
        starting = self.flash.read_bytes()
        self.upload.write_bytes(self.package(49))
        last = 19 + (self.upload.stat().st_size - 144 + lr.BLOCK-1)//lr.BLOCK
        for cut in (1, 2, 18, 19, last-1, last):
            self.flash.write_bytes(starting)
            p = self.shell('/ipc/slot update /tmp/upload', cut=cut, ok=False)
            self.assertEqual(p.returncode, 77)
            self.boot('good 1 48')
            after = self.flash.read_bytes()
            self.assertEqual(after[:lr.BASE], starting[:lr.BASE])
            self.assertEqual(after[-lr.SLOT:], starting[-lr.SLOT:])
        self.shell('/ipc/slot update /tmp/upload')
        self.boot('trial 0 49')
        self.boot('good 1 48')

    def test_cardless_ota_and_rollback(self):
        def cold_boot(number):
            # Mount only the SquashFS in the current NOR contents. No installer
            # tree, prebuilt IPC fixture, recovery file or old RAM survives.
            shutil.rmtree(self.ram)
            self.ram.mkdir()
            self.ipc = self.r / f'boot-{number}'
            extract(self.flash, self.ipc)
            (self.r / 'proc/mounts').write_text(
                'tmpfs /tmp tmpfs rw 0 0\n/dev/mtdblock5 /ipc squashfs ro 0 0\n')
            (self.r / 'dev/console').write_text('q\n')
            self.shell('test ! -e /mnt/disc1 && test ! -e /source && test ! -e /dev/mmcblk0p1')

        cold_boot(1)
        self.shell('sh /ipc/setup.sh')
        self.assertEqual((self.ram / 'slot-state').read_text(), 'good 0 47\n')
        stage = self.ram / 'parapet-ota'
        stage.mkdir()
        (stage / 'upload').write_bytes(self.package(48))
        self.shell('sh /ipc/parapet/webd-hook.sh ota-check')
        self.assertEqual(self.flash.read_bytes(), self.initial)
        self.shell('sh /tmp/parapet-ota/ota-stage.sh flash')
        self.assertIn('OTA verified', (self.r / 'dev/console').read_text())
        cold_boot(2)
        self.boot('trial 1 48')
        cold_boot(3)
        self.shell('sh /ipc/setup.sh')
        self.assertEqual((self.ram / 'slot-state').read_text(), 'good 0 47\n')
        self.assertEqual((self.ram / 'application/parapet/VERSION').read_bytes(),
                         (self.tree / 'parapet/VERSION').read_bytes())

    def test_ssh(self):
        self.shell('sh /ipc/setup.sh')
        def ssh(cmd, data=None):
            return self.shell(cmd, data=data).stdout
        blob, version = ota_flash.inspect(self.upload)
        self.assertEqual(version, 'parapet 26.12-SNAPSHOT g48 test 20261212T120000Z')
        self.assertEqual(ota_flash.upload(ssh, blob, True), ['READY'])
        self.assertEqual(self.flash.read_bytes(), self.initial)
        expected = ota_flash.slot_result(ssh, blob)
        self.shell('/ipc/slot update /tmp/upload')
        self.boot('trial 1 48')
        self.shell('/ipc/slot confirm')
        self.assertEqual(lr.sha(self.flash.read_bytes()), lr.sha(expected))

    def test_health_confirmation(self):
        self.boot('good 0 47')
        files = self.files(48)
        # Replace only the devices and application protocols, run the real
        # stable boot script and confirm against the actual slot header.
        files['setup.sh'] = (b'#!/bin/sh\nmkdir /tmp/parapet; echo running >/tmp/parapet/state\nsleep 6\n', 0o755)
        files['parapet/parapet-ota'] = (b'#!/bin/sh\n[ "$1" = health ] && echo ok >> /tmp/probes\n', 0o755)
        self.upload.write_bytes(lr.slot_package(files, self.initial[:lr.BASE], self.key, 48))
        self.shell('/ipc/slot update /tmp/upload')
        self.restart()
        self.shell('sh /ipc/setup.sh; /bin/busybox sleep 6')
        self.assertEqual((self.ram / 'probes').read_text().splitlines(), ['ok']*3)
        self.assertTrue((self.ram / 'slot-confirmed').exists())
        self.assertFalse((self.ram / 'rebooted').exists())
        self.boot('good 1 48')

    def test_unhealthy_trial(self):
        self.boot('good 0 47')
        files = self.files(48)
        files['setup.sh'] = (b'#!/bin/sh\nexit 1\n', 0o755)
        self.upload.write_bytes(lr.slot_package(files, self.initial[:lr.BASE], self.key, 48))
        self.shell('/ipc/slot update /tmp/upload')
        self.restart()
        self.shell('sh /ipc/setup.sh || /bin/busybox sleep 6')
        self.assertTrue((self.ram / 'rebooted').exists())
        self.assertFalse((self.ram / 'slot-confirmed').exists())
        self.boot('good 0 47')

    def test_offline_recovery_rejects_damage(self):
        output = self.r / 'recovery.sqfs'
        recipe = self.r / 'compatible.map'
        blob = (self.dl / 'compatible.map').read_bytes()
        for index in (0, 76, len(blob)-1):
            modified = bytearray(blob)
            modified[index] ^= 1
            recipe.write_bytes(modified)
            with self.assertRaises(ValueError):
                recover_local.recover(STOCK, recipe, self.public, output)
            self.assertFalse(output.exists())
        recipe.write_bytes(blob)
        other_key = self.r / 'wrong.pem'
        other_public = self.r / 'wrong.pub'
        lr.run('openssl', 'genpkey', '-algorithm', 'Ed25519', '-out', other_key)
        lr.run('openssl', 'pkey', '-in', other_key, '-pubout', '-out', other_public)
        with self.assertRaisesRegex(ValueError, 'signature'):
            recover_local.recover(STOCK, recipe, other_public, output)
        # A signed block-offset map must not be accepted even from a trusted signer.
        header = b'GO2KMAP1' + blob[72:176]
        recipe.write_bytes(lr.sign(self.key, header) + header + blob[176:])
        with self.assertRaisesRegex(ValueError, 'invalid layout'):
            recover_local.recover(STOCK, recipe, self.public, output)
        recipe.write_bytes(blob)
        self.assertFalse(output.exists())
        output.write_bytes(b'existing recovery copy')
        with self.assertRaises(FileExistsError):
            recover_local.recover(STOCK, recipe, self.public, output)
        self.assertEqual(output.read_bytes(), b'existing recovery copy')

    def test_selector_excludes_installer(self):
        self.boot('good 0 47')
        for action in ('assemble', 'verify', 'readback'):
            self.shell(f'/ipc/slot {action} map image', ok=False)
        self.assertEqual(self.flash.read_bytes(), self.initial)

    def test_signing_key(self):
        base = self.out / 'base.sqfs'
        self.assertEqual(lr.pinned_base(base, self.public), self.initial[:lr.BASE])
        other = self.r / 'other.pem'
        lr.run('openssl', 'genpkey', '-algorithm', 'Ed25519', '-out', other)
        pub = self.r / 'other.pub'
        lr.run('openssl', 'pkey', '-in', other, '-pubout', '-out', pub)
        with self.assertRaises(subprocess.CalledProcessError):
            lr.pinned_base(base, pub)
        self.boot('good 0 47')
        self.upload.write_bytes(lr.slot_package(self.files(48), self.initial[:lr.BASE], other, 48))
        self.shell('/ipc/slot update /tmp/upload', ok=False)
        self.assertEqual(self.flash.read_bytes(), self.initial)


if __name__ == '__main__':
    unittest.main()
