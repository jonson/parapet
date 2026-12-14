#!/usr/bin/env python3
"""Verify the OTA envelope without a camera or a stock image."""
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools/update'))
from ota_flash import inspect
import local_reuse as lr
from firmware_version import build, parse


class Package(unittest.TestCase):
    def test_rejects_whole_partition(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'test.ota'
            path.write_bytes(b'PARAPET-OTA-1\n'.ljust(1024) + b'hsqs')
            with self.assertRaisesRegex(ValueError, 'slot application'):
                inspect(path)
        with self.assertRaises(ValueError):
            parse('parapet v47 test 20260101T000000Z')

    def test_signed_application(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key, public = root / 'test.pem', root / 'test.pub'
            lr.run('openssl', 'genpkey', '-algorithm', 'Ed25519', '-out', key)
            lr.run('openssl', 'pkey', '-in', key, '-pubout', '-out', public)
            base = b'hsqs'.ljust(lr.BASE, b'\xff')
            version = 'parapet 26.12-SNAPSHOT g47 test 20260101T000000Z'
            files = {'parapet/VERSION': ((version + '\n').encode(), 0o644)}
            blob = lr.slot_package(files, base, key, 47)
            path = root / 'application.ota'
            path.write_bytes(blob)
            self.assertEqual(inspect(path), (blob, version))
            self.assertEqual(blob[80:112], hashlib.sha256(base).digest())
            (root / 'sig').write_bytes(blob[:64])
            (root / 'header').write_bytes(blob[64:144])
            lr.run('openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', public,
                   '-rawin', '-in', root / 'header', '-sigfile', root / 'sig')
            for bad in (blob[:-1], blob + b'x', blob[:-1] + bytes([blob[-1] ^ 1]),
                        blob[:72] + (48).to_bytes(4, 'little') + blob[76:]):
                path.write_bytes(bad)
                with self.assertRaises(ValueError):
                    inspect(path)
            for generation in (0, 48, 1 << 32):
                with self.assertRaises(ValueError):
                    lr.slot_package(files, base, key, generation)

    def test_calendar(self):
        releases = ['26.12-SNAPSHOT', '26.12-SNAPSHOT', '26.12.0-rc1', '26.12.0-rc2',
                    '26.12.0', '26.12.1', '27.03.0']
        names = set()
        for generation, name in enumerate(releases, 57):
            version = build(name, generation, 'abc123')
            self.assertEqual(parse(str(version) + '\n', generation), version)
            names.add(version.directory)
        self.assertEqual(len(names), len(releases))
        for name in ['v56', 'v26.12.1', '26.00.0', '26.13.0', '26.1.0', '2026.12.1', '26.12',
                     '26.12.00', '26.12.0-rc0', '26.12.0-rc01', '26.12.0-SNAPSHOT', '../26.12.0',
                     '26.12.0\n', '26.12.' + '9'*110]:
            with self.assertRaises(ValueError, msg=name):
                build(name, 57, 'abc')
        for gen, rev in [('01', 'a'), (0, 'a'), (-1, 'a'), (2**32, 'a'), (1, 'x'*41), (1, 'a b')]:
            with self.assertRaises(ValueError):
                build('26.12.0', gen, rev)
        self.assertEqual(build('27.01.0', 0xffffffff, 'a'*40).generation, 0xffffffff)
        with self.assertRaises(ValueError):
            parse('parapet 26.12.1 g60 abc 20270101T000000Z', 59)


if __name__ == '__main__':
    unittest.main()
