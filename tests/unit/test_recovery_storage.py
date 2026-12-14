"""Run on private host storage or with TMPDIR set to a disposable FAT32 volume."""
import errno
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools/update"))
import recover_local as recovery


class RecoveryStorage(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / 'recovery.sqfs'

    def test_publish_without_hard_links(self):
        with patch('os.link', side_effect=AssertionError('requires hard links')):
            recovery.save_image(b'image', self.out)
        self.assertEqual(self.out.read_bytes(), b'image')
        self.assertEqual(list(self.root.iterdir()), [self.out])

    def test_newer_copy_wins(self):
        publish = recovery.publish

        def race(staged, output):
            output.write_bytes(b'other copy')
            publish(staged, output)

        with patch.object(recovery, 'publish', race), self.assertRaises(FileExistsError):
            recovery.save_image(b'image', self.out)
        self.assertEqual(self.out.read_bytes(), b'other copy')
        self.assertEqual(list(self.root.iterdir()), [self.out])

    def test_failed_sync(self):
        for failure in (OSError(errno.ENOSPC, 'full'), OSError(errno.EIO, 'removed'), KeyboardInterrupt()):
            with self.subTest(failure=failure), patch('os.fsync', side_effect=failure):
                with self.assertRaises(type(failure)):
                    recovery.save_image(b'image', self.out)
                self.assertFalse(list(self.root.iterdir()))

    def test_no_rename_support(self):
        # Exercise the fallback on a host with hard links. If neither operation
        # exists, refuse to publish and keep the original file intact.
        self.out.write_bytes(b'original')
        with patch.object(recovery.ctypes, 'CDLL', return_value=object()), self.assertRaises(OSError):
            recovery.save_image(b'changed', self.out)
        self.assertEqual(self.out.read_bytes(), b'original')
        self.assertEqual(list(self.root.iterdir()), [self.out])

    def test_bad_final_read(self):
        with patch.object(recovery, 'read', return_value=b'bad'), self.assertRaisesRegex(ValueError, 'read-back'):
            recovery.save_image(b'image', self.out)
        self.assertEqual(self.out.read_bytes(), b'image')


if __name__ == '__main__':
    unittest.main()
