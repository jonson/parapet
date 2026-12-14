#!/usr/bin/env python3
"""Reconstruct a missing Parapet recovery.sqfs offline after a first-install interruption.

Use the signed map from the same release and an independently trusted Ed25519
public key. Only the owner's original mtd5-appfs.bin is needed from your backup.
Keep the result private. This does not flash a camera or change an existing file.
Requires OpenSSL 3, unsquashfs and mksquashfs.
"""
import argparse
import ctypes
import errno
import hashlib
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

PART = 72 * 65536
BASE = 36 * 65536
# Known factory revisions for the stock restore tool. Assembly verifies each file.
STOCK_SHA256 = {
    '37.1.71': '9751a43a60fc394e533cc78cf7989ef2a2ca9ec840f0df60a535515d55f196cf',
    '37.1.81': '44ee20cb9ef886de333baf06fbc5c18177a40dd0fa4831147184c572a3a6901d',
}
HEADER = struct.Struct('<8sII32s32s32s')
ENTRY = struct.Struct('<64s32sIII')


def check(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).digest()


def read(path, limit):
    check(path.is_file() and not path.is_symlink(), f'expected regular file {path.name}')
    with path.open('rb') as stream:
        data = stream.read(limit + 1)
    check(len(data) <= limit, f'oversized {path.name}')
    return data


def reconstruct(backup, recipe, public_key):
    blob = read(recipe, 64 + HEADER.size + PART)
    header = blob[64:64 + HEADER.size]
    body = blob[64 + HEADER.size:]
    end = 24 * ENTRY.size
    check(len(header) == HEADER.size and len(body) >= end + 96, 'truncated map')
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        (tmp / 'sig').write_bytes(blob[:64])
        (tmp / 'header').write_bytes(header)
        verified = subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', public_key,
                                   '-rawin', '-in', tmp / 'header', '-sigfile', tmp / 'sig'],
                                  capture_output=True)
        check(verified.returncode == 0, 'invalid map signature or public key')
        magic, size, length, donor, target, expected = HEADER.unpack(header)
        check(magic == b'GO2KMAP2' and not any(donor) and BASE < size <= BASE + 18 * 65536, 'invalid layout')
        check(len(body) == length and digest(body) == expected, 'damaged map')
        source = read(backup, PART)
        check(len(source) == PART and source[:4] == b'hsqs', 'expected a complete factory appfs backup')
        # Never re-open the removable source or execute extracted code.
        snapshot = tmp / 'source'
        snapshot.write_bytes(source)
        tree = tmp / 'tree'
        entries = []
        for raw, file_hash, n, offset, count in ENTRY.iter_unpack(body[:end]):
            name = raw.rstrip(b'\0').decode('ascii')
            check(re.fullmatch(r'(bin|modules(/wifi)?|firmware)/[A-Za-z0-9_-][A-Za-z0-9_.-]*', name)
                  and 0 < n <= PART and offset == 0 and 0 < count <= PART, 'invalid factory entry')
            entries.append((name, file_hash, n, count))
        names = [row[0] for row in entries]
        check(names == sorted(set(names)), 'duplicate or unordered factory entries')
        subprocess.run(['unsquashfs', '-strict-errors', '-q', '-n', '-d', tree, snapshot, *names],
                       check=True, stdout=subprocess.DEVNULL)
        image = bytearray(body[end:end + 96])
        for name, file_hash, n, _ in entries:
            path = tree / name
            check(path.resolve() == path, 'unexpected link in factory path')
            local = read(path, n)
            check(len(local) == n and digest(local) == file_hash, f'factory mismatch in {name}')
        # Reproduce the builder's contiguous file data, discarding the new
        # superblock and metadata. Only the signed image may be published.
        count = sum(entry[-1] for entry in entries)
        check(count + len(body) - end == size, 'invalid factory extents')
        packed = tmp / 'packed'
        subprocess.run(['mksquashfs', tree, packed, '-quiet', '-no-progress', '-noappend',
                        '-no-xattrs', '-no-duplicates', '-no-fragments', '-comp', 'xz', '-b', '131072',
                        '-action', 'uncompressed@filesize(-131072)'], check=True)
        with packed.open('rb') as stream:
            stream.seek(96)
            image.extend(stream.read(count))
        image.extend(body[end + 96:])
        check(len(image) == size and digest(image) == target, 'reconstructed image mismatch')
        check(image[:4] == b'hsqs' and image[BASE+64:BASE+72] == b'GO2KAPP1',
              'expected a two-slot first-install map')
        return image


def publish(staged, output):
    """Publish a completed sibling without replacing an existing backup."""
    # FAT32 does not implement hard links. On Linux use RENAME_NOREPLACE,
    # including for names that differ only by case. No check-then-rename.
    rename = getattr(ctypes.CDLL(None, use_errno=True), 'renameat2', None)
    if rename is not None:
        rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
        at_fdcwd, noreplace = -100, 1
        if rename(at_fdcwd, os.fsencode(staged), at_fdcwd, os.fsencode(output), noreplace) == 0:
            return
        code = ctypes.get_errno()
        if code not in (errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP):
            raise OSError(code, os.strerror(code), output)
    # Hosts without renameat2 can still target a private local filesystem.
    os.link(staged, output)
    staged.unlink()


def save_image(image, output):
    parent = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        staged = tempfile.NamedTemporaryFile(dir=output.parent, suffix='.tmp', delete=False)
        path = Path(staged.name)
        try:
            with staged:
                staged.write(image)
                staged.flush()
                os.fsync(staged.fileno())
                staged.seek(0)
                check(staged.read() == image, 'staged recovery read-back failed')
            publish(path, output)
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        os.fsync(parent)
        check(read(output, PART) == image, 'recovery file read-back failed')
    finally:
        os.close(parent)


def recover(backup, recipe, public_key, output):
    image = reconstruct(backup, recipe, public_key)
    save_image(image, output)
    return digest(image).hex()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('backup', type=Path, help='original mtd5-appfs.bin')
    parser.add_argument('recipe', type=Path, help='signed map from the same release')
    parser.add_argument('public_key', type=Path, help='trusted Parapet signing public key')
    parser.add_argument('output', type=Path, help='new path on private storage (including FAT32 on Linux)')
    args = parser.parse_args()
    try:
        print(recover(args.backup, args.recipe, args.public_key, args.output), args.output)
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        parser.error(str(exc))
