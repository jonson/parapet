#!/usr/bin/env python3
"""Inspect the finished filesystem, checksums and metadata before releasing local outputs."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / 'tools/packaging'))
from firmware_version import parse
from make_ota import board_files

image = Path(os.environ['PARAPET_IMAGE'])
stock = Path(os.environ['PARAPET_INPUTS']) / 'mtd5-appfs.bin'
payload = image.read_bytes()
version = str(parse(os.environ['PARAPET_VERSION']))
if struct.unpack_from('<I', payload, 12)[0] != 131072 or struct.unpack_from('<H', payload, 20)[0] != 4:
    sys.exit('Expected 128 KiB blocks and XZ compression')


def inventory(folder):
    paths = set()
    for p in folder.rglob('*'):
        if p.is_symlink() or not (p.is_dir() or p.is_file()):
            sys.exit(f'Unexpected file type: {p}')
        if p.is_file():
            paths.add(p.relative_to(folder))
    return paths


with tempfile.TemporaryDirectory() as tmp:
    original, built = Path(tmp) / 'stock', Path(tmp) / 'built'
    for src, dst, paths in [(stock, original, ['modules', 'firmware', 'bin/wpa_cli',
                                               'bin/wpa_supplicant', 'bin/hostapd']),
                            (image, built, [])]:
        subprocess.run(['unsquashfs', '-strict-errors', '-q', '-n', '-d', dst, src, *paths], check=True)
    for directory in (built, built / 'bin', built / 'parapet'):
        if directory.stat().st_mode & 0o7777 != 0o775:
            sys.exit(f'Unexpected directory permissions: {directory.relative_to(built)}')
    expected = {path: (original / path).read_bytes() for path in inventory(original)}
    folder = Path('parapet')
    for name in 'flash seedrng setupd streamd webd ota trust ntp wd syslog mdns osd replay venc-tap'.split():
        binary = 'parapet-' + name
        expected[folder / binary] = (root / 'firmware/out' / binary).read_bytes()
    expected[folder / 'dropbearmulti'] = (root / 'firmware/out/dropbearmulti').read_bytes()
    for name in ('setup.sh', 'udhcpc.script', 'webd-hook.sh', 'ota-stage.sh'):
        path = Path(name) if name == 'setup.sh' else folder / name
        expected[path] = (root / 'firmware/appfs' / name).read_bytes()
    for name, data in board_files().items():
        expected[folder / name] = data
    expected[folder / 'VERSION'] = (version + '\n').encode()
    manifests = {folder / 'modules.md5', folder / 'files.md5'}
    if inventory(built) != set(expected) | manifests:
        sys.exit('Unexpected appfs inventory')
    for path, data in expected.items():
        if (built / path).read_bytes() != data:
            sys.exit(f'Content mismatch: {path}')
    for cwd, manifest in [('modules', '../parapet/modules.md5'), ('parapet', 'files.md5')]:
        subprocess.run(['md5sum', '-c', manifest], cwd=built / cwd, check=True)
print('IMAGE-TEST OK')
