#!/usr/bin/env python3
"""Build a private two-slot base or package an application for a pinned base."""
import io
import tarfile
import argparse
import gzip
import hashlib
import lzma
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

from make_ota import PART_SIZE
from firmware_version import parse

ROOT = Path(__file__).resolve().parents[2]
BOARD = ROOT / 'boards/defender-go-2k'
FW = ROOT / 'firmware'
SRC = FW / 'reuse'
ZIG = os.environ.get('ZIG', 'zig')
STOCK_SHA = next(line.split()[0] for line in (BOARD / 'inputs.sha256').read_text().splitlines()
                 if line.split()[1] == 'mtd5-appfs.bin')
BLOCK = 65536
BASE = 36 * BLOCK
SLOT = 18 * BLOCK
PAGE = 256
FACTORY = {name: digest for digest, name in
           (line.split() for line in (BOARD / 'factory.sha256').read_text().splitlines())}
APP = '''VERSION board.conf dropbearmulti files.md5 modules.md5 ota-stage.sh
parapet-flash parapet-mdns parapet-ntp parapet-osd parapet-ota parapet-replay
parapet-seedrng parapet-setupd parapet-streamd parapet-syslog parapet-venc-tap
parapet-trust parapet-wd parapet-webd proc-mtd udhcpc.script webd-hook.sh'''.split()
APP_PATHS = ['parapet/' + n for n in APP] + ['setup.sh']


def sha(data):
    return hashlib.sha256(data).digest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def run(*cmd):
    return subprocess.run(cmd, check=True, stdout=subprocess.PIPE).stdout


def sign(key, data):
    with tempfile.NamedTemporaryFile() as src:
        src.write(data)
        src.flush()
        sig = run('openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', key, '-in', src.name)
    require(len(sig) == 64, 'need an Ed25519 key')
    return sig


def compile_helper(key, dest, *, sim=False, trust_only=False, encoder=None):
    # The trust helper uses the base public key, never the fork's signing key.
    flags = ['-pubin'] if trust_only else []
    public = run('openssl', 'pkey', *flags, '-in', key, '-pubout', '-outform', 'DER')
    require(public[:-32].hex() == '302a300506032b6570032100', 'need Ed25519')
    with tempfile.TemporaryDirectory() as tmp:
        obj = Path(tmp) / 'signature.o'
        target = ['-target', 'arm-linux-musleabihf', '-mcpu=cortex_a7']
        run(ZIG, 'build-obj', SRC / 'signature.zig', *target, '-O', 'ReleaseSmall', '-fstrip',
            '-femit-bin=' + str(obj))
        options = ['-DREUSE_SIM'] if sim else []
        if trust_only:
            options.append('-DTRUST_ONLY')
        if encoder:
            headers, archive = encoder
            options.extend(['-DFILE_ASSEMBLY', '-I', headers, '-ffunction-sections', '-Wl,--gc-sections'])
        source = SRC / 'reuse.c'
        run(ZIG, 'cc', *target, '-static', '-Os', '-s', '-Wall', '-Wextra', '-Werror',
            '-DPUBLIC_KEY={' + ','.join(map(str, public[-32:])) + '}',
            *options, source, obj, *([archive] if encoder else []), '-o', dest)


def tar_bytes(files):
    """Deterministic ustar archive: root-owned, fixed mtime, given modes."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w', format=tarfile.USTAR_FORMAT) as t:
        for name, (data, mode) in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), mode, 0
            info.uid = info.gid = 0
            info.uname = info.gname = 'root'
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def application(tree):
    files = {}
    for name in APP_PATHS:
        p = tree / name
        require(p.is_file() and not p.is_symlink(), f'missing build file {name}')
        data = p.read_bytes()
        require(sha(data).hex() not in FACTORY.values(), 'factory file in application')
        files[name] = data, 0o755 if p.stat().st_mode & 0o111 else 0o644
    require(files['parapet/ota-stage.sh'][0] == (FW / 'appfs/ota-stage.sh').read_bytes(),
            'rebuild the application with the slot-aware OTA stage')
    return files


def factory_tree(tree, dst):
    require(len(FACTORY) == 24, 'incomplete inventory')
    for name, digest in FACTORY.items():
        p = tree / name
        require(p.is_file() and not p.is_symlink() and sha(p.read_bytes()).hex() == digest, name)
        (dst / name).parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(p, dst / name)
        (dst / name).chmod(0o640 if name.endswith('ssv6x5x.ko') else 0o750)


def squash(tree, out):
    # All factory data is contiguous, ahead of setup.sh, slot and parapet.
    # Fragment sharing would leak donor bytes in otherwise unrelated blocks.
    for d in [tree, *(p for p in tree.rglob('*') if p.is_dir())]:
        d.chmod(0o755)
    run('mksquashfs', tree, out, '-quiet', '-no-progress', '-noappend', '-all-root',
        '-no-xattrs', '-no-duplicates', '-no-fragments', '-all-time', '0', '-mkfs-time', '0',
        '-comp', 'xz', '-b', '131072', '-action', 'uncompressed@filesize(-131072)')
    return out.read_bytes()


def recipe(tree, image, key):
    """Sign the checked factory file extents and all remaining image bytes."""
    pos = 96
    records = bytearray()
    for name, digest in sorted(FACTORY.items()):
        data = (tree / name).read_bytes()
        require(sha(data).hex() == digest, f'wrong factory file {name}')
        start = pos
        if len(data) < 131072:
            require(image.startswith(data, pos), 'unexpected raw block')
            pos += len(data)
        else:
            for i in range(0, len(data), 131072):
                block = data[i:i+131072]
                if image.startswith(block, pos):
                    pos += len(block)
                else:
                    dec = lzma.LZMADecompressor()
                    require(dec.decompress(image[pos:]) == block and dec.eof, 'unexpected XZ data')
                    pos = len(image) - len(dec.unused_data)
        records += struct.pack('<64s32sIII', name.encode(), bytes.fromhex(digest),
                               len(data), 0, pos - start)
    body = bytes(records) + image[:96] + image[pos:]
    header = struct.pack('<8sII32s32s32s', b'GO2KMAP2', len(image), len(body), bytes(32), sha(image), sha(body))
    return sign(key, header) + header + body


def slot_package(files, base, key, generation, *, unsigned=False):
    require((key is None) == unsigned, 'choose exactly one of signing key or unsigned')
    require(len(base) == BASE and base.startswith(b'hsqs'), 'invalid stable base')
    require(next(iter(files), None) == 'parapet/VERSION', 'VERSION must be first')
    parse(files['parapet/VERSION'][0], generation)
    payload = gzip.compress(tar_bytes(files), compresslevel=9, mtime=0)
    require(len(payload) <= SLOT - 3*PAGE, 'slot overflow')
    magic = b'GO2KUNS1' if unsigned else b'GO2KAPP1'
    header = struct.pack('<8sII32s32s', magic, generation, len(payload), sha(base), sha(payload))
    return (bytes(64) if unsigned else sign(key, header)) + header + payload


def installed_slot(package):
    # Signed header, consumed marker, confirmed marker, compressed application.
    return package[:144].ljust(PAGE, b'\xff') + bytes(2*PAGE) + package[144:]


def pinned_base(path, public):
    """Authenticate the padded base hash using the original signed application."""
    base = path.read_bytes()
    require(len(base) <= BASE and base.startswith(b'hsqs'), 'invalid base')
    base = base.ljust(BASE, b'\xff')
    with (path.parent / 'downloads/application.ota').open('rb') as original:
        header = original.read(144)
    require(len(header) == 144 and header[64:72] == b'GO2KAPP1' and header[80:112] == sha(base),
            'original signed application does not match the saved base')
    with tempfile.TemporaryDirectory() as tmp:
        der = run('openssl', 'pkey', '-pubin', '-in', public, '-pubout', '-outform', 'DER')
        require(der[:-32].hex() == '302a300506032b6570032100', 'expected Ed25519 base public key')
        message = Path(tmp) / 'header'
        signature = Path(tmp) / 'signature'
        message.write_bytes(header[64:])
        signature.write_bytes(header[:64])
        run('openssl', 'pkeyutl', '-verify', '-rawin', '-pubin', '-inkey', public,
            '-in', message, '-sigfile', signature)
    return base


def build(tree, out, key, generation, stock, *, sim=False):
    require(sha(stock.read_bytes()).hex() == STOCK_SHA, 'stock backup mismatch')
    downloads = out / 'downloads'
    downloads.mkdir(parents=True)
    helper = out / 'slot'
    compile_helper(key, helper, sim=sim)
    files = application(tree)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / 'root'
        factory_tree(tree, root)
        (root / 'parapet').symlink_to('/tmp/application/parapet')
        shutil.copyfile(SRC / 'boot.sh', root / 'setup.sh')
        (root / 'setup.sh').chmod(0o755)
        shutil.copyfile(helper, root / 'slot')
        (root / 'slot').chmod(0o755)
        base = squash(root, out / 'base.sqfs')
        require(len(base) <= BASE, 'factory and boot overflow')
        base = base.ljust(BASE, b'\xff')
        package = slot_package(files, base, key, generation)
        (downloads / 'application.ota').write_bytes(package)
        image = base + installed_slot(package)
        (out / 'initial.sqfs').write_bytes(image)
        (downloads / 'compatible.map').write_bytes(recipe(tree, image, key))
        sums = ''.join(f'{sha(p.read_bytes()).hex()}  {p.name}\n' for p in sorted(downloads.iterdir()))
        (downloads / 'SHA256SUMS').write_bytes(sums.encode())
        (downloads / 'SHA256SUMS.sig').write_bytes(sign(key, sums.encode()))
    return image


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('tree', type=Path, help='checked application staging tree')
    ap.add_argument('out', type=Path)
    signing = ap.add_mutually_exclusive_group(required=True)
    signing.add_argument('--key', type=Path)
    signing.add_argument('--unsigned', action='store_true')
    ap.add_argument('--base-public', type=Path, help='independently trusted base Ed25519 public PEM')
    ap.add_argument('--generation', type=int, required=True)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument('--base', type=Path, help='original base.sqfs beside the original downloads directory')
    mode.add_argument('--stock', type=Path, help='supported original mtd5-appfs.bin')
    args = ap.parse_args()
    os.umask(0o077)
    if bool(args.base) != bool(args.base_public) or (args.unsigned and not args.base):
        ap.error('--base requires --base-public. A new base requires --key and --stock')
    if args.key and args.key.resolve().is_relative_to(ROOT):
        ap.error('keep the signing key outside the source tree')
    parse((args.tree / 'parapet/VERSION').read_bytes(), args.generation)
    if args.base:
        data = slot_package(application(args.tree), pinned_base(args.base, args.base_public),
                            args.key, args.generation, unsigned=args.unsigned)
        args.out.mkdir(parents=True)
        (args.out / 'application.ota').write_bytes(data)
    else:
        build(args.tree, args.out, args.key, args.generation, args.stock)


if __name__ == '__main__':
    main()
