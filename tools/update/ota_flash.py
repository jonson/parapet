#!/usr/bin/env python3
"""Check or install a two-slot application update over authenticated SSH."""
import argparse
import gzip
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import time
import zlib

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'packaging'))
from firmware_version import MAX_SIZE, parse
from make_ota import PART_SIZE, board_files

FW = Path(__file__).resolve().parents[2] / 'firmware'
STAGE = '/tmp/parapet-ota'
# Record profile content without disclosing it. seedrng replaces random-seed on every boot.
SNAPSHOT = """
set -eu
cat /proc/sys/kernel/random/boot_id
cat /ipc/parapet/VERSION
md5sum /dev/mtd0 /dev/mtd1 /dev/mtd2 /dev/mtd3 /dev/mtd4 /dev/mtd5
cd /rom/parapet
for f in * .[!.]*; do
    [ -f "$f" ] || continue
    [ "$f" = random-seed ] || md5sum "$f"
done
"""


def inspect(path):
    from local_reuse import SLOT, PAGE, sha
    if not 144 < path.stat().st_size <= SLOT - 3 * PAGE + 144:
        raise ValueError('invalid OTA length')
    blob = path.read_bytes()
    if blob[64:72] not in (b'GO2KAPP1', b'GO2KUNS1'):
        raise ValueError('expected a slot application')
    if (blob[64:72] == b'GO2KUNS1') != (blob[:64] == bytes(64)):
        raise ValueError('inconsistent slot signature and package type')
    if (int.from_bytes(blob[76:80], 'little') != len(blob)-144
            or sha(blob[144:]) != blob[112:144]):
        raise ValueError('invalid slot payload')
    # The pinned ARM verifier authenticates the signed header on the device.
    # VERSION is the first regular file so no extraction is needed here.
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(blob[144:])) as archive:
            entry = tarfile.TarInfo.frombuf(archive.read(512), 'ascii', 'strict')
            if entry.name != 'parapet/VERSION' or entry.type != tarfile.REGTYPE or not 0 < entry.size <= MAX_SIZE:
                raise ValueError('invalid slot version')
            data = archive.read(entry.size)
            if len(data) != entry.size:
                raise ValueError('truncated VERSION')
    except (tarfile.HeaderError, OSError, EOFError, zlib.error) as exc:
        raise ValueError('invalid slot archive') from exc
    generation = int.from_bytes(blob[72:76], 'little')
    version = str(parse(data, generation))
    return blob, version


def slot_result(ssh, blob):
    from local_reuse import BASE, SLOT, installed_slot, sha
    state = ssh('cat /tmp/slot-state').decode().split()
    current = ssh('cat /dev/mtd5')
    if (len(state) != 3 or state[1] not in ('0', '1') or len(current) != PART_SIZE
            or sha(current[:BASE]) != blob[80:112]):
        raise ValueError('unexpected application layout')
    start = BASE + (1-int(state[1])) * SLOT
    return current[:start] + installed_slot(blob).ljust(SLOT, b'\xff') + current[start+SLOT:]


def upload(ssh, blob, check):
    files = {'upload': blob, 'parapet-ota': (FW / 'out/parapet-ota').read_bytes(),
             'ota-stage.sh': (FW / 'appfs/ota-stage.sh').read_bytes(), **board_files()}
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for name, data in files.items():
            member = tarfile.TarInfo(name)
            member.size, member.mode = len(data), 0o700
            archive.addfile(member, io.BytesIO(data))
    sums = ''.join(f'{hashlib.md5(data).hexdigest()}  {name}\n' for name, data in files.items())
    script = f"""set -eu
umask 077
mkdir {STAGE} || {{ echo 'OTA staging directory already in use' >&2; exit 1; }}
cd {STAGE}
trap 'rm -rf {STAGE}' EXIT
trap 'exit 1' HUP TERM
tar xf -
[ "$(md5sum {' '.join(files)})" = "{sums.rstrip()}" ]
result=$(sh ota-stage.sh check)
echo "$result"
"""
    if not check:
        script += f"""
if [ "$result" = READY ]; then
    {SNAPSHOT}
    cd {STAGE}
    trap - EXIT HUP TERM
    sh ota-stage.sh start || {{ rm -rf {STAGE}; exit 1; }}
fi
"""
    return ssh(script, stream.getvalue()).decode().splitlines()


def verify(ssh, before, version, target, deadline):
    while time.monotonic() < deadline:
        try:
            if ssh('test -f /tmp/slot-confirmed && echo yes || echo no').strip() != b'yes':
                time.sleep(2)
                continue
            after = ssh(SNAPSHOT).decode().splitlines()
        except (subprocess.SubprocessError, OSError):
            time.sleep(2)
            continue
        if after and after[0] != before[0]:
            if (len(after) < 8 or after[1] != version or after[2:7] != before[2:7] or
                    after[7].split()[:1] != [target] or after[8:] != before[8:]):
                raise ValueError('post-reboot version, partition or profile mismatch')
            return
        time.sleep(2)
    raise TimeoutError('camera did not return with a new boot ID')


def health(ssh):
    helper = (FW / 'out/parapet-ota').read_bytes()
    script = """set -eu
umask 077
dir=/tmp/ota-health-$$
mkdir "$dir"
trap 'rm -rf "$dir"' EXIT
cat > "$dir/check"
sum=$(md5sum < "$dir/check")
[ "${sum%% *}" = "@CHECKSUM@" ]
chmod 700 "$dir/check"
i=0
until "$dir/check" health; do
    i=$((i + 1)); [ "$i" -lt 30 ] || exit 1; sleep 2
done
""".replace('@CHECKSUM@', hashlib.md5(helper).hexdigest())
    ssh(script, helper)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('camera', help='SSH host or configured host alias')
    ap.add_argument('image', type=Path)
    ap.add_argument('--dry-run', '--check', action='store_true')
    ap.add_argument('-F', '--config', type=Path, help='OpenSSH config')
    args = ap.parse_args()
    blob, version = inspect(args.image)
    with tempfile.TemporaryDirectory() as tmp:
        base = ['ssh', '-T', '-l', 'root', '-o', 'ConnectTimeout=6',
                '-o', 'ServerAliveInterval=5', '-o', 'ServerAliveCountMax=2',
                '-o', 'ControlMaster=auto', '-o', 'ControlPersist=15', '-S', tmp + '/ssh']
        if args.config:
            base += ['-F', str(args.config)]

        def ssh(cmd, data=None):
            return subprocess.run([*base, '--', args.camera, 'PATH=/bin:/sbin:/usr/bin:/usr/sbin\n' + cmd],
                                  input=data, stdout=subprocess.PIPE, check=True, timeout=150,
                                  env=dict(os.environ, SHELL='/bin/sh')).stdout

        kind = 'UNSIGNED (requires Allow unsigned firmware)' if blob[64:72] == b'GO2KUNS1' else 'signed'
        print(f'{version} • {kind} • base SHA-256 {blob[80:112].hex()}', file=sys.stderr, flush=True)
        if not args.dry_run:
            target = hashlib.md5(slot_result(ssh, blob)).hexdigest()
        result = upload(ssh, blob, args.dry_run)
        if result == ['ALREADY'] or (args.dry_run and result == ['READY']):
            print(result[0], version)
            return
        if result[:1] != ['READY'] or len(result) < 9:
            raise ValueError('missing pre-flash snapshot')
        print('Image verified. Waiting for restart.', flush=True)
        verify(ssh, result[1:], version, target, time.monotonic() + 240)
        health(ssh)
        print(f'Verified {version}, mtd5 {target}, boot chain, profile, dashboard and RTSP.')


if __name__ == '__main__':
    main()
