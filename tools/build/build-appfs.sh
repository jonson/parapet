#!/bin/sh
# Offline build of the current application partition. No device access.
set -eu
umask 022
unset PYTHONOPTIMIZE
export PYTHONDONTWRITEBYTECODE=1
: "${PARAPET_INPUTS:?set PARAPET_INPUTS to a directory containing the files in boards/defender-go-2k/inputs.sha256}"
inputs=$(CDPATH= cd -- "$PARAPET_INPUTS" && pwd -P)
cd "$(dirname "$0")/../.."
root=$(pwd -P)
case "$inputs/" in "$root/"*) echo "Keep PARAPET_INPUTS outside the source tree" >&2; exit 1 ;; esac
: "${VER:?set VER to the calendar release name}"
: "${GENERATION:?set GENERATION to a positive slot generation}"
: "${BUILD_ID:?set BUILD_ID to the source revision}"
version=$(python3 tools/packaging/firmware_version.py "$VER" "$GENERATION" "$BUILD_ID")
case ${PARAPET_UNSIGNED:-0} in
    0) : "${PARAPET_SIGNING_KEY:?set PARAPET_SIGNING_KEY to an external Ed25519 PEM key}"
       key=$(realpath -e "$PARAPET_SIGNING_KEY")
       case "$key" in "$root/"*) echo "Keep the signing key outside the source tree" >&2; exit 1 ;; esac
       openssl pkey -in "$key" -pubout -outform DER | python3 -c '
import sys
key = sys.stdin.buffer.read()
if len(key) != 44 or key[:12].hex() != "302a300506032b6570032100":
    sys.exit("Expected an Ed25519 signing key")'
       set -- --key "$key" ;;
    1) [ -z "${PARAPET_SIGNING_KEY:-}" ] && [ -n "${PARAPET_BASE:-}" ] || {
           echo "Unsigned updates require an existing base and no signing key" >&2; exit 1;
       }
       set -- --unsigned
       PARAPET_APP_ONLY=1 ;;
    *) echo "Invalid PARAPET_UNSIGNED" >&2; exit 1 ;;
esac
if [ -n "${PARAPET_BASE:-}" ]; then
    : "${PARAPET_BASE_PUBLIC:?supply the independently trusted release public key}"
    set -- "$@" --base "$PARAPET_BASE" --base-public "$PARAPET_BASE_PUBLIC"
fi
board=$root/boards/defender-go-2k
out=$root/firmware/out
mkdir -p "$out"
# Compilers and integration tests also share paths under firmware/out.
exec 9>"$out/build.lock"
flock -n 9 || { echo "Another application build is running" >&2; exit 1; }
dest=$out/$VER-g$GENERATION
[ ! -e "$dest" ] || { echo "Output already exists: $dest" >&2; exit 1; }
work=$(mktemp -d "$out/build.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
# Snapshot only pinned files. Never add an untrusted input directory to the compiler search path.
mkdir "$work/inputs"
if [ "${PARAPET_APP_ONLY:-0}" = 1 ]; then
    # A fork needs only the installed factory files and upstream Dropbear.
    # Authenticate the snapshot before handing any of it to unsquashfs.
    : "${PARAPET_BASE:?application-only builds need an installed base}"
    cp "$inputs/dropbear-2026.94.tar.bz2" "$work/inputs/"
    stock=$work/base.sqfs
    PYTHONPATH=tools/packaging python3 - "$PARAPET_BASE" "$PARAPET_BASE_PUBLIC" "$stock" <<'PYBASE'
from pathlib import Path
import sys
from local_reuse import pinned_base
Path(sys.argv[3]).write_bytes(pinned_base(Path(sys.argv[1]), Path(sys.argv[2])))
PYBASE
else
    while read -r digest name; do
        [ -f "$inputs/$name" ] || { echo "Missing input: $name" >&2; exit 1; }
        cp "$inputs/$name" "$work/inputs/$name"
    done < "$board/inputs.sha256"
    export PARAPET_INPUTS="$work/inputs"
    (cd "$PARAPET_INPUTS" && sha256sum -c "$board/inputs.sha256")
    stock=$PARAPET_INPUTS/mtd5-appfs.bin
    printf '%s  %s\n' feb27ac3c13431af922b199036424dd9 "$stock" | md5sum -c -
    export PARAPET_ROOTFS="$work/rootfs"
    unsquashfs -q -n -d "$PARAPET_ROOTFS" "$PARAPET_INPUTS/mtd3-rootfs.bin" bin sbin lib
    QEMU_LD_PREFIX="$PARAPET_ROOTFS" "$PARAPET_ROOTFS/bin/busybox" true || {
        echo "Enable ARM binfmt support for stock userspace tests" >&2; exit 1;
    }
fi
export PARAPET_INPUTS="$work/inputs"
sh tools/build/build-media.sh
sh tools/build/build-tools.sh host &
native=$!
sh tools/build/build-tools.sh image &
cross=$!
failed=0
wait "$native" || failed=1
wait "$cross" || failed=1
[ "$failed" -eq 0 ] || exit 1
sh tools/build/build-dropbear.sh "$PARAPET_INPUTS/dropbear-2026.94.tar.bz2"
if [ "${PARAPET_APP_ONLY:-0}" != 1 ]; then
    python3 tests/integration/test_setup_flow.py &
    setup=$!
    python3 tests/integration/test_webd_hook.py &
    hook=$!
    wait "$setup" || failed=1
    wait "$hook" || failed=1
    [ "$failed" -eq 0 ] || exit 1
fi

if [ -n "${PARAPET_BASE:-}" ]; then
    public=$PARAPET_BASE_PUBLIC
else
    public=$work/base.pub
    openssl pkey -in "$key" -pubout -out "$public"
fi
PYTHONPATH=tools/packaging python3 - "$public" "$out/parapet-trust" <<'PYTRUST'
import sys
from local_reuse import compile_helper
compile_helper(sys.argv[1], sys.argv[2], trust_only=True)
PYTRUST

tree=$work/appfs
d=$tree/parapet
unsquashfs -q -n -d "$tree" "$stock" modules firmware bin/wpa_supplicant bin/wpa_cli bin/hostapd
mkdir "$d"
# Match the v44 application directories. The stock root and bin restrict traversal.
chmod 0775 "$tree" "$tree/bin" "$d"
for binary in replay venc-tap flash seedrng setupd streamd webd ota trust ntp wd syslog mdns osd; do
    install -m 0755 "$out/parapet-$binary" "$d/"
done
install -m 0755 "$out/dropbearmulti" firmware/appfs/udhcpc.script firmware/appfs/webd-hook.sh firmware/appfs/ota-stage.sh "$d/"
install -m 0755 firmware/appfs/setup.sh "$tree/"
python3 tools/packaging/make_ota.py --board-dir "$d"
(cd "$tree/modules" && md5sum vmm.ko xbus_rpc.ko rtthread_arc.bin media_process.ko isp.ko enc.ko jpeg.ko bgm.ko nna.ko) > "$d/modules.md5"
grep -qx '408d7417198b90dabe103b72054062d3  vmm\.ko' "$d/modules.md5"
printf '%s\n' "$version" > "$d/VERSION"
(cd "$d" && md5sum parapet-* dropbearmulti ../bin/hostapd webd-hook.sh ota-stage.sh board.conf proc-mtd udhcpc.script ../setup.sh) > "$d/files.md5"
if [ "${PARAPET_APP_ONLY:-0}" != 1 ]; then
    export PARAPET_IMAGE="$work/appfs-$VER.sqfs"
    mksquashfs "$tree" "$PARAPET_IMAGE" -comp xz -b 131072 -all-root -noappend -no-progress -quiet -mkfs-time 0 -all-time 0
    size=$(stat -c %s "$PARAPET_IMAGE")
    [ "$size" -le 4718592 ] || { echo "Image exceeds 4608 KiB" >&2; exit 1; }
    python3 tests/integration/test_ota.py -v
    PARAPET_VERSION="$version" python3 tests/integration/check_image.py
    python3 tests/integration/test_local_reuse.py -v
fi
if [ -z "${PARAPET_BASE:-}" ]; then
    set -- "$@" --stock "$stock"
fi
python3 tools/packaging/local_reuse.py "$tree" "$work/release" --generation "$GENERATION" "$@"
cp "$d/VERSION" "$work/release/VERSION"
mv -T "$work/release" "$dest"
cat "$d/VERSION"
echo "Built outputs in $dest (unsigned=${PARAPET_UNSIGNED:-0})"
