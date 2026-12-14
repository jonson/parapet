#!/bin/sh
# Build the static PIE from a verified local Dropbear release archive.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
VERSION=2026.94
ZIG=$(command -v "${ZIG:-zig}")
QEMU_ARM=qemu-arm-static
DISTFILE=${1:?expected absolute archive path}
printf "%s  %s\n" e098034a843699200c8c977a991fff73159735bf795d5f72ef672c41a6b1ae81 "$DISTFILE" | sha256sum -c -
OUTPUT=$ROOT/firmware/out/dropbearmulti
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1784834460
SRC="$WORK/dropbear-$VERSION"
BUILD="$WORK/build"
TOOLS="$WORK/tools"
tar -xjf "$DISTFILE" -C "$WORK"
mkdir -p "$BUILD" "$TOOLS" "$(dirname -- "$OUTPUT")"
cp "$ROOT/firmware/third_party/dropbear/localoptions-pw.h" "$BUILD/localoptions.h"

cat > "$TOOLS/arm-linux-musleabihf-gcc" <<EOF
#!/bin/sh
exec "$ZIG" cc -target arm-linux-musleabihf -mcpu=cortex_a7 "\$@"
EOF
cat > "$TOOLS/arm-linux-musleabihf-ar" <<EOF
#!/bin/sh
exec "$ZIG" ar "\$@"
EOF
cat > "$TOOLS/arm-linux-musleabihf-ranlib" <<EOF
#!/bin/sh
exec "$ZIG" ranlib "\$@"
EOF
chmod 0755 "$TOOLS"/*

cd "$BUILD"
REPRO_FLAGS="-ffile-prefix-map=$WORK=/build/parapet-dropbear -fmacro-prefix-map=$WORK=/build/parapet-dropbear"
PATH="$TOOLS:$PATH" \
CC=arm-linux-musleabihf-gcc \
AR=arm-linux-musleabihf-ar \
RANLIB=arm-linux-musleabihf-ranlib \
CFLAGS="-Os -fPIE -ffunction-sections -fdata-sections $REPRO_FLAGS" \
LDFLAGS='-static-pie -pie -Wl,--gc-sections -Wl,-z,relro,-z,now -Wl,-s' \
"$SRC/configure" \
    --host=arm-linux-musleabihf \
    --enable-static \
    --enable-bundled-libtom \
    --disable-zlib \
    --disable-syslog \
    --disable-lastlog \
    --disable-utmp \
    --disable-utmpx \
    --disable-wtmp \
    --disable-wtmpx \
    --disable-loginfunc \
    --disable-pututline \
    --disable-pututxline

PATH="$TOOLS:$PATH" make -j"${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)}" \
    PROGRAMS='dropbear dropbearkey' \
    MULTI=1 \
    LDFLAGS='-static-pie -pie -Wl,--gc-sections -Wl,-z,relro,-z,now -Wl,-s'

install -m 0755 dropbearmulti "$OUTPUT"

file "$OUTPUT"
readelf -h "$OUTPUT" | grep -E 'Class:|Data:|Type:|Machine:|Flags:'
if readelf -l "$OUTPUT" | grep -q 'Requesting program interpreter'; then
    echo "error: output is dynamically linked" >&2
    exit 1
fi
"$QEMU_ARM" "$OUTPUT" dropbear -V
"$QEMU_ARM" "$OUTPUT" dropbear -Q sig | grep -qx ssh-ed25519
"$QEMU_ARM" "$OUTPUT" dropbear -Q compress | grep -qx none
sha256sum "$OUTPUT"
