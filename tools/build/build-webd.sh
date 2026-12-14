#!/bin/sh
# Build parapet-webd (Zig 0.15 + c_bridge.c + embedded branding/ assets).
#   tools/build/build-webd.sh [--arm] OUTBIN
set -eu
REPO=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
HERE=$REPO/firmware/services
ZIG=${ZIG:-zig}
OPT=${WEBD_OPT:-ReleaseSafe}
ARM=0
if [ "${1:-}" = "--arm" ]; then
    ARM=1
    shift
fi
OUT=${1:?usage: build-webd.sh [--arm] OUTBIN}
if [ "$ARM" = 1 ]; then
    exec "$ZIG" build-exe -target arm-linux-musleabihf -mcpu=cortex_a7 -O "$OPT" -fstrip -lc \
        -cflags -std=gnu11 -Wall -Wextra -Werror -- "$HERE/webd/c_bridge.c" \
        --dep tokens.css --dep logo.svg --dep favicon.svg \
        -Mroot="$HERE/webd/main.zig" \
        -Mtokens.css="$REPO/branding/tokens.css" \
        -Mlogo.svg="$REPO/branding/logo.svg" \
        -Mfavicon.svg="$REPO/branding/favicon.svg" \
        -femit-bin="$OUT"
else
    exec "$ZIG" build-exe -O "$OPT" -lc -lcrypt \
        -cflags -std=gnu11 -Wall -Wextra -Werror -- "$HERE/webd/c_bridge.c" \
        --dep tokens.css --dep logo.svg --dep favicon.svg \
        -Mroot="$HERE/webd/main.zig" \
        -Mtokens.css="$REPO/branding/tokens.css" \
        -Mlogo.svg="$REPO/branding/logo.svg" \
        -Mfavicon.svg="$REPO/branding/favicon.svg" \
        -femit-bin="$OUT"
fi
