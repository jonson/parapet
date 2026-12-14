#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
board=boards/defender-go-2k
(cd "$board/media" && sha256sum -c ../media.sha256)
mkdir -p firmware/out
for component in replay venc-tap; do
    "${ZIG:-zig}" cc -target arm-linux-musleabihf -mcpu=cortex_a7 -O2 -static -s -Wall -Wextra \
        -I"$board/media" -o "firmware/out/parapet-$component" "firmware/media/$component/parapet-$component.c"
done
