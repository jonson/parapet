#!/bin/sh
# Native and ARM regression suites. Never use a cached test result.
set -eu
cd "$(dirname "$0")/../.."
export PYTHONDONTWRITEBYTECODE=1
unset PYTHONOPTIMIZE WRAP
ZIG=${ZIG:-zig}
export ZIG
[ "$("$ZIG" version)" = 0.15.2 ] || { echo "Zig 0.15.2 required" >&2; exit 1; }
unit=tests/unit
src=firmware/services
common=firmware/common
out=firmware/out
case ${1:-} in
    host) dest=$out/native; runner=; arm=; headers=tests/fixtures ;;
    arm) dest=$out/arm-test; runner=qemu-arm-static; arm=--arm; headers=tests/fixtures ;;
    image) dest=$out; runner=qemu-arm-static; arm=--arm; headers=boards/defender-go-2k/media ;;
    *) echo "usage: $0 host|arm" >&2; exit 2 ;;
esac
mkdir -p "$dest"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
compile() {
    if [ -n "$arm" ]; then
        "$ZIG" cc -target arm-linux-musleabihf -mcpu=cortex_a7 -O2 -static -s -Wall -Wextra -Werror -I"$common" "$@"
    else
        cc -std=c11 -O1 -Wall -Wextra -Werror -I"$common" "$@"
    fi
}
run_test() {
    marker=$1; shift
    echo "Running $marker ($dest)"
    if "$@" > "$tmp/$marker.log" 2>&1 && tail -1 "$tmp/$marker.log" | grep -Fx "$marker OK"; then
        return 0
    fi
    cat "$tmp/$marker.log" >&2
    return 1
}
if [ -z "$arm" ]; then
    python3 "$unit/test_package.py"
    python3 "$unit/test_recovery_storage.py"
    for name in flash seedrng ae; do
        compile -Ifirmware/media/replay -o "$tmp/$name" "$unit/test_$name.c" -lm
        "$tmp/$name"
    done
    run_test SETUPD-TEST sh "$unit/test_setupd.sh"
else
    for name in flash ota setupd; do
        compile -o "$dest/parapet-$name" "$src/parapet-$name.c"
    done
    for name in form import; do
        run_test "SETUPD-$(echo "$name" | tr a-z A-Z)-TEST" python3 "$unit/test_setupd_$name.py" "$runner" "$dest/parapet-setupd"
    done
    # The jitterentropy timing loops require -O0.
    jent=firmware/third_party/jitterentropy
    for c in "$jent"/src/*.c; do
        "$ZIG" cc -target arm-linux-musleabihf -mcpu=cortex_a7 -O0 -I"$jent" -I"$jent/src" -c -o "$tmp/$(basename "$c").o" "$c"
    done
    # Link separately so Zig includes the runtime for the unoptimized objects.
    "$ZIG" cc -target arm-linux-musleabihf -mcpu=cortex_a7 -O2 -Wall -Wextra -Werror -I"$common" \
        -c -o "$tmp/seedrng.o" "$src/parapet-seedrng.c"
    "$ZIG" cc -target arm-linux-musleabihf -mcpu=cortex_a7 -static -s \
        -o "$dest/parapet-seedrng" "$tmp"/*.o -lpthread
    "$runner" "$dest/parapet-seedrng" jitter-test > "$tmp/jitter"
    grep 'jitter-test ok' "$tmp/jitter"
fi
for name in ntp wd syslog mdns osd streamd webd; do
    bin=$dest/parapet-$name
    test_name=$name
    case $name in
        webd) sh tools/build/build-webd.sh $arm "$bin" ;;
        streamd) compile -I"$headers" -o "$bin" "$src/parapet-$name.c" ;;
        *) compile -o "$bin" "$src/parapet-$name.c" ;;
    esac
    if [ "$name" = wd ]; then test_name=watchdog; fi
    run_test "$(echo "$test_name" | tr a-z A-Z)-TEST" python3 "$unit/test_$test_name.py" $runner "$bin"
done
export WRAP=$runner
run_test LIVE-TEST python3 "$unit/test_live.py" "$dest/parapet-streamd" "$dest/parapet-webd"
