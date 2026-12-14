#!/bin/sh
# All files are in an exclusively acquired, mode-0700 directory on /tmp.
set -eu
PATH=/bin:/sbin:/usr/bin:/usr/sbin
STAGE=${OTA_STAGE:-/tmp/parapet-ota}
cd "$STAGE"
. ./board.conf
die() { echo "OTA refused: $*" >&2; exit 1; }
md5of() { sum=$(md5sum < "$1") || return 1; echo "${sum%% *}"; }
chain() { md5sum /dev/mtd0 /dev/mtd1 /dev/mtd2 /dev/mtd3 /dev/mtd4; }

case "$1" in
check)
    case " $(cat /proc/cmdline) " in *" root=/dev/mtdblock3 "*) ;; *) die rootfs ;; esac
    case " $(cat /proc/cmdline) " in *" mtdparts=$MTDPARTS "*) ;; *) die mtdparts ;; esac
    [ "$(cat /proc/mtd)" = "$(cat proc-mtd)" ] || die 'partition table'
    [ "$(cat /sys/class/mtd/mtd5/name)" = appfs ] || die 'appfs device'
    awk '$1=="/dev/mtdblock5" && $2=="/ipc" && $3=="squashfs"{ok++} END{exit ok!=1}' /proc/mounts || die 'appfs mount'
    awk '$2=="/tmp" && $3=="tmpfs"{ok++} END{exit ok!=1}' /proc/mounts || die 'staging must be in RAM'
    flags=$(cat /sys/class/mtd/mtd5/flags)
    [ $((flags & 1024)) -ne 0 ] || die 'appfs is read-only'
    for n in 0 1 2 3 4 5; do
        [ -e /dev/mtd$n ] && continue
        dev=$(cat /sys/class/mtd/mtd$n/dev)
        mknod /dev/mtd$n c "${dev%:*}" "${dev#*:}"
    done
    chain > before
    [ "$(md5of /dev/mtd3)" = "$ROOTFS_MD5" ] || die 'rootfs checksum'
    [ "$(md5of /dev/mtd4)" = "$KERNEL_MD5" ] || die 'kernel checksum'
    awk '/^MemAvailable:/ {k=$2} END{exit k<10240}' /proc/meminfo || die 'available RAM below 10 MiB'
    [ -x /ipc/slot ] && [ -s /tmp/slot-active ] || die 'two-slot base required'
    cp /ipc/slot ./slot
    [ "$(md5of ./slot)" = "$(md5of /ipc/slot)" ] || die 'slot helper copy'
    ./slot check upload || die 'invalid slot update'
    ;;
start)
    [ -x ./slot ] && [ -s upload ] && [ -s /tmp/slot-active ] || die 'incomplete slot staging'
    OTA_STAGE="$STAGE" ./parapet-ota detach </dev/null >ota.log 2>&1
    ;;
flash)
    # The response leaves SSH/webd before its socket is closed by teardown.
    sleep 2
    # setup.sh starts the supervisor as a background ash with the setup script
    # in argv. Stop it first so it cannot respawn a daemon or schedule a reboot.
    for f in /proc/[0-9]*/cmdline; do
        if grep -Eq '/(ipc|tmp/application)/setup[.]sh' "$f" 2>/dev/null; then
            p=${f%/cmdline}; kill -9 "${p##*/}" 2>/dev/null || :
        fi
    done
    # Stop media consumers (OSD layers + H.264 encoder) cleanly BEFORE stopping
    # parapet-replay, so isp.ko/enc.ko teardown runs while VPU/VMM buffers are
    # still live (avoids DMA/teardown races during OTA with OSD or active RTSP).
    for name in parapet-osd parapet-streamd; do
        killall "$name" 2>/dev/null || :
    done
    w=0
    while [ "$w" -lt 4 ]; do
        if ! killall -0 parapet-osd 2>/dev/null &&
           ! killall -0 parapet-streamd 2>/dev/null; then
            break
        fi
        w=$((w + 1))
        sleep 1
    done
    for name in parapet-webd parapet-replay parapet-syslog parapet-mdns parapet-ntp dropbear dropbearmulti udhcpc wpa_supplicant wpa_cli; do
        killall "$name" 2>/dev/null || :
    done
    # Stop any LED blink helper; parapet-wd runs from RAM (/tmp/parapet) and keeps feeding /dev/watchdog during flash.
    lp=$(cat /tmp/parapet/led-pattern.pid 2>/dev/null) && [ -n "$lp" ] && kill "$lp" 2>/dev/null || :
    wdp=$(cat /tmp/parapet/wd.pid 2>/dev/null || :)
    i=0
    until umount /ipc; do
        i=$((i + 1))
        if [ "$i" -eq 3 ] || [ "$i" -eq 6 ]; then
            # Escalate to SIGKILL for any remaining process holding /ipc (never init, self, or RAM watchdog).
            for p in /proc/[0-9]*; do
                [ -d "$p" ] || continue
                pid=${p##*/}
                case "$pid" in 1|$$|"$wdp") continue ;; esac
                if grep -q '/ipc' "$p/maps" 2>/dev/null || ls -l "$p/exe" "$p/cwd" "$p/fd"/* 2>/dev/null | grep -q '/ipc'; then
                    kill -9 "$pid" 2>/dev/null || :
                fi
            done
        fi
        [ "$i" -lt 10 ] || break
        sleep 1
    done
    if [ "$i" -lt 10 ] && awk '$1=="/dev/mtdblock5" || $2=="/ipc"{bad++} END{exit bad!=0}' /proc/mounts; then
        if [ "$(./slot update upload)" = STAGED ] &&
            chain > after && [ "$(cat after)" = "$(cat before)" ]; then
            echo 'OTA verified' > /dev/console
        else
            echo 'OTA write or read-back failed' > /dev/console
        fi
    else
        holders=""
        for p in /proc/[0-9]*; do
            [ -d "$p" ] || continue
            pid=${p##*/}
            if grep -q '/ipc' "$p/maps" 2>/dev/null || ls -l "$p/exe" "$p/cwd" "$p/fd"/* 2>/dev/null | grep -q '/ipc'; then
                comm=$(cat "$p/comm" 2>/dev/null || :)
                holders="$holders $pid($comm)"
            fi
        done
        echo "OTA aborted: /ipc busy${holders:+:$holders}" > /dev/console
    fi
    /sbin/reboot
    ;;
*) die 'unknown action' ;;
esac
