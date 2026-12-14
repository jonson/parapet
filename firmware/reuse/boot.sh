#!/bin/sh
# Runs from the immutable SquashFS prefix. Stock init has mounted /tmp in RAM.
set -eu
PATH=/bin:/sbin:/usr/bin:/usr/sbin
echo '127.0.0.1:2399 stream tcp nowait nobody /bin/false false' > /etc/inetd.conf
if [ ! -e /dev/mtd5 ]; then
    dev=$(cat /sys/class/mtd/mtd5/dev)
    mknod /dev/mtd5 c "${dev%:*}" "${dev#*:}"
fi
selection=$(/ipc/slot boot)
echo "$selection" > /tmp/slot-state
case "$selection" in
trial*)
    # Start before extraction. A failed trial has already consumed its one boot.
    (
        sleep 180
        [ -e /tmp/slot-confirmed ] || /sbin/reboot
    ) </dev/null >/dev/null 2>&1 &
    (
        consecutive=0
        while [ "$consecutive" -lt 3 ]; do
            sleep 5
            if grep -qx running /tmp/parapet/state && /ipc/parapet/parapet-ota health; then
                consecutive=$((consecutive+1))
            else
                consecutive=0
            fi
        done
        /ipc/slot confirm && touch /tmp/slot-confirmed
    ) </dev/null >/dev/null 2>&1 &
    ;;
esac
mkdir -m 700 /tmp/application
tar -xzf /tmp/application.tgz -C /tmp/application
rm /tmp/application.tgz
exec /tmp/application/setup.sh
