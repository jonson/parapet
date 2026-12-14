#!/bin/sh
# The two-slot boot script starts this application from RAM.
#   0. close the stock rootfs' root telnet/ftp (inetd), 1. offer a 3 s console escape (q: no camera stack;
#      a: setup-hotspot test; s: setup mode even with a saved profile),
#   2. load the stock media drivers in stock order, 3. setup mode if there is no complete profile, then
#      Wi-Fi + DHCP (leased IPv4 address, subnet mask, default routers and DNS servers) + key-only SSH from /rom/parapet,
#   4. run our camera stack (parapet-replay -> encoder -> parapet-streamd: RTSP) under a supervisor.
# Settings and secrets live in /rom/parapet/ (jffs2; written at provisioning or by setup mode); nothing here is
# device-secret.
# Returns at once (the stack runs in the background) so the stock init finishes and the console shell comes up.
PATH=/bin:/sbin:/usr/bin:/usr/sbin
D=/ipc/parapet
R=/rom/parapet
RUN=/tmp/parapet
M=/ipc/modules
mkdir -p $RUN
LOG=$RUN/boot.log
say() { read -r up _ < /proc/uptime; echo "$up $*" >> $LOG; echo "parapet: $*" > /dev/console; }

# a factory reset cut short (webd-hook.sh factory-reset: $R -> $R.reset, then an empty $R with the RNG seed).
if [ -d $R.reset ]; then
    mkdir -p $R && chmod 700 $R
    [ -f $R.reset/random-seed ] && [ ! -f $R/random-seed ] && mv $R.reset/random-seed $R/
    rm -rf $R.reset; sync; say "factory reset finished after an interruption"
fi

# A profile commit (setup mode) is $R.new (+ .complete) -> $R.old, $R.new -> $R. Finish or drop one cut short by
# power loss, before anything reads $R.
if [ ! -d $R ] && [ -f $R.new/.complete ]; then
    mv $R.new $R && rm -f $R/.complete && say "profile commit completed after an interruption"
elif [ ! -d $R ] && [ -d $R.old ]; then
    mv $R.old $R && say "profile commit rolled back after an interruption"
fi
[ -d $R ] && rm -rf $R.new $R.old

# 0. stock rootfs runs inetd from inittab (respawn) AFTER this sysinit script; /etc is its RAM copy here.
#    Leave inetd one harmless loopback-only service instead of root telnetd :23 and ftpd :21.
echo '127.0.0.1:2399 stream tcp nowait nobody /bin/false false' > /etc/inetd.conf
killall -HUP inetd 2>/dev/null
say "v0 $(cat $D/VERSION 2>/dev/null)"

# 0b. kernel RNG: 4.9 has no hardware RNG and getrandom() (Dropbear) blocks until crng init, minutes on a quiet
#     boot. Credit the seed stored on /rom (replaced at once, never credited twice). v9: without one (first boot,
#     wiped profile) CPU timing jitter is credited instead (~6 s; live measurements waited 6.5 min for the SSH key).
#     If neither works, store a seed as soon as the kernel RNG initialises by itself, for the next boot.
$D/parapet-seedrng boot $R/random-seed >> $LOG 2>&1; rc=$?
case $rc in
    0) say "RNG seeded" ;;
    4) say "RNG seeded from CPU timing jitter (no stored seed)" ;;
    *) say "RNG not seeded (no usable seed, no jitter): SSH waits for crng init"
       ( until $D/parapet-seedrng refresh $R/random-seed >> $LOG 2>&1; do sleep 30; done ) < /dev/null > /dev/null 2>&1 & ;;
esac

# 1. console escape (like the vendor's "Input q"): no camera stack, just the stock console shell.
echo "parapet: press q + Enter within 3 s to skip the camera stack (a + Enter: setup hotspot test, s + Enter: setup mode)" > /dev/console
APTEST=; FORCE_SETUP=
if read -t 3 key < /dev/console; then
    case "$key" in
    q) say "console escape: camera stack skipped"; exit 0 ;;
    a) APTEST=1; say "setup hotspot test requested on the console" ;;
    s) FORCE_SETUP=1; say "setup mode requested on the console" ;;
    esac
fi

fail() { say "FAILED: $*"; echo "failed: $*" > $RUN/state; exit 1; }

# Setup hotspot. Stock's recipe on this radio: hostapd on wlan0, channel 11, udhcpd. Open network
# Parapet-Setup-XXXX (XXXX = last 4 hex digits of the wlan0 MAC), camera at 192.168.4.1, leases .100-.199 naming
# the camera as router and DNS server (v4: setupd's captive-portal DNS answers every name with 192.168.4.1, so
# phones open the page by themselves; nothing is forwarded anywhere). The step-1 test (console key 'a') serves one
# static page for AP_SECS seconds, then the normal client start follows, so the camera comes back on the LAN.
# The stock hostapd v2.6 is built without log output (no -f, nothing on stdout): readiness and station counts come
# from its control socket (STATUS via the stock wpa_cli `raw`), the last answer is kept in $AP/status.txt.
AP_IP=192.168.4.1
AP_SECS=180          # step-1 test: how long the hotspot is held
SETUP_SECS=600       # setup mode with a saved profile (console 's'): no valid form by then -> use the saved one
AP=$RUN/ap
ap_down() {
    for p in $AP/setupd.pid $AP/udhcpd.pid $AP/hostapd.pid; do
        [ -r $p ] && kill $(cat $p) 2>/dev/null
        rm -f $p
    done
    sleep 1
    ifconfig wlan0 0.0.0.0 2>/dev/null; ifconfig wlan0 down
}
ap_status() { /ipc/bin/wpa_cli -p $AP/hostapd -i wlan0 raw STATUS 2>/dev/null; }
# open hotspot Parapet-Setup-XXXX + captive portal DHCP; sets $ssid; 1 (with $why) on failure
ap_up() {
    mkdir -p $AP; chmod 700 $AP
    suf=$(awk -F: '{ print toupper($5 $6) }' /sys/class/net/wlan0/address)
    ssid=Parapet-Setup-$suf
    printf '%s\n' interface=wlan0 driver=nl80211 ctrl_interface=$AP/hostapd ssid=$ssid hw_mode=g channel=11 \
        auth_algs=1 ignore_broadcast_ssid=0 max_num_sta=4 > $AP/hostapd.conf
    printf '%s\n' "start 192.168.4.100" "end 192.168.4.199" "interface wlan0" "max_leases 20" \
        "lease_file $AP/udhcpd.leases" "auto_time 5" "option subnet 255.255.255.0" "option lease 600" \
        "option router $AP_IP" "option dns $AP_IP" > $AP/udhcpd.conf
    : > $AP/udhcpd.leases
    ifconfig wlan0 $AP_IP netmask 255.255.255.0 up || { why="ifconfig"; return 1; }
    /ipc/bin/hostapd -B -P $AP/hostapd.pid $AP/hostapd.conf >> $LOG 2>&1 \
        || { why="hostapd did not start"; ap_down; return 1; }
    i=0; until ap_status > $AP/status.txt; grep -qx state=ENABLED $AP/status.txt; do
        i=$((i + 1))
        if [ $i -gt 20 ]; then
            why="hostapd not enabled ($(grep '^state=' $AP/status.txt || echo 'no control socket answer'))"
            ap_down; return 1
        fi
        sleep 1
    done
    udhcpd -f $AP/udhcpd.conf >> $AP/udhcpd.log 2>&1 &
    echo $! > $AP/udhcpd.pid
    sta=0; lease=0; get=0
}
# one 2 s tick: report new stations / leases / pages; 1 if hostapd died
ap_watch() {
    sleep 2
    ap_status > $AP/status.txt
    n=$(sed -n 's/^num_sta\[0\]=//p' $AP/status.txt); [ "${n:-0}" -gt $sta ] && { sta=$n; say "AP: stations now $n"; }
    n=$(dumpleases -f $AP/udhcpd.leases 2>/dev/null | grep -c '^[0-9a-f][0-9a-f]:'); [ "${n:-0}" -gt $lease ] && { lease=$n; say "AP: lease given ($n)"; }
    n=$(grep -c ' 200' $AP/setupd.log 2>/dev/null); [ "${n:-0}" -gt $get ] && { get=$n; say "AP: page served ($n)"; }
    kill -0 $(cat $AP/hostapd.pid) 2>/dev/null
}
ap_test() {
    ap_up || { say "AP test FAILED: $why"; return 1; }
    printf '<!doctype html><html><head><meta name="viewport" content="width=device-width"><title>%s</title></head>' $ssid > $AP/index.html
    printf '<body><h1>%s</h1><p>Parapet camera setup hotspot test.</p><p>%s</p>' $ssid "$(cat $D/VERSION)" >> $AP/index.html
    printf '<p>No settings are collected yet.</p></body></html>\n' >> $AP/index.html
    $D/parapet-setupd serve $AP_IP 80 $AP/index.html 2>> $AP/setupd.log &
    echo $! > $AP/setupd.pid
    say "setup AP up: $ssid at $AP_IP for ${AP_SECS}s"
    t=0
    while [ $t -lt $AP_SECS ]; do
        t=$((t + 2)); ap_watch || { say "AP test FAILED: hostapd exited"; break; }
    done
    ap_down
    say "setup AP closed: stations $sta, leases $lease, pages $get"   # stations: most at once
}

# ---- setup mode ----
# Setup saves both accounts alongside Wi-Fi and the SSH host key.
profile_ok() {
    for f in wpa_supplicant.conf dropbear_ed25519_host_key password; do
        [ -r $R/$f ] || return 1
    done
}
client_down() {
    for p in $RUN/udhcpc.pid $RUN/wpa.pid; do
        [ -r $p ] && kill $(cat $p) 2>/dev/null
    done
    i=0; while [ $i -lt 10 ] && { kill -0 $(cat $RUN/wpa.pid 2>/dev/null) 2>/dev/null; }; do sleep 1; i=$((i + 1)); done
    rm -f $RUN/udhcpc.pid $RUN/wpa.pid
    interface=wlan0 sh "$D/udhcpc.script" deconfig; ifconfig wlan0 down
}
# The camera name (DHCP host name, v4): $1/camera.conf (a setup candidate), else the saved one, else parapet-xxxx.
cam_name() {
    n=$(sed -n 's/^NAME=//p' $1/camera.conf $R/camera.conf 2>/dev/null | sed -n 1p)
    case "$n" in ""|-*|*-|*[!a-z0-9-]*) n=parapet-$(awk -F: '{ print tolower($5 $6) }' /sys/class/net/wlan0/address) ;; esac
    echo "$n"
}
# Use the runtime control socket without changing the saved Wi-Fi configuration.
wpa_conf_for() {
    (umask 077; sed "s|^ctrl_interface=.*|ctrl_interface=$RUN/wpa|" "$1" > $RUN/wpa.conf)
}
# DHCP on wlan0 as camera $1 (host name, so the router lists it): whatever address the router leases (reserve one
# there to fix it); udhcpc.script applies the address, netmask, routers and DNS. Sets $ADDRESS; 1 after 40 s without a lease.
dhcp_up() {
    udhcpc -b -t 10 -T 3 -i wlan0 -s $D/udhcpc.script -p $RUN/udhcpc.pid -x hostname:$1 \
        -o -O subnet -O router -O dns -O lease -O serverid >> $RUN/udhcpc.log 2>&1
    i=0
    until ADDRESS=$(ifconfig wlan0 | sed -n 's/.*inet addr:\([0-9.]*\) .*/\1/p'); [ -n "$ADDRESS" ]; do
        i=$((i + 1)); [ $i -le 40 ] || return 1; sleep 1
    done
}
# Networks in range for the setup page: wpa_supplicant without networks + `wpa_cli scan` -> $AP/scan.txt
wifi_scan() {
    rm -f $AP/scan.txt
    echo ap_scan=1 > $AP/scan.conf
    ifconfig wlan0 up
    mkdir -p $RUN/wpa; chmod 700 $RUN/wpa
    if /ipc/bin/wpa_supplicant -B -Dnl80211 -iwlan0 -c$AP/scan.conf -C$RUN/wpa -P$RUN/wpa.pid >> $LOG 2>&1; then
        i=0; until /ipc/bin/wpa_cli -p $RUN/wpa -i wlan0 scan 2>/dev/null | grep -qx OK; do
            i=$((i + 1)); [ $i -le 5 ] || break; sleep 1
        done
        i=0; while [ $i -lt 10 ]; do   # results grow for a few seconds; at most 10 s
            sleep 1; i=$((i + 1))
            /ipc/bin/wpa_cli -p $RUN/wpa -i wlan0 scan_results > $AP/scan.txt 2>/dev/null
            [ $i -ge 4 ] && [ "$(grep -c . $AP/scan.txt)" -gt 1 ] && break
        done
    fi
    client_down
    n=$(grep -c '^[0-9a-f][0-9a-f]:' $AP/scan.txt 2>/dev/null)
    say "setup: Wi-Fi scan: ${n:-0} access points in range"
}
# Wi-Fi association + a DHCP lease, with the candidate in $1. 0: connected (left up, $ADDRESS set);
# 1: $why says which check failed (wlan0 left down).
client_try() {
    ifconfig wlan0 up
    mkdir -p $RUN/wpa; chmod 700 $RUN/wpa
    wpa_conf_for $1/wpa_supplicant.conf
    /ipc/bin/wpa_supplicant -B -Dnl80211 -iwlan0 -c$RUN/wpa.conf -C$RUN/wpa -P$RUN/wpa.pid >> $LOG 2>&1 \
        || { why="the Wi-Fi client did not start"; client_down; return 1; }
    i=0; seen=
    while :; do
        st=$(/ipc/bin/wpa_cli -p $RUN/wpa -i wlan0 status 2>/dev/null | sed -n 's/^wpa_state=//p')
        [ "$st" = COMPLETED ] && break
        case "$st" in ASSOCIATING|ASSOCIATED|4WAY_HANDSHAKE|GROUP_HANDSHAKE) seen=1 ;; esac
        i=$((i + 1))
        if [ $i -gt 40 ]; then
            if [ -n "$seen" ]; then why="the Wi-Fi network answered but the connection failed (most likely a wrong password)"
            else why="the Wi-Fi network was not found (check the name; the camera uses 2.4 GHz only)"; fi
            client_down; return 1
        fi
        sleep 1
    done
    say "Wi-Fi associated"
    dhcp_up "$(cam_name $1)" || { why="the camera joined the Wi-Fi but got no address from the router (DHCP)"; client_down; return 1; }
    say "setup: the router gave $ADDRESS"
}
# Store the candidate ($1: wpa_supplicant.conf, camera.conf if a name was sent) as the profile; every other saved
# file is kept as it is (SSH key, stream receiver, host key, RNG seed); a camera without a host key gets one here.
profile_commit() {
    n=$R.new
    rm -rf $n; mkdir -p $n && chmod 700 $n || { why="cannot write $n"; return 1; }
    for f in $R/*; do
        [ -f "$f" ] && [ ! -e "$1/${f##*/}" ] && { cp "$f" $n/ || { why="cannot write $n"; return 1; }; }
    done
    cp $1/* $n/ || { why="cannot write $n"; return 1; }
    if [ ! -r $n/dropbear_ed25519_host_key ]; then
        say "creating this camera's SSH host key (waits for the kernel RNG)"
        $D/dropbearmulti dropbearkey -t ed25519 -f $n/dropbear_ed25519_host_key >> $LOG 2>&1 \
            || { why="SSH host key generation failed"; return 1; }
    fi
    chmod 600 $n/*
    changed=
    for f in $n/*; do   # stock busybox has no cmp
        [ "$(md5sum < $f)" = "$(md5sum < $R/${f##*/} 2>/dev/null)" ] || changed="$changed ${f##*/}"
    done
    sync; : > $n/.complete; sync
    if [ -d $R ]; then rm -rf $R.old; mv $R $R.old || { why="cannot move the old profile"; return 1; }; fi
    mv $n $R && rm -f $R/.complete; sync
    rm -rf $R.old; sync
    if [ -n "$changed" ]; then say "setup saved: changed$changed"; else say "setup saved: profile unchanged"; fi
}
# Hotspot + form until a candidate works; it is committed only then. Returns 0 when a new profile was saved, 1 when
# a forced setup timed out (the saved profile stays in use).
setup_mode() {
    rm -rf $AP; mkdir -p $AP/out; chmod 700 $AP
    [ -n "$SETUP_NOTE" ] && echo "$SETUP_NOTE" > $AP/note   # why a microSD import did not work
    round=0
    while :; do
        round=$((round + 1)); rm -rf $AP/out/new $AP/out/rescan
        wifi_scan
        if ! ap_up; then
            say "setup: hotspot failed: $why"
            profile_ok && return 1
            sleep 30; continue
        fi
        : > $AP/setupd.log   # page count per round
        lim=0; profile_ok && lim=$SETUP_SECS   # the page counts down to the close; none without a profile
        SETUPD_LIMIT=$lim $D/parapet-setupd setup $AP_IP 80 $R $AP/out "$(cat /sys/class/net/wlan0/address)" $AP/note $AP/scan.txt \
            2>> $AP/setupd.log &
        echo $! > $AP/setupd.pid
        say "setup hotspot up: $ssid at $AP_IP (round $round)"
        [ -x $D/webd-hook.sh ] && $D/webd-hook.sh led-pattern setup 2>/dev/null
        t=0
        while kill -0 $(cat $AP/setupd.pid) 2>/dev/null; do
            t=$((t + 2)); ap_watch || { say "setup: hotspot stopped (hostapd exited)"; break; }
            if [ $t -ge $SETUP_SECS ] && profile_ok; then
                ap_down; say "setup: no settings within ${SETUP_SECS}s: keeping the saved profile"; return 1
            fi
        done
        cat $AP/setupd.log >> $AP/setupd.all
        ap_down
        if [ -f $AP/out/rescan ]; then say "setup: rescan requested (round $round)"; continue; fi
        if [ ! -d $AP/out/new ]; then echo "the setup page stopped unexpectedly" > $AP/note; continue; fi
        say "setup: settings received (round $round): trying them, hotspot closed"
        [ -x $D/webd-hook.sh ] && $D/webd-hook.sh led-pattern wifi 2>/dev/null
        if client_try $AP/out/new; then
            if profile_commit $AP/out/new; then client_down; return 0; fi
            client_down
        fi
        say "setup: attempt failed: $why"
        echo "$why" > $AP/note
    done
}
# ---- microSD card: one-shot profile import (parapet/import/) and developer overrides (parapet/dev.txt) ----
# The card's first partition, or the whole card when it has no partition table; FAT or exFAT only (never ext*: a
# read-only ext4 mount can still replay its journal).
# Mounted read-only; only a profile import writes to the card, to mark it done (or say why not).
SDM=$RUN/sd   # never removed with rm -r (it may be mounted); the stock BusyBox has no rmdir
SD_DEVS="/dev/mmcblk0p1 /dev/mmcblk0"
sd_mount() {   # 0: mounted at $SDM ($SD_DEV); 1: no card; 2: not FAT/exFAT
    for dev in $SD_DEVS; do
        [ -b $dev ] || continue
        mkdir -p $SDM
        for t in vfat exfat; do
            mount -t $t -o ro $dev $SDM 2>/dev/null && { SD_DEV=$dev; return 0; }
        done
        SD_DEV=$dev; return 2
    done
    return 1
}
# Developer overrides for development: KEY=VALUE lines (uenv style) in parapet/dev.txt, read at each boot while the
# card is in, never stored on /rom. Only these; nothing that touches passwords, keys or the network:
#   SETUP=force     setup hotspot as with console key s      STACK=off      network + SSH + dashboard, no video
#   WATCHDOG=off    no hardware/liveness watchdog            FLAGS=NUMBER   the replay's FLAGS for this boot
# The applied ones go to $RUN/dev-override (the dashboard shows them); anything else is logged and ignored.
sd_dev() {
    : > $RUN/dev-override
    cr=$(printf '\r'); bom=$(printf '\357\273\277')   # Windows editors: CRLF, a UTF-8 BOM
    sed -n "1s/^$bom//;1,64{s/$cr\$//;/^[A-Z][A-Z0-9_]*=/p;}" $SDM/parapet/dev.txt > $RUN/dev.txt 2>/dev/null
    while IFS= read -r l; do
        k=${l%%=*}; v=${l#*=}
        case "$k=$v" in
        SETUP=force) FORCE_SETUP=1 ;;
        STACK=off) DEV_NOSTACK=1 ;;
        WATCHDOG=off) DEV_NOWD=1 ;;
        FLAGS=*)
            case "$v" in ""|*[!0-9]*|??????????*) say "microSD dev.txt: FLAGS is not a number: ignored"; continue ;; esac
            DEV_FLAGS=$v ;;
        *) say "microSD dev.txt: $k ignored (not a developer setting, or not that value)"; continue ;;
        esac
        echo "$k=$v" >> $RUN/dev-override
    done < $RUN/dev.txt
    rm -f $RUN/dev.txt
    [ -s $RUN/dev-override ] && say "microSD developer overrides:" $(cat $RUN/dev-override)
}
# Mark the card after an import: $1 ok (setup.txt, with its passwords in clear, deleted; import/ -> import.done/ with
# result.txt) or the reason (parapet/import-result.txt; import/ left as it is for the next try).
sd_mark() {
    mount -o remount,rw $SDM 2>/dev/null || { say "microSD: the card is read-only: not marked"; return 1; }
    if [ "$1" = ok ]; then
        rm -f $SDM/parapet/import/setup.txt $SDM/parapet/import-result.txt
        rm -rf $SDM/parapet/import.done
        mv $SDM/parapet/import $SDM/parapet/import.done
        echo "imported by camera $(cam_name $R), $(cat $D/VERSION 2>/dev/null); setup.txt deleted" > $SDM/parapet/import.done/result.txt
    else
        echo "not imported: $1" > $SDM/parapet/import-result.txt
    fi
    sync
    mount -o remount,ro $SDM 2>/dev/null
    return 0
}
# One-shot profile import from parapet/import/ (setup.txt as the setup page's fields, optionally the dashboard's
# camera.conf, dashboard.conf, stream.conf, authorized_keys), only on a camera with no complete profile (new or
# factory reset: whoever holds it could use the open setup hotspot as well). Tried like a setup form (Wi-Fi + DHCP),
# stored only if that works. 0: profile saved; 1: not ($SETUP_NOTE says why, for the setup page).
sd_import() {
    C=$RUN/import
    rm -rf $C; mkdir -p $C && chmod 700 $C
    say "microSD: importing the profile from parapet/import"
    if why=$($D/parapet-setupd import $R $C "$(cat /sys/class/net/wlan0/address)" $SDM/parapet/import 2>&1); then
        if client_try $C/new; then
            if profile_commit $C/new; then
                client_down; rm -rf $C; say "microSD: profile imported"; sd_mark ok; return 0
            fi
            client_down
        fi
    fi
    rm -rf $C
    why=$(echo "$why" | sed -n 1p)
    say "microSD: import failed: $why"
    SETUP_NOTE="the microSD card's settings did not work: $why"
    sd_mark "$why"
    return 1
}
sd_card() {
    sd_mount; rc=$?
    case $rc in
    1) return 0 ;;
    2) say "microSD: $SD_DEV is not FAT or exFAT: not used"; return 0 ;;
    esac
    say "microSD: $SD_DEV mounted read-only"
    [ -f $SDM/parapet/dev.txt ] && sd_dev
    if [ -d $SDM/parapet/import ]; then
        if profile_ok; then
            say "microSD: profile import skipped: this camera is set up already (factory reset first)"
        else
            sd_import
        fi
    fi
    umount $SDM 2>/dev/null || say "microSD: unmount failed"   # the empty mount point stays (RAM; no rmdir here)
    return 0
}
# the dashboard's Re-run setup (webd-hook.sh setup-request): setup mode once, as console key s. The flag goes
# first, so a power cut during setup does not bring the hotspot back again.
setup_requested() {
    [ -f $R/setup.request ] || return 1
    rm -f $R/setup.request; sync
    say "setup mode requested from the dashboard"
}
step() { say "+ $*"; "$@" >> $LOG 2>&1 || fail "$*"; }

main() {
    echo starting > $RUN/state
    [ -x $D/webd-hook.sh ] && $D/webd-hook.sh led-pattern boot 2>/dev/null
    # 2. media drivers: pinned MD5s, stock order and parameters (load_modules_FH8626V200.sh), media before Wi-Fi
    cd $M || fail "no $M"
    md5sum vmm.ko xbus_rpc.ko rtthread_arc.bin media_process.ko isp.ko enc.ko jpeg.ko bgm.ko nna.ko > $RUN/md5.now
    [ "$(cat $RUN/md5.now)" = "$(cat $D/modules.md5)" ] || fail "module MD5 mismatch"
    cd /
    G=/sys/class/gpio/GPIO13
    step insmod $M/vmm.ko mmz=anonymous,0,0xA2500000,27136K anony=1
    [ -d $G ] || echo 13 > /sys/class/gpio/export
    echo out > $G/direction; echo 0 > $G/value
    step insmod $M/xbus_rpc.ko fn=$M/rtthread_arc.bin fa=0xbff80000
    echo 1 > $G/value
    for k in media_process isp enc jpeg bgm nna; do step insmod $M/$k.ko; done
    say "media drivers loaded"

    # 3. network (settings from /rom/parapet: provisioning, or setup mode below)
    W=/sys/class/gpio/GPIO47                                   # USB Wi-Fi module power (stock setup.sh)
    [ -d $W ] || echo 47 > /sys/class/gpio/export
    echo out > $W/direction; echo 0 > $W/value; sleep 1; echo 1 > $W/value
    i=0; until lsusb | grep -q 8065:6012; do i=$((i + 1)); [ $i -le 15 ] || fail "Wi-Fi module 8065:6012 absent"; sleep 1; done
    step insmod $M/wifi/ssv6x5x.ko stacfgpath=$M/wifi/ssv6x5x-wifi.cfg
    [ -d /sys/class/net/wlan0 ] || fail "no wlan0"
    echo 1 > /proc/sys/net/ipv6/conf/wlan0/disable_ipv6
    echo 1 > /proc/sys/net/ipv6/conf/p2p0/disable_ipv6 2>/dev/null
    [ -n "$APTEST" ] && ap_test
    sd_card
    setup_requested && FORCE_SETUP=1
    if [ -n "$FORCE_SETUP" ]; then
        setup_mode
    elif ! profile_ok; then
        say "no complete profile in $R: setup mode"
        setup_mode
    fi
    profile_ok || fail "not provisioned: $R incomplete"
    [ -x $D/webd-hook.sh ] && $D/webd-hook.sh led-pattern wifi 2>/dev/null
    step ifconfig wlan0 up
    mkdir -p $RUN/wpa; chmod 700 $RUN/wpa
    wpa_conf_for $R/wpa_supplicant.conf
    step /ipc/bin/wpa_supplicant -B -Dnl80211 -iwlan0 -c$RUN/wpa.conf -C$RUN/wpa -P$RUN/wpa.pid
    i=0; until /ipc/bin/wpa_cli -p $RUN/wpa -i wlan0 status 2>/dev/null | grep -q '^wpa_state=COMPLETED$'; do
        i=$((i + 1)); [ $i -le 40 ] || fail "Wi-Fi association did not complete"; sleep 1
    done
    say "Wi-Fi associated"
    NAME=$(cam_name $R); echo "$NAME" > /proc/sys/kernel/hostname
    if [ "$(sed -n 's/^MODE=//p' $R/network.conf 2>/dev/null | sed -n 1p)" = static ] && [ -x $D/webd-hook.sh ]; then
        $D/webd-hook.sh netmode || fail "static IPv4 config failed"
        ADDRESS=$(ifconfig wlan0 | sed -n 's/.*inet addr:\([0-9.]*\) .*/\1/p')
    else
        dhcp_up "$NAME" || fail "no DHCP lease"
    fi
    say "address $ADDRESS (camera name $NAME)"
    # SSH: root's home -> RAM, authorized_keys from /rom. Port 22 on every address: wlan0 is the only interface
    # besides lo, and a renewed lease may move the address. root's password (v5): /etc is RAM here; the hash comes
    # from /rom (the setup page wrote it); no password: locked.
    mkdir -p $RUN/root/.ssh; chmod 700 $RUN/root $RUN/root/.ssh
    sed -i "s|^root:\([^:]*\):\([^:]*\):\([^:]*\):\([^:]*\):[^:]*:|root:\1:\2:\3:\4:$RUN/root:|" /etc/passwd
    sed -i 's|^root:[^:]*:|root:x:|' /etc/passwd
    $D/webd-hook.sh keys; $D/webd-hook.sh password
    $D/webd-hook.sh sshd || say "dropbear did not start"
    led=$(sed -n 's/^LED=//p' $R/dashboard.conf 2>/dev/null | sed -n 1p)
    $D/webd-hook.sh led "${led:-off}" || say "status LED update failed"
    wl=$(sed -n 's/^WHITELIGHT=//p' $R/dashboard.conf 2>/dev/null | sed -n 1p)
    $D/webd-hook.sh whitelight "${wl:-off}" || say "white light update failed"
    $D/webd-hook.sh tz || say "timezone update failed"
    if [ -x $D/parapet-ntp ]; then
        $D/webd-hook.sh ntp-sync && say "NTP synced" || say "NTP sync failed (will retry periodically)"
    fi
    [ -x $D/parapet-syslog ] && $D/webd-hook.sh syslog
    [ -x $D/parapet-mdns ] && $D/webd-hook.sh mdns   # LAN only; setup mode returned before this point
    grep -q '^SHADOW=\$6\$' $R/password 2>/dev/null || say "missing admin password hash"
    echo network-ready > $RUN/state

    start_serve() {
        say "launch streamd: RTSP :554"
        $D/parapet-streamd -r 554 -a $R/password -s $RUN/streamd.status \
            -l $RUN/live.sock -c $R/stream.conf -p $RUN/serve.pid < /dev/null > /dev/null 2>> $RUN/serve.log &
    }
    start_webd() {
        say "launch webd: dashboard :80"
        $D/parapet-webd -r $R -t $RUN -a $D -x $D/webd-hook.sh < /dev/null > /dev/null 2>> $RUN/webd.log &
        echo $! > $RUN/webd.pid
    }
    # v21: hardware + stream-liveness + Wi-Fi recovery watchdog (copied to RAM so umount /ipc during OTA succeeds)
    start_wd() {
        cp $D/parapet-wd $RUN/parapet-wd && chmod 755 $RUN/parapet-wd || return 1
        say "launch wd: hardware + liveness watchdog"
        (cd / && $RUN/parapet-wd -r $R -t $RUN -x $D/webd-hook.sh -w /dev/watchdog -T 60 -p 554 -i 30 -g 30 < /dev/null > /dev/null 2>> $RUN/wd.log) &
        echo $! > $RUN/wd.pid
    }
    if [ -n "$DEV_NOSTACK" ]; then   # microSD developer override: network, SSH and the dashboard, no video
        say "microSD developer override STACK=off: no camera stack"
        [ -x $D/parapet-webd ] && start_webd
        echo dev-no-stack > $RUN/state
        while :; do
            sleep 30
            p=$(cat $RUN/webd.pid 2>/dev/null)
            [ -z "$p" ] || kill -0 "$p" 2>/dev/null || { say "webd exited: starting it again"; start_webd; }
        done
    fi
    # 4. camera stack, supervised
    [ -r $R/stream.conf ] && . $R/stream.conf
    FLAGS=${DEV_FLAGS:-${FLAGS:-253367}}
    # v6: the dashboard's day/night and infrared settings, read by the replay once a second
    [ -r $R/dashboard.conf ] && cp $R/dashboard.conf $RUN/replay.ctl
    say "launch replay 0 $FLAGS"
    REPLAY_CTL=$RUN/replay.ctl REPLAY_STATUS=$RUN/replay.status \
        $D/parapet-replay 0 $FLAGS > $RUN/replay.out 2>> $RUN/replay.log &
    rp=$!; echo $rp > $RUN/replay.pid
    sleep ${SERVE_DELAY:-20}
    kill -0 $rp 2>/dev/null || { say "replay exited early"; sleep 60; reboot; }
    start_serve
    [ -x $D/parapet-webd ] && start_webd
    [ -x $D/parapet-wd ] && [ -z "$DEV_NOWD" ] && start_wd
    [ -x $D/parapet-osd ] && [ -x $D/webd-hook.sh ] && $D/webd-hook.sh osd   # after the replay set up the VPU; off unless OSD=on
    echo running > $RUN/state
    ntp_tick=0
    while kill -0 $rp 2>/dev/null; do
        sleep 30
        for f in $RUN/replay.log $RUN/serve.log $RUN/udhcpc.log $RUN/dropbear.log $RUN/webd.log $RUN/ntp.log $RUN/wd.log $RUN/syslog.log $RUN/mdns.log $RUN/osd.log; do
            set -- $(ls -l $f 2>/dev/null); [ "${5:-0}" -lt 262144 ] || : > $f
        done
        ntp_tick=$((ntp_tick + 1))
        if [ $ntp_tick -ge 120 ] && [ -x $D/parapet-ntp ] && [ -x $D/webd-hook.sh ]; then
            ntp_tick=0
            $D/webd-hook.sh ntp-sync >/dev/null 2>&1 &
        fi
        # a server that died is started again (the replay exiting reboots instead, below)
        # v36: streamd names itself in serve.pid only once it holds port 554, so no serve.pid (it never got there) also
        # means start it; a restart racing this check leaves one streamd, named
        p=$(cat $RUN/serve.pid 2>/dev/null)
        [ -n "$p" ] && kill -0 "$p" 2>/dev/null || { say "serve exited: starting it again"; start_serve; }
        for s in webd wd; do
            p=$(cat $RUN/$s.pid 2>/dev/null)
            [ -z "$p" ] || kill -0 "$p" 2>/dev/null || { say "$s exited: starting it again"; start_$s; }
        done
        p=$(cat $RUN/mdns.pid 2>/dev/null)   # the hook starts it (it also restarts it for a new name)
        [ -z "$p" ] || kill -0 "$p" 2>/dev/null || { say "mdns exited: starting it again"; $D/webd-hook.sh mdns; }
        p=$(cat $RUN/osd.pid 2>/dev/null)   # likewise
        [ -z "$p" ] || kill -0 "$p" 2>/dev/null || { say "osd exited: starting it again"; $D/webd-hook.sh osd; }
    done
    say "replay exited: reboot in 60 s"
    echo replay-exited > $RUN/state
    sleep 60
    reboot
}

main < /dev/null > /dev/null 2>&1 &
exit 0
