#!/bin/sh
# Apply a saved camera setting to the running system (firmware v6+). parapet-webd calls this after it saved the
# change in /rom/parapet; setup.sh calls it at boot, so boot and dashboard share one way of doing each thing.
#   led on|off     status LED, GPIO29 (1 = on); stops any active led-pattern first
#   led-pattern P  blink status LED for boot | setup | wifi | stop (GPIO29)
#   whitelight on|off  front white spotlight, GPIO27 active-low (0 = on, 1 = off); turns IR LEDs (GPIO39) off first when enabling
#   stream-restart restart parapet-streamd cleanly (active liveness recovery)
#   wifi-check     exit 0 iff wpa_state=COMPLETED and wlan0 has an IPv4 address
#   wifi-recover   reconnect wlan0 (reassociate / restart wpa_supplicant) and renew IPv4
#   netwatch-ping  single ICMP ping to $2 (3 s timeout) for opt-in gateway watchdog
#   sshd           (re)start dropbear on 22: password logins only when dashboard.conf has SSHPW=on (else -s);
#                  open SSH sessions stay (only the listener restarts)
#   sshpw on|off   the dashboard changed SSHPW: the same as sshd
#   keys           root's authorized_keys (home in RAM) from /rom/parapet/authorized_keys
#   password       root's hash into /etc/shadow (a RAM copy) from /rom/parapet/password; '*' (no password login)
#                  when there is none. parapet-streamd re-reads the password file by itself.
#   hostname NAME  apply kernel hostname and renew DHCP lease with the new hostname
#   wifi-scan      scan nearby APs with wpa_cli -> $RUN/wifi-scan.txt & $RUN/wifi-status.txt
#   wifi-apply     safely test $RUN/wpa_candidate.conf; commit to $R only after association + IP, else roll back
#   netmode        apply $R/network.conf (DHCP default, or optional static IPv4)
#   tz             apply TIMEZONE= from $R/camera.conf into /etc/TZ (POSIX TZ string for uClibc)
#   ntp-sync       sync system clock via parapet-ntp using NTP= from $R/camera.conf (or default gateway)
#   syslog         start/stop parapet-syslog UDP forwarder from SYSLOG/SYSLOG_HOST/SYSLOG_PORT in $R/camera.conf
#   mdns           (re)start parapet-mdns for NAME.local, HTTP and RTSP on wlan0. Station mode only.
#                  Set MDNS=off in $R/camera.conf to disable it.
#   osd            (re)start parapet-osd: on-stream time and/or camera name, from OSD=on, OSD_TIME (iso|us|eu|off),
#                  OSD_NAME (on|off), OSD_CHANNELS (main|both), OSD_POS (tl|tr|bl|br) in $R/camera.conf; off by default
#   reboot         reboot in 2 s (the dashboard's page goes out first)
#   setup-request  the next boot opens the setup hotspot as with a saved profile (Wi-Fi can change; password, keys
#                  and settings kept; back to the saved Wi-Fi after 10 min without a form): $R/setup.request, reboot in 2 s
#   factory-reset  every file in $R deleted but the RNG seed, then reboot in 2 s: the camera starts like a new one
#                  (setup hotspot, no time limit). $R -> $R.reset first, so setup.sh finishes a reset cut short.
R=/rom/parapet
RUN=/tmp/parapet
D=/ipc/parapet
WBIN=/ipc/bin
OTA=/tmp/parapet-ota
setting() { sed -n "s/^$1=//p" $R/dashboard.conf 2>/dev/null | sed -n 1p; }
netval() { sed -n "s/^$1=//p" $R/network.conf 2>/dev/null | sed -n 1p; }
camname() {
    n=$(sed -n 's/^NAME=//p' $R/camera.conf 2>/dev/null | sed -n 1p)
    case "$n" in ""|-*|*-|*[!a-z0-9-]*) n=$(cat /proc/sys/kernel/hostname 2>/dev/null) ;; esac
    echo "${n:-parapet}"
}
wpa_conf_for() {
    (umask 077; sed "s|^ctrl_interface=.*|ctrl_interface=$RUN/wpa|" "$1" > $RUN/wpa.conf)
}
iana_to_posix() {
    case "$1" in
        ""|UTC|GMT|Etc/UTC|Etc/GMT|Etc/Universal) echo "UTC0" ;;
        America/New_York|America/Toronto|America/Detroit|America/Indiana/Indianapolis|America/Kentucky/Louisville|US/Eastern) echo "EST5EDT,M3.2.0,M11.1.0" ;;
        America/Chicago|America/Winnipeg|US/Central) echo "CST6CDT,M3.2.0,M11.1.0" ;;
        America/Denver|America/Edmonton|US/Mountain) echo "MST7MDT,M3.2.0,M11.1.0" ;;
        America/Phoenix|US/Arizona) echo "MST7" ;;
        America/Los_Angeles|America/Vancouver|US/Pacific) echo "PST8PDT,M3.2.0,M11.1.0" ;;
        America/Anchorage|US/Alaska) echo "AKST9AKDT,M3.2.0,M11.1.0" ;;
        Pacific/Honolulu|US/Hawaii) echo "HST10" ;;
        America/Halifax) echo "AST4ADT,M3.2.0,M11.1.0" ;;
        America/St_Johns) echo "NST3:30NDT,M3.2.0,M11.1.0" ;;
        America/Mexico_City) echo "CST6" ;;
        America/Sao_Paulo|America/Argentina/Buenos_Aires) echo "<-03>3" ;;
        Europe/London|Europe/Dublin) echo "GMT0BST,M3.5.0/1,M10.5.0" ;;
        Europe/Lisbon) echo "WET0WEST,M3.5.0/1,M10.5.0" ;;
        Europe/Berlin|Europe/Paris|Europe/Amsterdam|Europe/Brussels|Europe/Madrid|Europe/Rome|Europe/Vienna|Europe/Warsaw|Europe/Zurich|Europe/Stockholm|Europe/Oslo|Europe/Copenhagen|Europe/Prague|Europe/Budapest) echo "CET-1CEST,M3.5.0,M10.5.0/3" ;;
        Europe/Athens|Europe/Bucharest|Europe/Helsinki|Europe/Kyiv|Europe/Kiev|Europe/Sofia) echo "EET-2EEST,M3.5.0/3,M10.5.0/4" ;;
        Europe/Istanbul|Europe/Moscow) echo "MSK-3" ;;
        Asia/Dubai) echo "<+04>-4" ;;
        Asia/Kolkata|Asia/Calcutta) echo "IST-5:30" ;;
        Asia/Bangkok|Asia/Jakarta) echo "<+07>-7" ;;
        Asia/Shanghai|Asia/Hong_Kong|Asia/Singapore|Asia/Taipei|Australia/Perth) echo "CST-8" ;;
        Asia/Tokyo) echo "JST-9" ;;
        Asia/Seoul) echo "KST-9" ;;
        Australia/Adelaide) echo "ACST-9:30ACDT,M10.1.0,M4.1.0/3" ;;
        Australia/Brisbane) echo "AEST-10" ;;
        Australia/Sydney|Australia/Melbourne) echo "AEST-10AEDT,M10.1.0,M4.1.0/3" ;;
        Pacific/Auckland) echo "NZST-12NZDT,M9.5.0,M4.1.0/3" ;;
        */*) echo "UTC0" ;;
        *) echo "$1" ;;
    esac
}
apply_ip() {
    mode=$(netval MODE)
    p=$(cat $RUN/udhcpc.pid 2>/dev/null)
    if [ -n "$p" ] && kill "$p" 2>/dev/null; then
        i=0; while kill -0 "$p" 2>/dev/null && [ $i -lt 5 ]; do sleep 1; i=$((i + 1)); done
    fi
    rm -f $RUN/udhcpc.pid
    if [ "$mode" = static ]; then
        ip=$(netval IP); mask=$(netval NETMASK); gw=$(netval GATEWAY); dns=$(netval DNS)
        [ -n "$ip" ] && [ -n "$mask" ] || return 1
        ifconfig wlan0 "$ip" netmask "$mask" || return 1
        while route del default dev wlan0 2>/dev/null; do :; done
        [ -z "$gw" ] || route add default gw "$gw" dev wlan0 || return 1
        conf=${RESOLV_CONF:-/etc/resolv.conf}
        : > "$conf.new.$$"
        for s in $dns; do printf 'nameserver %s\n' "$s" >> "$conf.new.$$"; done
        mv -f "$conf.new.$$" "$conf"
        return 0
    fi
    udhcpc -b -t 10 -T 3 -i wlan0 -s $D/udhcpc.script -p $RUN/udhcpc.pid -x hostname:"$(camname)" \
        -o -O subnet -O router -O dns -O lease -O serverid >> $RUN/udhcpc.log 2>&1
    lim=${DHCP_TRY_SECS:-25}; i=0
    until ifconfig wlan0 | grep -q 'inet addr:[0-9]'; do
        i=$((i + 1)); [ $i -le $lim ] || return 1; sleep 1
    done
    return 0
}

case "$1" in
firmware-trust)
    exec "$D/parapet-trust" trust "$2"
    ;;
ota-check)
    cd "$OTA" || exit 1
    for f in ota-stage.sh parapet-ota board.conf proc-mtd; do
        cp "$D/$f" . || exit 1
        src=$(md5sum < "$D/$f") && dst=$(md5sum < "$f") && [ "$src" = "$dst" ] || exit 1
    done
    result=$(OTA_STAGE="$OTA" /bin/sh ./ota-stage.sh check) || exit 1
    [ "$result" != ALREADY ] || exit 10
    [ "$result" = READY ] || exit 1
    ;;
ota-start)
    OTA_STAGE="$OTA" /bin/sh "$OTA/ota-stage.sh" start || exit 1
    ;;
ota-clean)
    rm -rf "$OTA"
    ;;

led)
    p=$(cat $RUN/led-pattern.pid 2>/dev/null)
    [ -n "$p" ] && kill "$p" 2>/dev/null
    rm -f $RUN/led-pattern.pid
    G=/sys/class/gpio/GPIO29
    [ -d $G ] || echo 29 > /sys/class/gpio/export
    echo out > $G/direction || exit 1
    if [ "$2" = on ]; then echo 1 > $G/value; else echo 0 > $G/value; fi
    ;;
whitelight)
    G=/sys/class/gpio/GPIO27
    [ -d $G ] || echo 27 > /sys/class/gpio/export
    if [ "$2" = on ]; then
        IR=/sys/class/gpio/GPIO39
        [ -d $IR ] && echo 0 > $IR/value 2>/dev/null
        (echo low > $G/direction 2>/dev/null || echo out > $G/direction) || exit 1
        echo 0 > $G/value || exit 1
    else
        (echo high > $G/direction 2>/dev/null || echo out > $G/direction) || exit 1
        echo 1 > $G/value || exit 1
    fi
    ;;
led-pattern)
    p=$(cat $RUN/led-pattern.pid 2>/dev/null)
    [ -n "$p" ] && kill "$p" 2>/dev/null
    rm -f $RUN/led-pattern.pid
    [ "$2" = stop ] && exit 0
    G=/sys/class/gpio/GPIO29
    [ -d $G ] || echo 29 > /sys/class/gpio/export
    echo out > $G/direction || exit 1
    case "$2" in
    boot)
        ( while :; do echo 1 > $G/value; sleep 0.25; echo 0 > $G/value; sleep 0.25; done ) < /dev/null > /dev/null 2>&1 &
        echo $! > $RUN/led-pattern.pid ;;
    setup)
        ( while :; do echo 1 > $G/value; sleep 0.2; echo 0 > $G/value; sleep 0.2; echo 1 > $G/value; sleep 0.2; echo 0 > $G/value; sleep 1.4; done ) < /dev/null > /dev/null 2>&1 &
        echo $! > $RUN/led-pattern.pid ;;
    wifi)
        ( while :; do echo 1 > $G/value; sleep 0.5; echo 0 > $G/value; sleep 0.5; done ) < /dev/null > /dev/null 2>&1 &
        echo $! > $RUN/led-pattern.pid ;;
    *) exit 2 ;;
    esac
    ;;
stream-restart)
    p=$(cat $RUN/serve.pid 2>/dev/null)
    if [ -n "$p" ] && kill "$p" 2>/dev/null; then
        i=0; while kill -0 "$p" 2>/dev/null && [ $i -lt 5 ]; do sleep 1; i=$((i + 1)); done
        kill -9 "$p" 2>/dev/null || true
    fi
    # v36: the new streamd writes serve.pid itself once it holds port 554. Neither this hook nor the supervisor
    # (which may start one too if its check lands here) writes $!, so the loser of that race can never be named.
    $D/parapet-streamd -r 554 -a $R/password -s $RUN/streamd.status \
        -l $RUN/live.sock -c $R/stream.conf -p $RUN/serve.pid < /dev/null > /dev/null 2>> $RUN/serve.log &
    ;;
wifi-check)
    st=$($WBIN/wpa_cli -p $RUN/wpa -i wlan0 status 2>/dev/null | sed -n 's/^wpa_state=//p')
    [ "$st" = COMPLETED ] || exit 1
    ifconfig wlan0 2>/dev/null | grep -q 'inet addr:[0-9]' || exit 1
    ;;
wifi-recover)
    [ -r $R/wpa_supplicant.conf ] || exit 1
    ifconfig wlan0 up 2>/dev/null
    mkdir -p $RUN/wpa && chmod 700 $RUN/wpa
    wp=$(cat $RUN/wpa.pid 2>/dev/null)
    if [ -n "$wp" ] && kill -0 "$wp" 2>/dev/null; then
        $WBIN/wpa_cli -p $RUN/wpa -i wlan0 reassociate >/dev/null 2>&1 || true
    else
        rm -f $RUN/wpa.pid
        wpa_conf_for $R/wpa_supplicant.conf
        $WBIN/wpa_supplicant -B -Dnl80211 -iwlan0 -c$RUN/wpa.conf -C$RUN/wpa -P$RUN/wpa.pid >> $RUN/wd.log 2>&1 || exit 1
    fi
    lim=${WIFI_TRY_SECS:-20}; i=0
    while [ $i -lt $lim ]; do
        st=$($WBIN/wpa_cli -p $RUN/wpa -i wlan0 status 2>/dev/null | sed -n 's/^wpa_state=//p')
        [ "$st" = COMPLETED ] && break
        i=$((i + 1)); sleep 1
    done
    [ "$st" = COMPLETED ] || exit 1
    apply_ip || exit 1
    ;;
netwatch-ping)
    [ -n "$2" ] || exit 1
    ping -c 1 -W 3 "$2" >/dev/null 2>&1
    ;;
sshd|sshpw)
    p=$(cat $RUN/dropbear.pid 2>/dev/null)
    if [ -n "$p" ] && kill "$p" 2>/dev/null; then   # the listener only: sessions are its children and stay
        i=0; while kill -0 "$p" 2>/dev/null && [ $i -lt 10 ]; do sleep 1; i=$((i + 1)); done
    fi
    rm -f $RUN/dropbear.pid
    NOPW=-s; [ "$(setting SSHPW)" = on ] && NOPW=
    ln -sf $D/dropbearmulti $RUN/dropbear
    $RUN/dropbear -r $R/dropbear_ed25519_host_key -p 22 -P $RUN/dropbear.pid -T 3 -K 60 -I 900 $NOPW \
        >> $RUN/dropbear.log 2>&1
    ;;
keys)
    mkdir -p $RUN/root/.ssh && chmod 700 $RUN/root $RUN/root/.ssh || exit 1
    (umask 077
     if [ -r $R/authorized_keys ]; then cp $R/authorized_keys $RUN/root/.ssh/authorized_keys.new
     else : > $RUN/root/.ssh/authorized_keys.new; fi) || exit 1
    mv $RUN/root/.ssh/authorized_keys.new $RUN/root/.ssh/authorized_keys
    ;;
password)
    h=$(sed -n 's/^SHADOW=//p' $R/password 2>/dev/null)
    case "$h" in '$6$'*) ;; *) h='*' ;; esac
    (umask 077; echo "root:$h:0:0:99999:7:::" > /etc/shadow.new) || exit 1
    mv /etc/shadow.new /etc/shadow
    ;;
hostname)
    [ -n "$2" ] || exit 1
    echo "$2" > /proc/sys/kernel/hostname || exit 1
    [ "$(netval MODE)" = static ] || apply_ip || exit 1
    if [ -x $D/parapet-mdns ]; then "$0" mdns; fi   # announce the new name
    if [ -x $D/parapet-osd ] && [ -f $RUN/osd.pid ]; then "$0" osd; fi   # the name on the picture
    ;;
netmode)
    apply_ip || exit 1
    ;;
tz)
    tz=$(sed -n 's/^TIMEZONE=//p' $R/camera.conf 2>/dev/null | sed -n 1p)
    ptz=$(iana_to_posix "$tz")
    tf=${TZ_FILE:-/etc/TZ}
    printf '%s\n' "$ptz" > "$tf.new.$$" && mv -f "$tf.new.$$" "$tf"
    ;;
ntp-sync)
    [ -x $D/parapet-ntp ] || exit 1
    servers=$(sed -n 's/^NTP=//p' $R/camera.conf 2>/dev/null | sed -n '1{s/,/ /g;p;}')
    # shellcheck disable=SC2086
    $D/parapet-ntp ${NTP_SET_FLAG--s} ${NTP_EXTRA_ARGS:-} -o $RUN/ntp.status $servers >> $RUN/ntp.log 2>&1
    ;;
syslog)
    p=$(cat $RUN/syslog.pid 2>/dev/null)
    if [ -n "$p" ] && kill "$p" 2>/dev/null; then
        i=0; while kill -0 "$p" 2>/dev/null && [ $i -lt 5 ]; do sleep 1; i=$((i + 1)); done
    fi
    rm -f $RUN/syslog.pid
    en=$(sed -n 's/^SYSLOG=//p' $R/camera.conf 2>/dev/null | sed -n 1p)
    host=$(sed -n 's/^SYSLOG_HOST=//p' $R/camera.conf 2>/dev/null | sed -n 1p)
    port=$(sed -n 's/^SYSLOG_PORT=//p' $R/camera.conf 2>/dev/null | sed -n 1p)
    if [ "$en" = on ] && [ -n "$host" ] && [ -x $D/parapet-syslog ]; then
        $D/parapet-syslog -t $RUN -h "$host" -p "${port:-514}" < /dev/null > /dev/null 2>> $RUN/syslog.log &
        echo $! > $RUN/syslog.pid
    fi
    ;;
mdns)
    p=$(cat $RUN/mdns.pid 2>/dev/null)
    if [ -n "$p" ] && kill "$p" 2>/dev/null; then   # SIGTERM: it sends a goodbye first
        i=0; while kill -0 "$p" 2>/dev/null && [ $i -lt 5 ]; do sleep 1; i=$((i + 1)); done
    fi
    rm -f $RUN/mdns.pid
    en=$(sed -n 's/^MDNS=//p' $R/camera.conf 2>/dev/null | sed -n 1p)
    if [ "$en" != off ] && [ -x $D/parapet-mdns ]; then
        $D/parapet-mdns -n "$(camname)" -i ${MDNS_IF:-wlan0} ${MDNS_EXTRA_ARGS:-} \
            < /dev/null > /dev/null 2>> $RUN/mdns.log &
        echo $! > $RUN/mdns.pid
    fi
    ;;
osd)
    p=$(cat $RUN/osd.pid 2>/dev/null)
    if [ -n "$p" ] && kill "$p" 2>/dev/null; then   # SIGTERM: it turns its layers off before freeing them
        i=0; while kill -0 "$p" 2>/dev/null && [ $i -lt 5 ]; do sleep 1; i=$((i + 1)); done
    fi
    rm -f $RUN/osd.pid
    oc() { sed -n "s/^$1=//p" $R/camera.conf 2>/dev/null | sed -n 1p; }
    if [ "$(oc OSD)" = on ] && [ -x $D/parapet-osd ]; then
        case $(oc OSD_TIME) in
            us) f='%m/%d/%Y %I:%M:%S %p' ;;
            eu) f='%d.%m.%Y %H:%M:%S' ;;
            off) f='' ;;
            *) f='%Y-%m-%d %H:%M:%S' ;;
        esac
        n=''; [ "$(oc OSD_NAME)" = on ] && n=$(camname)
        c=0; [ "$(oc OSD_CHANNELS)" = both ] && c=01
        op=$(oc OSD_POS); case $op in tl|tr|bl|br) ;; *) op=tl ;; esac
        if [ -n "$f" ] || [ -n "$n" ]; then
            # shellcheck disable=SC2086
            $D/parapet-osd -f "$f" -n "$n" -c $c -p $op -s $RUN/osd.status ${OSD_EXTRA_ARGS:-} \
                < /dev/null > /dev/null 2>> $RUN/osd.log &
            echo $! > $RUN/osd.pid
        fi
    fi
    ;;
wifi-scan)
    $WBIN/wpa_cli -p $RUN/wpa -i wlan0 status > $RUN/wifi-status.txt 2>/dev/null || true
    # While associated, scan_results can keep returning the previous list
    # for several seconds. Compare with the cache from before this request.
    results() { $WBIN/wpa_cli -p $RUN/wpa -i wlan0 scan_results 2>/dev/null; }
    before=$(results | md5sum)
    # wpa_cli can exit zero on FAIL. Retry a busy radio once.
    delay=${WIFI_SCAN_WAIT:-2}
    reply=$($WBIN/wpa_cli -p $RUN/wpa -i wlan0 scan 2>/dev/null) || exit 1
    if [ "$reply" = FAIL-BUSY ]; then
        sleep "$delay"
        reply=$($WBIN/wpa_cli -p $RUN/wpa -i wlan0 scan 2>/dev/null) || exit 1
    fi
    [ "$reply" = OK ] || exit 1
    # Bound the wait even when a fresh scan produces the identical list.
    for attempt in 1 2 3; do
        sleep "$delay"
        results > $RUN/wifi-scan.txt || exit 1
        [ "$(grep -c . $RUN/wifi-scan.txt)" -gt 1 ] && [ "$(md5sum < $RUN/wifi-scan.txt)" != "$before" ] && break
    done
    exit 0
    ;;
wifi-apply)
    [ -r $RUN/wpa_candidate.conf ] || exit 1
    (
        sleep ${WIFI_APPLY_DELAY:-1}
        cp $R/wpa_supplicant.conf $RUN/wpa_backup.conf 2>/dev/null && chmod 600 $RUN/wpa_backup.conf
        stop_wpa() {
            for pf in $RUN/udhcpc.pid $RUN/wpa.pid; do
                p=$(cat "$pf" 2>/dev/null)
                [ -n "$p" ] && kill "$p" 2>/dev/null
            done
            i=0; while [ $i -lt 5 ] && kill -0 $(cat $RUN/wpa.pid 2>/dev/null) 2>/dev/null; do sleep 1; i=$((i + 1)); done
            rm -f $RUN/udhcpc.pid $RUN/wpa.pid
        }
        start_wpa() {
            mkdir -p $RUN/wpa && chmod 700 $RUN/wpa
            ifconfig wlan0 up 2>/dev/null
            wpa_conf_for "$1"
            $WBIN/wpa_supplicant -B -Dnl80211 -iwlan0 -c$RUN/wpa.conf -C$RUN/wpa -P$RUN/wpa.pid >> $RUN/webd.log 2>&1 || return 1
            lim=${WIFI_TRY_SECS:-30}; i=0
            while [ $i -lt $lim ]; do
                st=$($WBIN/wpa_cli -p $RUN/wpa -i wlan0 status 2>/dev/null | sed -n 's/^wpa_state=//p')
                [ "$st" = COMPLETED ] && return 0
                i=$((i + 1)); sleep 1
            done
            return 1
        }
        stop_wpa
        why=
        if ! start_wpa $RUN/wpa_candidate.conf; then
            why="association timed out (check SSID/password)"
        elif ! apply_ip; then
            why="no IPv4 address obtained"
        fi
        if [ -z "$why" ]; then
            (umask 077; cp $RUN/wpa_candidate.conf $R/wpa_supplicant.conf.new) && \
                mv $R/wpa_supplicant.conf.new $R/wpa_supplicant.conf && sync
            rm -f $RUN/wpa_candidate.conf $RUN/wpa_backup.conf
            echo "committed" > $RUN/wifi-apply.state
        else
            stop_wpa
            rm -f $RUN/wpa_candidate.conf
            if [ -r $R/wpa_supplicant.conf ]; then
                start_wpa $R/wpa_supplicant.conf
                apply_ip
            fi
            rm -f $RUN/wpa_backup.conf
            echo "rolled-back: $why" > $RUN/wifi-apply.state
        fi
    ) < /dev/null > /dev/null 2>&1 &
    ;;
reboot)
    (sleep 2; reboot) < /dev/null > /dev/null 2>&1 &
    ;;
setup-request)
    [ -d $R ] && : > $R/setup.request && sync || exit 1
    (sleep 2; reboot) < /dev/null > /dev/null 2>&1 &
    ;;
factory-reset)
    if [ -x /ipc/slot ]; then /ipc/slot reset || exit 13; fi
    [ -d $R ] || exit 1
    rm -rf $R.reset; mv $R $R.reset || exit 1
    mkdir -p $R && chmod 700 $R
    [ -f $R.reset/random-seed ] && mv $R.reset/random-seed $R/
    rm -rf $R.reset; sync
    (sleep 2; reboot) < /dev/null > /dev/null 2>&1 &
    ;;
*)
    echo "usage: webd-hook.sh led on|off | led-pattern boot|setup|wifi|stop | whitelight on|off | stream-restart | wifi-check | wifi-recover | netwatch-ping HOST | sshd | sshpw on|off | keys | password | hostname NAME | netmode | tz | ntp-sync | syslog | mdns | osd | wifi-scan | wifi-apply | reboot | setup-request | factory-reset" >&2
    exit 2
    ;;
esac
