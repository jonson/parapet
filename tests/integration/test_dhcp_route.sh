#!/bin/sh
# Stock ARM DHCP and hostname lookup, with a Linux router between the camera dashboard and laptop.
# Uses unprivileged network namespaces. No packets leave the test.
set -eu
here=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
if [ "${1:-}" != --isolated ]; then
    exec unshare -Urn sh "$here/test_dhcp_route.sh" --isolated
fi
tmp=$(mktemp -d)
children=
cleanup() {
    for pid in $children; do kill "$pid" 2>/dev/null || :; done
    rm -rf "$tmp"
}
trap cleanup EXIT
# Keep each namespace open with a process, and wait for unshare to finish before moving links to it.
new_net() {
    unshare -n sh -c 'echo ready > "$1"; exec sleep 300' sh "$tmp/$1" &
    pid=$!; children="$children $pid"
    while [ ! -s "$tmp/$1" ]; do kill -0 "$pid"; sleep 0.02; done
}
new_net router; router_pid=$pid
new_net laptop; laptop_pid=$pid
router_cmd() { nsenter -t "$router_pid" -n "$@"; }
laptop_cmd() { nsenter -t "$laptop_pid" -n "$@"; }

ip link add wlan0 type veth peer name camnet netns "$router_pid"
ip link set wlan0 up
router_cmd ip link add users type veth peer name eth0 netns "$laptop_pid"
router_cmd ip addr add 192.0.2.42/24 dev camnet
router_cmd ip addr add 192.0.2.73/24 dev camnet
router_cmd ip addr add 198.51.100.1/24 dev users
router_cmd ip link set camnet up
router_cmd ip link set users up
router_cmd sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
laptop_cmd ip link set eth0 up
laptop_cmd ip addr add 198.51.100.23/24 dev eth0
laptop_cmd ip route add default via 198.51.100.1

rootfs=${PARAPET_ROOTFS:?run via build-appfs.sh}
here=$here/../../firmware
bb=$rootfs/bin/busybox
mkdir -p "$tmp/bin" "$tmp/run" "$tmp/rom" "$tmp/app" "$tmp/camera/etc"
ln -s "$rootfs/lib" "$tmp/camera/lib"
export RESOLV_CONF="$tmp/camera/etc/resolv.conf"
for applet in ifconfig route awk mv; do ln -s "$bb" "$tmp/bin/$applet"; done
lease() {
    interface=wlan0 ip=192.0.2.106 subnet=255.255.255.0 router="$2" dns="${3:-}" QEMU_LD_PREFIX="$rootfs" \
        PATH="$tmp/bin" "$bb" sh "$here/appfs/udhcpc.script" "$1"
}
defaults() { ip -4 route show default dev wlan0; }
# Negotiate a lease with the same stock client, option list and hook as setup.sh.
# The wrapper selects the camera shell when udhcpc executes its event script.
cat > "$tmp/dhcp.conf" <<CONF
start 192.0.2.106
end 192.0.2.106
interface camnet
max_leases 1
lease_file $tmp/leases
pidfile $tmp/udhcpd.pid
option subnet 255.255.255.0
option router 192.0.2.42 192.0.2.73
option dns 192.0.2.73 192.0.2.42
CONF
touch "$tmp/leases"
printf '#!/bin/sh\nexec "%s" sh "%s" "$@"\n' "$bb" "$here/appfs/udhcpc.script" > "$tmp/hook"
chmod 700 "$tmp/hook"
lease bound ''
[ -z "$(defaults)" ]
[ -f "$RESOLV_CONF" ] && [ ! -s "$RESOLV_CONF" ]
# Each test DNS server answers with its own address. Use the camera's libc resolver for the lookup.
for server in 192.0.2.73 192.0.2.42; do
    nsenter -t "$router_pid" -n "$here/out/parapet-setupd" serve "$server" 8080 "$tmp/dhcp.conf" \
        >"$tmp/dns-$server.log" 2>&1 &
    children="$children $!"
done
lookup() {
    QEMU_LD_PREFIX="$tmp/camera" "$bb" ping -c 1 -W 2 recorder.test | grep -F "($1)"
}
nsenter -t "$router_pid" -n env QEMU_LD_PREFIX="$rootfs" "$bb" udhcpd -f "$tmp/dhcp.conf" >"$tmp/server.log" 2>&1 &
children="$children $!"
QEMU_LD_PREFIX="$rootfs" PATH="$tmp/bin" "$bb" udhcpc -n -q -t 4 -T 1 -i wlan0 -s "$tmp/hook" \
    -o -O subnet -O router -O dns -O lease -O serverid
routes=$(defaults)
echo "$routes" | grep -q 'via 192[.]0[.]2[.]42 .*metric 1'
echo "$routes" | grep -q 'via 192[.]0[.]2[.]73 .*metric 2'
printf 'nameserver %s\n' 192.0.2.73 192.0.2.42 > "$tmp/expected"
cmp "$tmp/expected" "$RESOLV_CONF"
lookup 192.0.2.73
lease renew '192.0.2.42 192.0.2.73' 192.0.2.42
[ "$(defaults)" = "$routes" ]
[ "$(cat "$RESOLV_CONF")" = 'nameserver 192.0.2.42' ]
lookup 192.0.2.42
"$here/out/parapet-webd" -r "$tmp/rom" -t "$tmp/run" -a "$tmp/app" -x /bin/false -p 8080 2>"$tmp/webd.log" &
children="$children $!"
dashboard() {
    laptop_cmd curl --silent --fail --retry 3 --retry-connrefused --max-time 3 --noproxy '*' \
        http://192.0.2.106:8080/ | grep -q 'action="/login"'
}
dashboard
lease renew 192.0.2.73
[ ! -s "$RESOLV_CONF" ]
[ "$(ip route get 198.51.100.23 | awk 'NR==1 {print $3}')" = 192.0.2.73 ]
[ "$(defaults | wc -l)" -eq 1 ]
dashboard
lease renew ''
[ -z "$(defaults)" ]
lease bound 192.0.2.42 192.0.2.73
[ -s "$RESOLV_CONF" ]
lease deconfig ''
[ -z "$(defaults)" ]
[ ! -s "$RESOLV_CONF" ]
echo 'DHCP-ROUTE-TEST OK'
