# SPDX-License-Identifier: MPL-2.0
# shellcheck shell=bash
# Run by firewall.sh inside a new network namespace. TUNGRAL_RULES selects another rule directory.
set -euo pipefail
rules=${TUNGRAL_RULES:-configs/nftables}
net=tests/integration/firewall-peer.py
[[ $(ip -o link show | wc -l) == 1 ]] || { echo "Refusing to run outside an empty namespace" >&2; exit 1; }
# Any account other than root stands in for the time service.
timeuid=65534
pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true' EXIT
namespace() {
    unshare --net sleep 300 &
    pids+=($!)
    until [[ -e /proc/$!/ns/net && $(readlink "/proc/$!/ns/net") != "$(readlink /proc/self/ns/net)" ]]; do sleep 0.05; done
}
namespace; client=$!
namespace; outside=$!
in_client() { nsenter -t "$client" -n "$@"; }
in_outside() { nsenter -t "$outside" -n "$@"; }
link() { # host interface, host address, peer namespace, peer interface, peer address
    ip link add "$1" type veth peer name "$4" netns "$3"
    ip addr add "$2" dev "$1"
    ip link set "$1" up
    nsenter -t "$3" -n ip addr add "$5" dev "$4"
    nsenter -t "$3" -n ip link set "$4" up
}
ip link set lo up
in_client ip link set lo up
in_outside ip link set lo up
link cli0 10.1.0.1/24 "$client" eth0 10.1.0.2/24
link up0 10.2.0.1/24 "$outside" ext 10.2.0.2/24
link wg0 10.3.0.1/24 "$outside" wgpeer 10.3.0.2/24
server=198.51.100.1
in_outside ip addr add $server/32 dev lo
in_outside sh -c 'echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter; echo 0 > /proc/sys/net/ipv4/conf/ext/rp_filter; echo 0 > /proc/sys/net/ipv4/conf/wgpeer/rp_filter'
in_client ip route add default via 10.1.0.1
echo 1 > /proc/sys/net/ipv4/ip_forward
via() { # route to the server and back, over up0 or wg0
    local host=10.2.0 dev=up0
    if [[ $1 = wg0 ]]; then host=10.3.0 dev=wg0; fi
    ip route replace $server/32 via $host.2 dev "$dev"
    in_outside ip route replace 10.1.0.0/24 via $host.1
}
via up0
# Started directly so that $! is the server itself.
nsenter -t "$outside" -n python3 -I "$net" serve $server &
pids+=($!)
for _ in {1..100}; do python3 -I "$net" probe tcp $server 443 2>/dev/null && break; sleep 0.05; done

failures=0
expect() { # pass or block, label, command
    local want=$1 label=$2 got=block
    shift 2
    "$@" >/dev/null 2>&1 && got=pass
    if [[ $got != "$want" ]]; then echo "FAIL: $label: expected $want" >&2; failures=$((failures + 1)); fi
}
host() { python3 -I "$net" probe "$@"; }
as_time() { setpriv --reuid=$timeuid --regid=$timeuid --clear-groups python3 -I - probe "$@" < "$net"; }
behind() { in_client python3 -I "$net" probe "$@"; }
load() { nft -f "$rules/$1.nft"; }
fill() { nft add element inet tungral "$1" "{ $2 }" 2>/dev/null || echo "FAIL: set $1 is missing" >&2; }
drop_elements() { nft flush set inet tungral "$1" 2>/dev/null || true; }

# Reachability without rules, so that a later block means something.
for probe in "udp 53" "udp 123" "tcp 80" "tcp 443"; do
    read -r proto port <<< "$probe"
    expect pass "no rules, host $probe" host "$proto" $server "$port"
    expect pass "no rules, client $probe" behind "$proto" $server "$port"
done

for policy in tungral tunnel; do
    nft delete table inet tungral 2>/dev/null || true
    load $policy
    via up0
    for probe in "udp 53" "udp 123" "tcp 80" "tcp 443"; do
        read -r proto port <<< "$probe"
        expect block "$policy, client without opt-in, $probe" behind "$proto" $server "$port"
    done
    expect block "$policy, UDP 123 with an empty time set" as_time udp $server 123
    fill time_uids $timeuid
    expect pass "$policy, time account on UDP 123 outside wg0" as_time udp $server 123
    expect block "$policy, other account on UDP 123" host udp $server 123
    expect block "$policy, root from port 123 without ntpsec" host udp $server 123 123
    fill time_port_uids 0
    expect pass "$policy, root from port 123 with ntpsec" host udp $server 123 123
    expect block "$policy, root from another port with ntpsec" host udp $server 123
    expect block "$policy, host DNS" host udp $server 53
    expect block "$policy, host HTTP" host tcp $server 80
    fill forward_from '"cli0"'
    [[ $policy = tunnel ]] && { expect block "tunnel, listed client outside wg0" behind tcp $server 443; via wg0; }
    expect pass "$policy, listed client HTTPS" behind tcp $server 443
    for probe in "udp 53" "tcp 53" "udp 123" "tcp 80"; do
        read -r proto port <<< "$probe"
        expect block "$policy, listed client $probe" behind "$proto" $server "$port"
    done
done

# Between two opted-in interfaces nothing leaves the machine; one of them alone is not enough.
namespace; second=$!
link cli1 10.4.0.1/24 "$second" eth0 10.4.0.2/24
nsenter -t "$second" -n ip route add default via 10.4.0.1
nsenter -t "$second" -n ip link set lo up
nsenter -t "$second" -n python3 -I "$net" serve 10.4.0.2 &
pids+=($!)
for _ in {1..100}; do nsenter -t "$second" -n python3 -I "$net" probe tcp 10.4.0.2 443 2>/dev/null && break; sleep 0.05; done
for policy in tungral tunnel; do
    nft delete table inet tungral 2>/dev/null || true
    load $policy
    fill forward_from '"cli0"'
    expect block "$policy, client to an interface that is not opted in" behind tcp 10.4.0.2 80
    fill forward_from '"cli1"'
    expect pass "$policy, client to client across opted-in interfaces" behind tcp 10.4.0.2 80
done

# The fallback for a saved policy that does not load.
load tungral
load closed
via up0
expect block "closed, host HTTPS" host tcp $server 443
expect block "closed, forwarded HTTPS" behind tcp $server 443

# DHCP and DNS that the host itself serves: for a listed interface only.
nft delete table inet tungral 2>/dev/null || true
python3 -I "$net" local &
pids+=($!)
for _ in {1..100}; do python3 -I "$net" probe tcp 10.1.0.1 53 2>/dev/null && break; sleep 0.05; done
second_probe() { nsenter -t "$second" -n python3 -I "$net" probe "$@"; }
for policy in tungral tunnel; do
    nft delete table inet tungral 2>/dev/null || true
    load $policy
    expect block "$policy, unlisted client, host DNS" behind udp 10.1.0.1 53
    fill forward_from '"cli0"'
    expect pass "$policy, listed client, host DNS" behind udp 10.1.0.1 53
    expect pass "$policy, listed client, host DNS over TCP" behind tcp 10.1.0.1 53
    expect pass "$policy, listed client, host DHCP" behind udp 10.1.0.1 67 68
    expect block "$policy, unlisted interface, host DNS" second_probe udp 10.4.0.1 53
    expect block "$policy, unlisted interface, host DNS over TCP" second_probe tcp 10.4.0.1 53
    expect block "$policy, unlisted interface, host DHCP" second_probe udp 10.4.0.1 67 68
done

# Loopback is closed to an account in the set, so local proxies on TCP or UDP are too.
python3 -I "$net" probe udp 127.0.0.1 53 || echo "FAIL: loopback server is missing" >&2
fill offline_uids $timeuid
expect block "offline account, loopback UDP" as_time udp 127.0.0.1 53
expect block "offline account, loopback TCP" as_time tcp 127.0.0.1 53

# The set takes subordinate UID ranges. A range that holds the account blocks it like its UID.
drop_elements offline_uids
expect pass "account outside the set, loopback UDP" as_time udp 127.0.0.1 53
fill offline_uids "60000-$timeuid"
expect block "account inside an offline range, loopback UDP" as_time udp 127.0.0.1 53

# A forwarded connection that predates the switch must not stay on the old interface.
nft delete table inet tungral 2>/dev/null || true
via up0
load tungral
fill forward_from '"cli0"'
expect pass "established connection stops at the switch to the tunnel policy" \
    in_client python3 -I "$net" held $server 443 "nft -f $rules/tunnel.nft" "nsenter -t $$ -n"

nft delete table inet tungral 2>/dev/null || true
load tungral
fill offline_uids 42424
fill time_uids $timeuid
fill forward_from '"cli0"'
fill portal_ifs '"up0" timeout 60s'
for policy in tunnel tungral; do
    load $policy
    for set in offline_uids:42424 time_uids:$timeuid forward_from:cli0 portal_ifs:up0; do
        expect pass "$set survives loading $policy" bash -c "nft list set inet tungral ${set%:*} | grep -qw ${set#*:}"
    done
done

for policy in tungral tunnel; do
    nft delete table inet tungral 2>/dev/null || true
    load $policy
    via up0
    fill portal_ifs '"up0" timeout 3s'
    expect pass "$policy, portal DNS" host udp $server 53
    expect pass "$policy, portal HTTP" host tcp $server 80
    expect pass "$policy, portal HTTPS" host tcp $server 443
    expect block "$policy, portal does not open UDP 123" host udp $server 123
    expect block "$policy, portal is not for forwarded clients" behind tcp $server 80
    via wg0
    expect block "$policy, portal DNS on another interface" host udp $server 53
    via up0
    sleep 3.2
    expect block "$policy, portal DNS after the timeout" host udp $server 53
    expect block "$policy, portal HTTP after the timeout" host tcp $server 80
    drop_elements portal_ifs
done

# MLD: count what reaches the peer, and what passes the host input chain.
mld_checks() {
    nft delete table inet tungral 2>/dev/null || true
    in_outside nft -f - <<'COUNT'
table inet count { chain pre { type filter hook prerouting priority 0; icmpv6 type mld2-listener-report ip6 saddr fe80::/10 counter; }; }
COUNT
    nft -f - <<'COUNT'
table inet count { chain in { type filter hook input priority 10; iifname "up0" icmpv6 type mld-listener-query counter; }; }
COUNT
    counted() { "$@" list table inet count | grep -Eq 'counter packets [1-9]'; }
    for policy in tungral tunnel; do
        load $policy
        in_outside nft reset counters table inet count >/dev/null 2>&1 || true
        in_outside nft flush chain inet count pre
        in_outside nft add rule inet count pre 'icmpv6 type mld2-listener-report ip6 saddr fe80::/10 ip6 daddr ff02::16 counter'
        nft flush chain inet count in
        nft add rule inet count in 'iifname "up0" icmpv6 type mld-listener-query counter'
        in_outside python3 -I "$net" mld-query ext
        python3 -I "$net" mld-join up0 ff15::7
        expect pass "$policy, MLD report leaves the host" counted in_outside nft
        expect pass "$policy, MLD query reaches the host" counted nft
    done
}
skipped=
if [[ -e /proc/net/if_inet6 ]]; then
    mld_checks
elif [[ ${TUNGRAL_NO_IPV6-} = 1 ]]; then
    skipped=" MLD checks NOT run: this kernel has no IPv6."
else
    echo "FAIL: MLD checks need IPv6. Set TUNGRAL_NO_IPV6=1 to run the other checks alone." >&2
    failures=$((failures + 1))
fi

if (( failures )); then echo "$failures firewall checks failed" >&2; exit 1; fi
echo "nftables OK.$skipped"
