#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Everyday functions of the confined desktop services with their profiles enforced. Run only in a
# clean disposable guest with the test kernel flag, as root. It needs a local user with UID 1000 and
# Debian packages. Helper programs that Debian does not ship are not part of this repository.
# Usage: desktop.sh [STEP...]. wifi_resume runs only when named and needs a hypervisor that wakes the guest.
# Process lists are split into words on purpose, and wait_for evaluates its quoted conditions later.
# shellcheck disable=SC2046,SC2016
set -uo pipefail
grep -qw 'tungral.test=1' /proc/cmdline || exit 77
export PATH=/usr/local/bin:/usr/bin:/usr/sbin
out=${DESKTOP_LOG:-/var/log/tungral-desktop}
mkdir -p "$out"
user=$(id -nu 1000) || { echo 'FAIL preflight: a local account with UID 1000 is required'; exit 1; }
home=$(getent passwd 1000 | cut -d: -f6)
# Denials that leave the function working, one extended regular expression each.
harmless=()

need() {
    local item
    for item in "$@"; do
        command -v "$item" >/dev/null || { echo "$item" > "$out/missing"; exit 77; }
    done
}
need_module() { modprobe -q "$@" || { echo "kernel module $1" > "$out/missing"; exit 77; }; }
wait_for() {
    local n=$1
    shift
    until "$@"; do
        if ((n-- <= 0)); then echo "timed out: $*"; return 1; fi
        sleep 1
    done
}
# Every process given must run under the label in enforce mode.
confined() {
    local want="$1 (enforce)" pid got
    shift
    [[ $# -gt 0 ]] || { echo "no process for $want"; return 1; }
    for pid in "$@"; do
        got=$(tr -d '\0' < "/proc/$pid/attr/current")
        echo "pid $pid $(tr '\0' ' ' < "/proc/$pid/cmdline"): $got"
        [[ $got == "$want" ]] || return 1
    done
}
as_user() {
    setpriv --reuid=1000 --regid=1000 --init-groups env -i PATH=/usr/bin:/bin HOME="$home" USER="$user" \
        XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus "$@"
}
# A login session of the test user on a free virtual terminal that runs the given command.
session_start() {
    session_stop
    systemd-run --quiet --collect --unit=tg-desktop -p User="$user" -p PAMName=login -p TTYPath=/dev/tty9 \
        -p StandardInput=tty -p StandardOutput=journal -p StandardError=journal -E XDG_SEAT=seat0 \
        -E XDG_VTNR=9 -E XDG_SESSION_CLASS=user "$@"
    chvt 9
    wait_for 90 test -S /run/user/1000/bus
}
session_stop() {
    systemctl stop tg-desktop.service 2>/dev/null || true
    wait_for 30 unit_gone
}
unit_gone() { ! systemctl is-active --quiet tg-desktop.service; }
gone() { ! pgrep -x "$1" >/dev/null; }

srv() { ip netns exec tgsrv "$@"; }
network_up() {
    [[ -e /run/netns/tgsrv ]] && return
    ip netns add tgsrv
    ip link add eth7 type veth peer name tgsrv0 netns tgsrv
    ip -n tgsrv addr add 10.77.0.1/24 dev tgsrv0
    ip -n tgsrv addr add fd77::1/64 dev tgsrv0 nodad
    ip -n tgsrv link set tgsrv0 up
}
server_start() {
    srv dnsmasq --interface=tgsrv0 --bind-interfaces --except-interface=lo --dhcp-leasefile=/run/tgsrv.leases \
        --log-facility=/run/tgsrv.log --log-dhcp --enable-ra --dhcp-range=10.77.0.50,10.77.0.60,120s \
        --dhcp-range=fd77::100,fd77::1ff,64,120s --synth-domain=rev.tg.test,10.77.0.50,10.77.0.60,h- \
        --host-record=peer.tg.test,10.77.0.1 --dhcp-ignore-names -x /run/tgsrv.pid
}
has_addr() { ip -4 -br addr show "$1" | grep -F " $2" >/dev/null; }
no_addr() { ! has_addr "$1" "$2"; }
requests() { grep -c DHCPREQUEST /run/tgsrv.log; }
renewed() { (($(requests) > $1)); }
dhcp_connection() {
    network_up
    if ! kill -0 "$(cat /run/tgsrv.pid 2>/dev/null)" 2>/dev/null; then server_start; fi
    nmcli -g NAME con show | grep -x tg-dhcp >/dev/null ||
        nmcli con add type ethernet ifname eth7 con-name tg-dhcp ipv4.route-metric 1 >/dev/null
    nmcli -w 90 con up tg-dhcp >/dev/null
    wait_for 30 has_addr eth7 10.77.0.
}

step_nm_dhcp() {
    need NetworkManager nmcli dnsmasq ip
    dhcp_connection
    confined tungral-NetworkManager $(pidof NetworkManager)
    wait_for 30 eval 'ip -6 addr show eth7 | grep "inet6 fd77::" >/dev/null'
    local before
    before=$(requests)
    wait_for 110 renewed "$before"
    ip link set eth7 down
    sleep 3
    ip link set eth7 up
    nmcli -w 90 con up tg-dhcp
    wait_for 30 has_addr eth7 10.77.0.
    kill "$(< /run/tgsrv.pid)"
    wait_for 200 no_addr eth7 10.77.0.
    server_start
    nmcli -w 90 con up tg-dhcp
    wait_for 30 has_addr eth7 10.77.0.
}

# The transient hostname comes from reverse DNS and a WireGuard peer is given by name.
resolver_checks() {
    local static peer
    static=$(hostnamectl --static)
    hostnamectl set-hostname ''
    hostnamectl --transient set-hostname localhost
    systemctl restart NetworkManager.service
    nmcli -w 90 con up tg-dhcp >/dev/null
    wait_for 60 eval '[[ $(hostnamectl --transient) == h-10-77-0-*.rev.tg.test ]]'
    hostnamectl set-hostname "$static"
    peer=$(wg genkey | wg pubkey)
    (umask 077 && printf '%s\n' '[connection]' id=tg-wg type=wireguard interface-name=tgwg0 autoconnect=false \
        '' '[wireguard]' "private-key=$(wg genkey)" '' "[wireguard-peer.$peer]" endpoint=peer.tg.test:51820 \
        'allowed-ips=10.91.0.0/24;' '' '[ipv4]' method=manual address1=10.91.0.2/24 '' '[ipv6]' method=disabled \
        > /etc/NetworkManager/system-connections/tg-wg.nmconnection)
    nmcli con reload
    nmcli -w 60 con up tg-wg
    wg show tgwg0 endpoints
    wait_for 30 eval 'wg show tgwg0 endpoints | grep -F 10.77.0.1:51820 >/dev/null'
    nmcli con del tg-wg
}

step_nm_changes() {
    need nmcli wg hostnamectl ping ip
    dhcp_connection
    nmcli con add type dummy ifname tgd0 con-name tg-static ipv4.method manual ipv4.addresses 10.88.0.2/24 \
        ipv6.method disabled
    nmcli -w 30 con up tg-static
    nmcli con mod tg-static ipv4.addresses 10.88.0.3/24
    nmcli -w 30 con up tg-static
    has_addr tgd0 10.88.0.3/24
    nmcli con del tg-static
    nmcli con add type vlan ifname tgv10 con-name tg-vlan dev eth7 id 10 ipv4.method manual \
        ipv4.addresses 10.89.0.2/24 ipv6.method disabled
    nmcli -w 30 con up tg-vlan
    has_addr tgv10 10.89.0.2/24
    nmcli con del tg-vlan
    nmcli con add type bridge ifname tgbr0 con-name tg-bridge bridge.priority 4096 bridge.forward-delay 2 \
        bridge.vlan-filtering yes ipv4.method manual ipv4.addresses 10.90.0.1/24 ipv6.method disabled
    nmcli con add type dummy ifname tgd1 con-name tg-port master tgbr0
    nmcli -w 30 con up tg-bridge
    nmcli -w 30 con up tg-port
    ip -br link show master tgbr0 | grep tgd1 >/dev/null
    nmcli con del tg-port tg-bridge
    # NetworkManager runs ping before it reports the connection as active.
    local since
    since=$(date +%s)
    nmcli con mod tg-dhcp ipv4.may-fail no connection.ip-ping-addresses 10.77.0.1 connection.ip-ping-timeout 20
    nmcli -w 60 con up tg-dhcp
    wait_for 30 eval "journalctl -u NetworkManager --since @$since -o cat | grep 'ping statistics' >/dev/null"
    nmcli con mod tg-dhcp connection.ip-ping-addresses '' connection.ip-ping-timeout 0 ipv4.may-fail yes
    local name
    name=$(hostnamectl --static)
    nmcli general hostname tg-renamed
    [[ $(hostnamectl --static) == tg-renamed ]]
    nmcli general hostname "$name"
    echo 'resolver: as configured'
    resolver_checks
    # The same with a plain /etc/resolv.conf that NetworkManager writes.
    if systemctl is-active --quiet systemd-resolved.service; then
        echo 'resolver: plain resolv.conf'
        # Not local: the trap runs after the function has returned.
        link=$(readlink /etc/resolv.conf)
        trap 'rm -f /etc/NetworkManager/conf.d/zz-tg-plain.conf; ln -sfn "$link" /etc/resolv.conf
            systemctl start systemd-resolved.service; systemctl restart NetworkManager.service' EXIT
        printf '[main]\ndns=default\nrc-manager=file\n' > /etc/NetworkManager/conf.d/zz-tg-plain.conf
        systemctl stop systemd-resolved.service
        rm -f /etc/resolv.conf
        resolver_checks
        grep -q '^nameserver 10.77.0.1' /etc/resolv.conf
    fi
    confined tungral-NetworkManager $(pidof NetworkManager)
}

ap_start() {
    srv hostapd -B -P /run/tg-hostapd.pid -f /run/tg-hostapd.log /run/tg-hostapd.conf
}
ap_stop() {
    kill "$(< /run/tg-hostapd.pid)"
    wait_for 20 gone hostapd
}
wifi_up() { has_addr wlan0 10.66.0.; }
wifi_down() { ! wifi_up; }
wifi_radios() {
    need iw hostapd wpa_supplicant nmcli dnsmasq
    need_module mac80211_hwsim radios=2
    network_up
    if [[ -e /sys/class/net/wlan1 ]]; then
        wait_for 30 eval 'nmcli -g DEVICE dev | grep -x wlan1 >/dev/null'
        nmcli dev set wlan1 managed no
        iw phy "$(< /sys/class/net/wlan1/phy80211/name)" set netns name tgsrv
        ip -n tgsrv link set wlan1 up
        ip -n tgsrv addr add 10.66.0.1/24 dev wlan1
        srv dnsmasq --port=0 --interface=wlan1 --bind-interfaces --except-interface=lo \
            --dhcp-leasefile=/run/tgwl.leases --dhcp-range=10.66.0.50,10.66.0.60,1h -x /run/tgwl.pid
    fi
}
ap_config() { # SSID KEY_MANAGEMENT
    printf '%s\n' interface=wlan1 "ssid=$1" hw_mode=g channel=1 wpa=2 "wpa_key_mgmt=$2" rsn_pairwise=CCMP > /run/tg-hostapd.conf
    case $2 in
        SAE) printf 'sae_password=tg-passphrase-1\nieee80211w=2\n' >> /run/tg-hostapd.conf ;;
        *) echo wpa_passphrase=tg-passphrase-1 >> /run/tg-hostapd.conf ;;
    esac
}
scanned() { nmcli -w 20 -g SSID dev wifi list --rescan yes | grep -x "$1" >/dev/null; }
step_wifi() {
    wifi_radios
    local ssid management
    for management in WPA-PSK SAE; do
        ssid=tg-${management,,}
        ap_config "$ssid" "$management"
        ap_start
        wait_for 60 scanned "$ssid"
        nmcli -w 90 dev wifi connect "$ssid" password tg-passphrase-1
        wait_for 30 wifi_up
        confined tungral-NetworkManager $(pidof NetworkManager)
        # The access point goes away and returns. NetworkManager reconnects on its own.
        ap_stop
        wait_for 90 wifi_down
        ap_start
        wait_for 180 wifi_up
        ap_stop
        nmcli con del "$ssid"
    done
}

wifi_setting() { nmcli -g "802-11-wireless-security.$2" con show uuid "$1"; }
wifi_profile() { # NAME SETTING...
    local name=$1
    shift
    nmcli con add type wifi ifname wlan0 con-name "$name" ssid "$name" ipv4.method link-local ipv6.method link-local "$@" >/dev/null
    nmcli -g connection.uuid con show "$name"
}
# EC P-384 certificates, where the NetworkManager profile lets it read them.
suite_b_ap() {
    local dir=/etc/NetworkManager/tg-sb name
    mkdir -p "$dir"
    for name in ca srv cli; do openssl ecparam -name secp384r1 -genkey -noout -out "$dir/$name.key"; done
    openssl req -x509 -new -key "$dir/ca.key" -sha384 -days 30 -subj /CN=tg-ca -out "$dir/ca.pem" \
        -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign
    for name in srv:serverAuth cli:clientAuth; do
        openssl req -new -key "$dir/${name%:*}.key" -subj "/CN=${name%:*}" -out "$dir/${name%:*}.csr"
        printf 'extendedKeyUsage=%s\nkeyUsage=digitalSignature\n' "${name#*:}" > "$dir/ext"
        openssl x509 -req -sha384 -in "$dir/${name%:*}.csr" -CA "$dir/ca.pem" -CAkey "$dir/ca.key" \
            -CAcreateserial -days 30 -extfile "$dir/ext" -out "$dir/${name%:*}.pem"
    done
    echo '* TLS' > /run/tg-hostapd.users
    printf '%s\n' interface=wlan1 ssid=tg-sb hw_mode=g channel=1 wpa=2 wpa_key_mgmt=WPA-EAP-SUITE-B-192 \
        rsn_pairwise=GCMP-256 group_cipher=GCMP-256 group_mgmt_cipher=BIP-GMAC-256 ieee80211w=2 ieee8021x=1 \
        eap_server=1 eap_user_file=/run/tg-hostapd.users "ca_cert=$dir/ca.pem" "server_cert=$dir/srv.pem" \
        "private_key=$dir/srv.key" openssl_ciphers=SUITEB192 > /run/tg-hostapd.conf
}
step_wifi_command() {
    wifi_radios
    need tungral openssl
    local uuid open enterprise suite dir=/etc/NetworkManager/tg-sb
    ap_config tg-cmd WPA-PSK
    ap_start
    uuid=$(wifi_profile tg-cmd wifi-sec.key-mgmt wpa-psk wifi-sec.psk tg-passphrase-1)
    wait_for 60 scanned tg-cmd
    nmcli -w 90 con up uuid "$uuid"
    # A WPA2 association does not pass, and the preview changes nothing.
    ! tungral wifi --uuid "$uuid" --verify || return 1
    tungral wifi --uuid "$uuid" | grep -F 'key-mgmt: wpa-psk -> sae'
    [[ $(wifi_setting "$uuid" key-mgmt) == wpa-psk ]]
    ap_stop
    ap_config tg-cmd SAE
    ap_start
    tungral wifi --uuid "$uuid" --commit
    wait_for 60 scanned tg-cmd
    tungral wifi --uuid "$uuid" --verify --reconnect
    confined tungral-NetworkManager $(pidof NetworkManager)
    nmcli con modify uuid "$uuid" 802-11-wireless.powersave 3
    tungral wifi --uuid "$uuid" --undo | grep -F 'left as it is: 802-11-wireless.powersave'
    [[ $(wifi_setting "$uuid" key-mgmt) == wpa-psk ]]
    [[ $(nmcli -g 802-11-wireless.powersave con show uuid "$uuid") == enable* ]]
    [[ $(nmcli -s -g 802-11-wireless-security.psk con show uuid "$uuid") == tg-passphrase-1 ]]
    nmcli dev disconnect wlan0
    ! tungral wifi --uuid "$uuid" --verify || return 1
    ap_stop
    nmcli con del uuid "$uuid"
    # Open is refused. Enterprise keeps its key management.
    open=$(wifi_profile tg-open)
    ! tungral wifi --uuid "$open" --commit || return 1
    [[ -z $(wifi_setting "$open" key-mgmt) ]]
    enterprise=$(wifi_profile tg-eap wifi-sec.key-mgmt wpa-eap 802-1x.eap peap 802-1x.identity tg \
        802-1x.password tg-passphrase-1 802-1x.phase2-auth mschapv2)
    tungral wifi --uuid "$enterprise" --commit
    [[ $(wifi_setting "$enterprise" key-mgmt) == wpa-eap ]]
    tungral wifi --uuid "$enterprise" --undo
    nmcli con del uuid "$open" uuid "$enterprise"
    suite_b_ap
    ap_start
    suite=$(wifi_profile tg-sb wifi-sec.key-mgmt wpa-eap-suite-b-192 802-1x.eap tls 802-1x.identity cli \
        802-1x.ca-cert "$dir/ca.pem" 802-1x.client-cert "$dir/cli.pem" 802-1x.private-key "$dir/cli.key" \
        802-1x.private-key-password-flags 4)
    wait_for 60 scanned tg-sb
    tungral wifi --uuid "$suite" --commit
    tungral wifi --uuid "$suite" --verify --reconnect
    tungral wifi --uuid "$suite" --undo
    ap_stop
    nmcli con del uuid "$suite"
    rm -rf "$dir"
}

# NetworkManager renews by unicast through the output chain, so the shipped rules decide it.
step_firewall_dhcp() {
    need NetworkManager nmcli dnsmasq ip nft
    local policy=/usr/local/share/tungral/configs/nftables/tungral.nft before
    nft -f "$policy"
    dhcp_connection
    before=$(requests)
    wait_for 100 renewed "$before"
    # The same renewal does not reach the server without the client rule.
    sed '/udp sport 68 udp dport 67 accept/d' "$policy" | nft -f -
    before=$(requests)
    ! wait_for 75 renewed "$before" || return 1
    nft -f "$policy"
    wait_for 60 renewed "$before"
    has_addr eth7 10.77.0.
    nft delete table inet tungral
}

offline_has() { nft -n list set inet tungral offline_uids | grep -qw "$1"; }
portal_empty() { ! nft -n list set inet tungral portal_ifs | grep -F elements >/dev/null; }
tunnel_loaded() { nft list chain inet tungral output | grep -F 'oifname != "wg0" drop' >/dev/null; }
table_gone() { ! nft list table inet tungral >/dev/null 2>&1; }
trial_open() { [[ -e /run/tungral-firewall-trial/restore.nft ]]; }
# Without input there is no confirmation, so the command fails and the trial stays open.
trial_begin() { # OPTION...
    ! tungral firewall --commit --allow-blocked-sources --trial "${minutes:-30}" "$@" || return 1
    trial_open
}
trial_end() {
    systemctl start tungral-firewall-trial.service
    ! trial_open
}
step_firewall() {
    need nft ss tungral systemctl ip
    local uid saved=/etc/tungral/firewall.nft input=/run/tg-trial.in output=/run/tg-trial.out code pid
    id tgoff >/dev/null 2>&1 || useradd -M tgoff
    uid=$(id -u tgoff)
    ip link add tgp type dummy && ip link set tgp up
    nft delete table inet tungral 2>/dev/null || true
    tungral firewall --commit --persist --allow-blocked-sources
    # A portal exception that still runs is not brought back, and an account that goes offline
    # during the trial stays offline.
    nft add element inet tungral portal_ifs '{ "tgp" timeout 30m }'
    trial_begin --tunnel
    tunnel_loaded
    tungral firewall --offline tgoff
    tungral firewall --portal tgp
    trial_end
    ! tunnel_loaded || return 1
    portal_empty
    offline_has "$uid"
    # One that comes back online during the trial is not taken offline by the earlier table.
    trial_begin
    tungral firewall --online tgoff
    trial_end
    ! offline_has "$uid" || return 1
    # No earlier table: the saved policy takes its place while an account is offline.
    nft delete table inet tungral
    trial_begin
    tungral firewall --offline tgoff
    trial_end
    offline_has "$uid"
    # The set comes back with the saved policy, as at a boot.
    nft delete table inet tungral
    systemctl restart tungral-firewall.service
    offline_has "$uid"
    tungral firewall --online tgoff
    nft delete table inet tungral
    trial_begin
    trial_end
    table_gone
    # Loading the saved policy ends the trial, and the saved rules stay.
    trial_begin --tunnel
    systemctl restart tungral-firewall.service
    ! trial_open || return 1
    trial_end
    ! tunnel_loaded || return 1
    # A saved policy that does not load leaves the closed one, not the earlier table.
    cp "$saved" /run/tg-firewall.saved
    echo 'not nft' >> "$saved"
    nft delete table inet tungral
    trial_begin
    ! systemctl restart tungral-firewall.service || return 1
    trial_end
    ! nft list chain inet tungral output | grep -F dport >/dev/null || return 1
    cp /run/tg-firewall.saved "$saved"
    systemctl reset-failed tungral-firewall.service
    systemctl restart tungral-firewall.service
    # Without the saved policy the earlier table returns.
    nft add rule inet tungral input tcp dport 9999 drop comment '"tg-own"'
    trial_begin --tunnel
    tungral firewall --no-persist
    trial_end
    nft list chain inet tungral input | grep -F tg-own >/dev/null
    # Confirmed with the printed code.
    nft delete table inet tungral
    rm -f "$input"
    mkfifo "$input"
    tungral firewall --commit --allow-blocked-sources --trial 1 < "$input" > "$output" & pid=$!
    exec 9> "$input"
    wait_for 30 grep -q Type "$output"
    code=$(sed -n 's/.*Type \([0-9]*\) and.*/\1/p' "$output")
    echo "$code" >&9
    wait "$pid"
    exec 9>&-
    ! trial_open || return 1
    [[ $(systemctl show -P ActiveState tungral-firewall-trial.timer) == inactive ]]
    # The timer restores after the caller was killed.
    nft delete table inet tungral
    tungral firewall --commit --allow-blocked-sources --trial 1 < "$input" > "$output" & pid=$!
    exec 9> "$input"
    wait_for 30 grep -q Type "$output"
    kill -KILL "$pid"
    exec 9>&-
    trial_open
    wait_for 100 table_gone
    ip link del tgp
    userdel tgoff
}

bt_paired() { busctl get-property org.bluez "/org/bluez/hci0/dev_${1//:/_}" org.bluez.Device1 Paired | grep true >/dev/null; }
bt() { # COMMAND... each followed by the seconds to wait
    while [[ $# -gt 0 ]]; do
        echo "$1"
        sleep "$2"
        shift 2
    done | bluetoothctl
}
step_bluetooth() {
    need btvirt bluetoothctl busctl
    need_module hci_vhci
    setsid btvirt -l2 > "$out/btvirt.log" 2>&1 < /dev/null &
    wait_for 30 test -e /sys/class/bluetooth/hci1
    systemctl restart bluetooth.service
    wait_for 30 eval '[[ $(bluetoothctl list | wc -l) == 2 ]]'
    confined tungral-bluetoothd $(pidof bluetoothd)
    local a b
    a=$(busctl get-property org.bluez /org/bluez/hci0 org.bluez.Adapter1 Address | cut -d'"' -f2)
    b=$(busctl get-property org.bluez /org/bluez/hci1 org.bluez.Adapter1 Address | cut -d'"' -f2)
    bt 'agent off' 1 'agent NoInputNoOutput' 2 default-agent 1 "select $b" 1 'power on' 3 'discoverable on' 2 \
        'pairable on' 1 "select $a" 1 'power on' 3 'pairable on' 1 'scan on' 12 "pair $b" 4 yes 3 yes 10 \
        "trust $b" 2 "connect $b" 8 "disconnect $b" 3 'scan off' 2 quit 1 > "$out/bluetoothctl.log" 2>&1
    grep -q 'Pairing successful' "$out/bluetoothctl.log"
    grep -q 'Connected: yes' "$out/bluetoothctl.log"
    grep -qE '^\[(LinkKey|LongTermKey|SlaveLongTermKey|PeripheralLongTermKey)\]' "/var/lib/bluetooth/$a/$b/info"
    systemctl restart bluetooth.service
    wait_for 30 bt_paired "$b"
    confined tungral-bluetoothd $(pidof bluetoothd)
    bt "select $a" 1 "remove $b" 3 'power off' 2 'power on' 3 quit 1
    [[ ! -e /var/lib/bluetooth/$a/$b ]]
}

step_pipewire() {
    need pipewire wireplumber pw-play pw-record wpctl python3
    # Without a sound card the loopback driver provides one.
    modprobe -q snd-aloop || true
    session_start sleep 1800
    as_user systemctl --user start pipewire.socket pipewire-pulse.socket wireplumber.service
    wait_for 60 eval "as_user wpctl inspect @DEFAULT_AUDIO_SINK@ 2>/dev/null | grep 'node.name = \"alsa_output' >/dev/null"
    python3 -I -c 'import math,struct,wave
w=wave.open("/run/tg-tone.wav","wb"); w.setnchannels(2); w.setsampwidth(2); w.setframerate(48000)
w.writeframes(b"".join(struct.pack("<hh",*(int(8000*math.sin(i*0.06)),)*2) for i in range(96000)))'
    chmod 644 /run/tg-tone.wav
    as_user timeout 60 pw-play /run/tg-tone.wav
    rm -f "$home/tg-record.wav"
    (as_user timeout 30 pw-play /run/tg-tone.wav > /dev/null 2>&1 &)
    sleep 1
    as_user timeout -s INT 4 pw-record "$home/tg-record.wav" || true
    (($(stat -c %s "$home/tg-record.wav") > 100000))
    confined tungral-pipewire $(pgrep -u 1000 -x pipewire) $(pgrep -u 1000 -x pipewire-pulse)
    rm -f "$home/tg-record.wav" /run/tg-tone.wav
    session_stop
}

x() { as_user env DISPLAY=:1 XAUTHORITY="$home/.Xauthority" "$@"; }
x_ready() { x xrandr > /dev/null 2>&1; }
x_window() { x xwininfo -root -tree 2>/dev/null | grep "$1" >/dev/null; }
step_xorg() {
    need /usr/lib/xorg/Xorg xauth mcookie xterm xrandr xwininfo chvt
    rm -f "$home/.Xauthority"
    as_user sh -c 'xauth -q add :1 . "$(mcookie)"'
    local round output
    for round in 1 2; do
        echo "start $round"
        session_start -E XDG_SESSION_TYPE=x11 /usr/lib/xorg/Xorg :1 vt9 -keeptty -nolisten tcp -auth "$home/.Xauthority"
        wait_for 120 x_ready
        confined tungral-Xorg $(pgrep -x Xorg)
        x setsid xterm -title tg-client -e sleep 900 > /dev/null 2>&1 < /dev/null &
        wait_for 60 x_window tg-client
        output=$(x xrandr | awk '/ connected/ { print $1; exit }')
        x xrandr --output "$output" --mode 800x600
        x xrandr | grep -E '800x600 .*\*' >/dev/null
        chvt 8
        sleep 3
        chvt 9
        wait_for 30 x_ready
        x_window tg-client
        pkill -u 1000 -x xterm
        session_stop
        wait_for 30 gone Xorg
    done
}

weston_start() {
    session_start -E XDG_SESSION_TYPE=wayland /usr/bin/weston --backend=drm --socket=wayland-1 --idle-time=0 --xwayland
    wait_for 120 test -S /run/user/1000/wayland-1
}
wayland() { as_user env WAYLAND_DISPLAY=wayland-1 "$@"; }
step_weston() {
    need weston weston-simple-shm Xwayland xwininfo chvt
    local since display rc=0
    since=$(date +%s)
    weston_start
    confined tungral-weston $(pgrep -x weston) $(pgrep -f '^/usr/libexec/weston-')
    wayland timeout 10 weston-simple-shm || rc=$?
    [[ $rc == 124 ]]
    display=$(journalctl _COMM=weston --since "@$since" -o cat | grep -o 'listening on display :[0-9]*' | grep -o ':[0-9]*' | tail -n 1)
    [[ -n $display ]]
    as_user env DISPLAY="$display" timeout 60 xwininfo -root
    confined tungral-weston $(pgrep -x Xwayland)
    chvt 8
    sleep 3
    chvt 9
    sleep 3
    rc=0
    wayland timeout 8 weston-simple-shm || rc=$?
    [[ $rc == 124 ]]
    session_stop
    wait_for 30 gone weston
    weston_start
    session_stop
    wait_for 30 gone weston
}

step_tungrald() {
    need busctl tungral
    systemctl restart tungrald.service
    wait_for 30 eval 'busctl --system status io.github.kinetixia.Tungral1 > /dev/null 2>&1'
    confined tungrald $(pidof tungrald)
    busctl --system call io.github.kinetixia.Tungral1 /io/github/kinetixia/Tungral1 io.github.kinetixia.Tungral1 Status |
        grep -qF checks
}

wids_frames() { grep -qE '"frames": ?[1-9]' /run/tungral-wids/hwsim0/status.json; }
step_wids() {
    need dumpcap tshark busctl tungral
    systemctl restart tungrald.service
    wifi_radios
    ap_config tg-wids WPA-PSK
    ap_start
    local saved=0
    if [[ -e /etc/tungral/wids.json ]]; then cp -p /etc/tungral/wids.json /run/tg-wids.saved; saved=1; fi
    install -m 644 /usr/local/share/tungral/configs/wids.json /etc/tungral/wids.json
    ip link set hwsim0 up
    systemctl restart tungral-wids@hwsim0.service
    wait_for 90 wids_frames
    confined tungral-wids $(pgrep -f '^/usr/local/bin/tungral-wids')
    cat /run/tungral-wids/hwsim0/status.json
    tungral status --json | grep -qF '"wids_status": "monitoring"'
    # The status of the confined daemon reads the same evidence and the unit states.
    wait_for 30 eval 'busctl --system call io.github.kinetixia.Tungral1 /io/github/kinetixia/Tungral1 \
        io.github.kinetixia.Tungral1 Status | grep -F monitoring > /dev/null'
    systemctl kill -s STOP tungral-wids@hwsim0.service
    wait_for 40 eval 'tungral status --json | grep -F "the reader stopped reporting" > /dev/null'
    systemctl kill -s CONT tungral-wids@hwsim0.service
    systemctl stop tungral-wids@hwsim0.service
    tungral status --json | grep -qF '"wids_status": "inactive"'
    ap_stop
    if ((saved)); then cp -p /run/tg-wids.saved /etc/tungral/wids.json; else rm -f /etc/tungral/wids.json; fi
}

panel_up() { wayland busctl --user status io.github.kinetixia.TungralPanel > /dev/null 2>&1; }
step_panel() {
    need weston tungral-panel gdbus dbus-monitor rfkill
    weston_start
    # The guest has no GPU, and the software GL renderer of Mesa crashes there, confined or not.
    wayland env GSK_RENDERER=cairo setsid /usr/local/bin/tungral-panel > "$out/panel.out" 2>&1 < /dev/null &
    wait_for 90 panel_up
    confined tungral-panel $(pgrep -u 1000 -f '/usr/local/bin/tungral-panel')
    timeout 90 dbus-monitor --system "type='signal',interface='org.freedesktop.login1.Session',member='Lock'" > "$out/lock.signals" &
    local monitor=$!
    sleep 3
    wayland gdbus call --session --dest io.github.kinetixia.TungralPanel \
        --object-path /io/github/kinetixia/TungralPanel/window/1 --method org.gtk.Actions.Activate lock '[]' '{}'
    wait_for 60 grep -q 'member=Lock' "$out/lock.signals"
    kill "$monitor"
    pkill -u 1000 -f '/usr/local/bin/tungral-panel'
    session_stop
}

# Time of the first journal line after $1 (seconds since the epoch) that matches $2.
logged() {
    journalctl -b -o short-unix --no-pager --since "@${1%.*}" "${@:3}" |
        awk -v after="$1" -v text="$2" '$1 > after && index($0, text) && !found { found = $1 } END { if (found) print found; else exit 1 }'
}
# Not part of the default steps: nothing in the guest ends s2idle. The hypervisor has to send the
# power key, for instance QMP system_powerdown, some time after the console shows the line below.
step_wifi_resume() {
    wifi_radios
    ap_config tg-resume WPA-PSK
    ap_start
    wait_for 60 scanned tg-resume
    nmcli -w 90 dev wifi connect tg-resume password tg-passphrase-1
    wait_for 30 wifi_up
    mkdir -p /run/systemd/sleep.conf.d /run/systemd/logind.conf.d
    printf '[Sleep]\nSuspendState=freeze\n' > /run/systemd/sleep.conf.d/zz-tg.conf
    printf '[Login]\nHandlePowerKey=ignore\n' > /run/systemd/logind.conf.d/zz-tg.conf
    systemctl kill -s HUP systemd-logind.service
    # cfg80211 stops an access point of this kernel at suspend. A sleep hook starts it again, before
    # NetworkManager is told about the wake.
    local hook=/usr/lib/systemd/system-sleep/zz-tg-ap
    mkdir -p "${hook%/*}"
    printf '%s\n' '#!/bin/sh' '[ "$1" = post ] || exit 0' 'kill "$(cat /run/tg-hostapd.pid)"' \
        'while pidof hostapd >/dev/null; do sleep 0.1; done' \
        'exec systemd-run --quiet --collect -p Type=forking ip netns exec tgsrv hostapd -B -P /run/tg-hostapd.pid -f /run/tg-hostapd.log /run/tg-hostapd.conf' > "$hook"
    chmod 755 "$hook"
    trap 'rm -f /usr/lib/systemd/system-sleep/zz-tg-ap' EXIT
    local since woke up
    since=$(date +%s)
    echo 'tungral-desktop: suspending, send the power key' > /dev/console
    systemctl suspend
    wait_for 300 logged "$since" 'PM: suspend exit' -k
    woke=$(logged "$since" 'PM: suspend exit' -k)
    wait_for 180 logged "$woke" '(wlan0): Activation: successful' -u NetworkManager
    up=$(logged "$woke" '(wlan0): Activation: successful' -u NetworkManager)
    wait_for 30 wifi_up
    ping -c 3 -W 5 -I wlan0 10.66.0.1
    echo "reconnected $(awk -v a="$woke" -v b="$up" 'BEGIN { printf "%.1f", b - a }') s after waking"
    confined tungral-NetworkManager $(pidof NetworkManager)
    ap_stop
    nmcli con del tg-resume
}

new_denials() {
    local line pattern
    grep 'apparmor="DENIED"' | grep -E '(profile|peer)="tungral' | while IFS= read -r line; do
        for pattern in "${harmless[@]}"; do [[ $line =~ $pattern ]] && continue 2; done
        printf '%s\n' "$line"
    done
}
log_since() { dmesg | awk -v mark="$1" 'index($0, mark) { seen = 1 } seen'; }
failed=0 skipped=0
step() {
    local name=$1 mark rc denied
    mark="tungral-desktop $$ step $name"
    echo "$mark" > /dev/kmsg
    rm -f "$out/missing"
    (
        set -ex
        "step_$name"
    ) > "$out/$name.log" 2>&1 < /dev/null
    rc=$?
    sleep 2
    log_since "$mark" > "$out/$name.kernel.log"
    denied=$(new_denials < "$out/$name.kernel.log")
    if [[ $rc == 77 ]]; then
        echo "SKIP $name: missing $(< "$out/missing")"
        skipped=1
    elif [[ ! -s $out/$name.kernel.log ]] || grep -qE 'callbacks suppressed|backlog limit exceeded|audit_lost=' "$out/$name.kernel.log"; then
        echo "FAIL $name: the kernel log is incomplete, denials are unknown"
        failed=1
    elif [[ $rc != 0 || -n $denied ]]; then
        echo "FAIL $name: exit $rc, $(grep -c . <<< "$denied") denial lines, see $out/$name.log"
        [[ -z $denied ]] || sed -E 's/^.*(apparmor=)/  \1/; s/ (pid|fsuid|ouid|peer_pid)=[0-9]+//g' <<< "$denied" | sort | uniq -c
        failed=1
    else
        echo "OK $name"
    fi
}

sysctl -qw kernel.printk_ratelimit=0
probe=/run/tungral-desktop.probe
steps=("$@")
[[ $# -gt 0 ]] || steps=(nm_dhcp nm_changes wifi wifi_command bluetooth pipewire xorg weston tungrald wids panel firewall firewall_dhcp)
# Denials since boot, then proof that a refused access reaches the log that is read.
# The probe of an earlier run of this script is not a finding.
denied=$(dmesg | grep -vF "name=\"$probe\"" | new_denials)
# head ends the pipe early, so the status of the pipeline says nothing here.
if [[ $(dmesg | head -n 5) != *'Linux version'* ]]; then
    echo 'FAIL boot: the kernel log no longer starts at boot, denials are unknown'
    failed=1
elif [[ -n $denied ]]; then
    echo 'FAIL boot: denials since boot'
    sed -E 's/^.*(apparmor=)/  \1/' <<< "$denied"
    failed=1
else
    echo 'OK boot'
fi
grep -Fq '"mode":"enforce"' /run/tungral-lsm/status.json || { echo 'FAIL preflight: the BPF LSM is not enforcing'; exit 1; }
mark="tungral-desktop $$ canary"
echo "$mark" > /dev/kmsg
echo probe > "$probe"
aa-exec -p tungral-wids -- /usr/bin/cat "$probe" > /dev/null 2>&1
sleep 2
log_since "$mark" | grep 'apparmor="DENIED".*tungral-wids' >/dev/null ||
    { echo 'FAIL preflight: a denial does not reach the kernel log'; exit 1; }
for name in "${steps[@]}"; do step "$name"; done
dmesg > "$out/kernel.log"
echo 'Not covered: helper programs that Debian does not ship are not part of the repository.'
if ((failed)); then echo DESKTOP_FAILED; exit 1; fi
if ((skipped)); then echo DESKTOP_INCOMPLETE; exit 3; fi
echo DESKTOP_OK
