#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
device=${1:?specify a monitor interface}
[[ $device =~ ^[a-zA-Z0-9._-]{1,15}$ ]]
/usr/bin/dumpcap -q -i "$device" -s 1500 -w - |
    /usr/bin/setpriv --ambient-caps=-all --inh-caps=-all /usr/bin/tshark -n -l -r - -T fields -E occurrence=a -E aggregator=, \
        -e wlan.fc.type_subtype -e wlan.ssid -e wlan.bssid -e wlan.rsn.akms.type \
        -e radiotap.channel.freq -e arp.src.proto_ipv4 -e arp.src.hw_mac -e dhcp.option.dhcp_server_id -e wlan.sa -e wlan.da |
    /usr/bin/setpriv --ambient-caps=-all --inh-caps=-all /usr/local/bin/tungral-wids "$device"
