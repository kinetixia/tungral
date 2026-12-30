#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
# Restricted action after local password authentication. recovery-login.sh passes the name of the
# administrator account that signed in, sulogin passes no argument.
[[ $EUID == 0 && -t 0 ]] || exit 1
grep -qw 'tungral.recovery=1' /proc/cmdline
printf 'Reason for restoring the balanced profile (no secrets): '
IFS= read -r reason
# The audit record of this session has uid 0, so the reason carries the account. An empty reason stays refused.
[[ -z ${1:-} || -z ${reason//[[:space:]]/} ]] || reason="account $1: $reason"
if /usr/local/bin/tungral recovery --reason "$reason"; then
    echo 'Recovery complete. Restart into your approved signed boot entry.'
else
    echo 'Recovery did not complete, see the message above. Check the storage before restarting.' >&2
fi
if [[ -e /etc/tungral/amnesia.conf || -L /etc/tungral/amnesia.conf ]]; then
    echo 'Volatile storage is requested. A volatile home that cannot be mounted stops a normal boot.'
    read -r -p 'Type off to withdraw the request, or press Enter to keep it: ' response
    if [[ $response = off ]]; then
        if /usr/local/bin/tungral amnesia off --set-aside; then
            echo 'The volatile storage request is withdrawn.'
        else
            echo 'The volatile storage request was not withdrawn, see the message above.' >&2
        fi
    fi
fi
read -r -p 'Type reboot to restart, or press Enter to log out: ' response
if [[ $response = reboot ]]; then
    exec /usr/bin/systemctl reboot
fi
