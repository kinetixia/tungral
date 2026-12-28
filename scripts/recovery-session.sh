#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
# sulogin invokes this restricted action after local password authentication.
[[ $EUID == 0 && -t 0 ]] || exit 1
grep -qw 'tungral.recovery=1' /proc/cmdline
printf 'Reason for restoring the balanced profile (no secrets): '
IFS= read -r reason
/usr/local/bin/tungral recovery --reason "$reason"
echo 'Recovery complete. Restart into your approved signed boot entry.'
read -r -p 'Type reboot to restart, or press Enter to log out: ' response
if [[ $response = reboot ]]; then
    exec /usr/bin/systemctl reboot
fi
