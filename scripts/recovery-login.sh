#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
export PATH=/usr/sbin:/usr/bin
# Only a provisioned password is acceptable. Never force a locked account.
status=$(LC_ALL=C passwd -S root)
read -r account state _ <<< "$status"
if [[ $account != root || $state != P ]]; then
    echo 'Recovery requires an active root password. Use trusted recovery media.' >&2
    exit 1
fi
export SUSHELL=/usr/local/libexec/tungral/recovery-session.sh
[[ -x $SUSHELL ]] || exit 1
exec /usr/sbin/sulogin /dev/console
