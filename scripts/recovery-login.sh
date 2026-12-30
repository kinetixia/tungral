#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
export PATH=/usr/sbin:/usr/bin
session=/usr/local/libexec/tungral/recovery-session.sh
pam=/usr/local/share/tungral/configs/pam/tungral-recovery

# A usable password of its own, and a sudo rule that lets the account run the recovery session.
eligible() {
    local LC_ALL=C account state uid _
    [[ $1 =~ ^[A-Za-z_][A-Za-z0-9_.-]*$ ]] || return 1
    uid=$(id -u -- "$1" 2>/dev/null) || return 1
    [[ $uid != 0 ]] || return 1
    read -r account state _ < <(passwd -S -- "$1" 2>/dev/null) || return 1
    # An empty password would pass PAM with nullok, whatever is typed.
    [[ $account == "$1" && $state == P ]] || return 1
    sudo -n -l -U "$1" "$session" >/dev/null 2>&1
}

# su asks for a password only from an unprivileged caller, since pam_rootok lets root in. Limits on who may
# run su would judge that caller, so this process sees the recovery PAM file in place of the one of su.
authenticate() {
    # shellcheck disable=SC2016
    unshare --mount --propagation private bash -c 'mount --bind -- "$0" /etc/pam.d/su || exit 1
        exec setpriv --reuid=nobody --regid=nogroup --clear-groups --reset-env \
            /usr/bin/su --shell /bin/sh --command true -- "$1"' "$pam" "$1"
}

status=$(LC_ALL=C passwd -S root)
read -r account state _ <<< "$status"
if [[ $account != root || $state != @(P|L|NP) ]]; then
    echo 'The state of the root account cannot be read. Use trusted recovery media.' >&2
    exit 1
fi
[[ -x $session ]] || exit 1
if [[ $state == P ]]; then
    export SUSHELL=$session
    exec setpriv --no-new-privs /usr/sbin/sulogin /dev/console
fi
# Never force a locked account: an administrator signs in with their own password instead.
if ! command -v sudo >/dev/null; then
    echo 'Recovery requires an active root password or an administrator account that may use sudo.' >&2
    echo 'Use trusted recovery media.' >&2
    exit 1
fi
if [[ ! -r $pam ]]; then
    echo "Missing $pam. Use trusted recovery media." >&2
    exit 1
fi
echo 'The root account has no usable password. Sign in with an administrator account and its own password.'
echo 'Without such an account, use trusted recovery media.'
trap '' INT QUIT TSTP
while :; do
    read -r -p 'Administrator account: ' name || exit 1
    # Any other name is checked against a locked account, so that every refusal asks, waits and reads alike.
    target=nobody
    if eligible "$name"; then target=$name; fi
    if authenticate "$target" && [[ $target != nobody ]]; then
        trap - INT QUIT TSTP
        exec setpriv --no-new-privs env -i PATH="$PATH" TERM="${TERM:-linux}" "$session" "$target"
    fi
done
