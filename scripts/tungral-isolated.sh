#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
profile=tinfoil-max
if [[ ${1:-} == --profile ]]; then profile=${2:?missing profile}; shift 2; fi
if [[ $# == 0 || ! $1 =~ ^/usr/(local/)?bin/[a-zA-Z0-9._+-]+$ || ! -x $1 || ! -f $1 ]]; then
    echo 'Usage: tungral-isolated [--profile balanced|tinfoil-max|amnesia] /absolute/path/to/program [arguments...]' >&2
    echo 'Use an executable in /usr/bin or /usr/local/bin.' >&2
    exit 2
fi
case $profile in
    balanced)
        if [[ -e /etc/tungral/active && $(</etc/tungral/active) != balanced ]]; then
            echo 'Native wrapper requires an active balanced profile' >&2
            exit 1
        fi
        echo 'Using the native offline Landlock and seccomp sandbox' >&2
        exec /usr/local/bin/tungral sandbox run --profile balanced -- "$@" ;;
    tinfoil-max|amnesia)
        exec /usr/local/bin/tungral sandbox run --profile "$profile" --vm auto -- "$@" ;;
    *) echo 'Unsupported wrapper profile' >&2; exit 2 ;;
esac
