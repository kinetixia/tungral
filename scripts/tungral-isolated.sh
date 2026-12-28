#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
if [[ $# == 0 || $1 != /usr/bin/* ]]; then
    echo 'Usage: tungral-isolated /usr/bin/program [arguments...]' >&2
    exit 2
fi
exec /usr/local/bin/tungral sandbox run --profile tinfoil-max -- "$@"
