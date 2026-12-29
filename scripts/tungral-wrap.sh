#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
profile=tinfoil-max
if [[ ${1:-} == --balanced ]]; then profile=balanced; shift; fi
tool=${1:-}
case "${0##*/}:$tool" in
    tungral-wrap-browser:firefox|tungral-wrap-browser:firefox-esr|tungral-wrap-browser:chromium) ;;
    tungral-wrap-agent:claude|tungral-wrap-agent:codex|tungral-wrap-agent:ollama) ;;
    *)
        echo 'Usage: tungral-wrap-browser [--balanced] firefox|firefox-esr|chromium [arguments...]' >&2
        echo '       tungral-wrap-agent [--balanced] PROGRAM [arguments...]' >&2
        exit 2 ;;
esac
shift
for dir in /usr/local/bin /usr/bin; do
    if [[ -x $dir/$tool ]]; then
        exec /usr/local/bin/tungral-isolated --profile "$profile" "$dir/$tool" "$@"
    fi
done
echo "Missing application: $tool" >&2
exit 1
