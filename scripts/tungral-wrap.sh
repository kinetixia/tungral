#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
profile=strict
if [[ ${1:-} == --balanced ]]; then profile=balanced; shift; fi
tool=${1:-}
case "${0##*/}:$tool" in
    tungral-wrap-browser:firefox|tungral-wrap-browser:firefox-esr|tungral-wrap-browser:chromium) ;;
    tungral-wrap-mail:thunderbird) ;;
    tungral-wrap-agent:claude|tungral-wrap-agent:codex|tungral-wrap-agent:ollama) ;;
    *)
        echo 'Usage: tungral-wrap-browser [--balanced] firefox|firefox-esr|chromium [arguments...]' >&2
        echo '       tungral-wrap-agent [--balanced] PROGRAM [arguments...]' >&2
        echo '       tungral-wrap-mail [--balanced] thunderbird [arguments...]' >&2
        exit 2 ;;
esac
shift
programs=("/usr/local/bin/$tool" "/usr/bin/$tool")
# The 64 tasks of the strict profile are too few for the threads of a browser.
limit=()
if [[ ${0##*/} == tungral-wrap-browser && $profile != balanced ]]; then limit=(--tasks 256); fi
# Debian's start script for Chromium reads /etc/chromium.d, which the sandbox does not show.
if [[ $tool == chromium ]]; then programs=("/usr/local/bin/$tool" /usr/lib/chromium/chromium); fi
for program in "${programs[@]}"; do
    if [[ -x $program ]]; then
        exec /usr/local/bin/tungral-isolated --profile "$profile" "${limit[@]}" "$program" "$@"
    fi
done
echo "The requested application is missing" >&2
exit 1
