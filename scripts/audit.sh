#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
# Forward --strict, --cis, --stig and --markdown to the same evidence collector.
bin=${TUNGRAL_BIN:-/usr/local/bin/tungral}
exec "$bin" audit "$@"
