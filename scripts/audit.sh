#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
bin=${TUNGRAL_BIN:-/usr/local/bin/tungral}
exec "$bin" audit "$@"
