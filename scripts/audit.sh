#!/usr/bin/env bash
set -euo pipefail
bin=${TUNGRAL_BIN:-/usr/local/bin/tungral}
exec "$bin" audit "$@"
