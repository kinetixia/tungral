#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
# Use --cis or --stig with --markdown. Preserve the CLI exit status for strict audits.
bin=${TUNGRAL_BIN:-/usr/local/bin/tungral}
exec "$bin" audit "$@"
