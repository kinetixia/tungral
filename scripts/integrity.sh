#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Use a trusted release key and absolute paths in the signed manifest.
set -euo pipefail
cd /etc/tungral/integrity
gpgv --keyring ./trusted.gpg files.sha256.sig files.sha256
sha256sum --strict --check --quiet files.sha256
