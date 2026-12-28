#!/usr/bin/env bash
# Zaufany klucz wydania i ścieżki bezwzględne w podpisanym wykazie.
set -euo pipefail
cd /etc/tungral/integrity
gpgv --keyring ./trusted.gpg files.sha256.sig files.sha256
sha256sum --strict --check --quiet files.sha256
