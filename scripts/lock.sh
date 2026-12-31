#!/usr/bin/env bash
# Regenerates the hash-pinned lockfiles from the .in files (needs uv).
set -euo pipefail
cd "$(dirname "$0")/../backend"
uv pip compile --universal --python-version 3.12 --generate-hashes -q requirements.in -o requirements.txt
uv pip compile --universal --python-version 3.12 --generate-hashes -q requirements-dev.in -c requirements.txt -o requirements-dev.txt
