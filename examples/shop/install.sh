#!/usr/bin/env bash
# What the shop needs from npm. Go gets its own when it builds.
set -euo pipefail
cd "$(dirname "$0")"
for d in .. agent web; do (cd "$d" && npm ci --ignore-scripts); done
