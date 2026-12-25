#!/usr/bin/env bash
# What the example needs: the Node SDK from this repository, and Next.js.
set -euo pipefail
cd "$(dirname "$0")"
(cd ../../packages/node && npm ci --ignore-scripts && npm run build)
for d in . agent web; do (cd "$d" && npm ci --ignore-scripts); done
