#!/usr/bin/env bash
# The website, the API and the agent, on this computer. Ctrl-C stops them.
set -euo pipefail
cd "$(dirname "$0")"
for f in web/.env.local api/.env agent/.env; do
  [ -f "$f" ] || { echo "$f is missing: run node setup.mjs first" >&2; exit 1; }
done
mkdir -p .run
(cd api && go build -o ../.run/api .)
(cd web && npm run build)
trap 'kill 0' EXIT
(set -a; . ./api/.env; exec .run/api) &
(cd agent && npm start) &
(cd web && npm start) &
wait
