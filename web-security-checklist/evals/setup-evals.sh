#!/usr/bin/env bash
# Builds the runtime environment of the eval sample app sample-vulnerable-app (node_modules/ and data/app.db with seed data).
#
# Usage:
#   setup-evals.sh [--force] <app directory>   build it in a copy (the usual case)
#   setup-evals.sh [--force] --in-place        build it in the original evals/sample-vulnerable-app
#     --force     delete an existing data/app.db and rebuild it (by default it is not overwritten).
#     --in-place  write to the sample-vulnerable-app next to this script. Writes only when given explicitly
#                 (with no arguments it does nothing, so that node_modules/ and data/ are not created in the original evals/).
#
# Notes:
# - Needs network access (the npm registry, and GitHub, where the sqlite3 prebuilt binaries are fetched from). npm ci
#   fetches the versions pinned in package-lock.json and prepares the sqlite3 native module (fetching a prebuilt binary,
#   or building it with node-gyp if that fails; building needs python3 and a C++ compiler), so --ignore-scripts is not passed.
# - Does not change the target app's code, package.json or package-lock.json. It writes only the app directory's
#   node_modules/ (npm ci deletes the existing one and rebuilds it) and data/app.db, the npm cache (~/.npm), and, when it
#   falls back to a build, the node-gyp cache (~/.cache/node-gyp; ~/Library/Caches/node-gyp on macOS).
# - The seed data is sample-vulnerable-app-seed.js next to this script (the table definitions are those of the app's db.js).
# - Requirements: Node.js and npm (the sqlite3 CLI is not needed). Works with bash 3.2 on macOS and bash on Linux.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SEED="$SCRIPT_DIR/sample-vulnerable-app-seed.js"

usage() {
  awk 'NR > 1 && /^#/ { print; next } NR > 1 { exit }' "$0"
}

FORCE=0
IN_PLACE=0
APP_DIR=""
while [ $# -gt 0 ]; do
  case "$1" in
  --force) FORCE=1 ;;
  --in-place) IN_PLACE=1 ;;
  -h | --help)
    usage
    exit 0
    ;;
  "")
    echo "empty argument not allowed (specify the app directory or --in-place)" >&2
    exit 2
    ;;
  -*)
    echo "unknown argument: $1" >&2
    exit 2
    ;;
  *)
    if [ -n "$APP_DIR" ]; then
      echo "specify only one app directory: $1" >&2
      exit 2
    fi
    APP_DIR="$1"
    ;;
  esac
  shift
done

if [ "$IN_PLACE" -eq 1 ] && [ -n "$APP_DIR" ]; then
  echo "--in-place and an app directory cannot be given together" >&2
  exit 2
fi
if [ "$IN_PLACE" -eq 1 ]; then
  APP_DIR="$SCRIPT_DIR/sample-vulnerable-app"
elif [ -z "$APP_DIR" ]; then
  usage >&2
  echo "specify where to write (the app directory, or --in-place for the original location)" >&2
  exit 2
fi
for f in package.json package-lock.json db.js; do
  if [ ! -f "$APP_DIR/$f" ]; then
    echo "$APP_DIR/$f not found (specify sample-vulnerable-app or a copy of it)" >&2
    exit 1
  fi
done
if [ ! -f "$SEED" ]; then
  echo "seed data script not found: $SEED" >&2
  exit 1
fi
cd "$APP_DIR"

echo "== npm ci ($(pwd))"
if ! npm ci --no-audit --no-fund; then
  echo "npm ci failed (check the network, proxy and registry; if it fell back to building sqlite3, python3 and a C++ compiler are also needed)" >&2
  exit 1
fi
if ! node -e "require('sqlite3')"; then
  echo "cannot load the sqlite3 native module (check whether npm blocked install scripts, and any allow-scripts warning)" >&2
  exit 1
fi

DB=data/app.db
if [ -f "$DB" ] && [ "$FORCE" -eq 0 ]; then
  echo "== $DB already exists, not creating it (use --force to rebuild)"
  exit 0
fi
rm -f "$DB"
mkdir -p data
echo "== creating $DB from the seed data"
if ! node "$SEED"; then
  rm -f "$DB"
  echo "loading the seed data failed ($DB was not kept)" >&2
  exit 1
fi
echo "== done: start with node server.js (PORT defaults to 3000)"
