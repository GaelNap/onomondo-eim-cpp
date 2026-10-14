#!/bin/bash
# Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
# SPDX-License-Identifier: AGPL-3.0-only
#
# One-shot demo launcher: starts the eIM (config/eim.json by default) and
# opens the live web UI - as a desktop app window when a Chromium-family
# browser is available (--app mode, no address bar), in the default browser
# otherwise. Ctrl-C stops the eIM again. Brings the eIM build and the web UI
# build (webui/dist, needs Node.js and npm) up to date first.
#
# usage: contrib/run_demo.sh [config.json]

set -e
cd "$(dirname "$0")/.."

CONFIG="${1:-config/eim.json}"
BINARY="build/onomondo_eim"

# Incremental builds are cheap when nothing changed, and they never leave a
# binary or a UI bundle from before the last source change in place.
if [ ! -f build/CMakeCache.txt ]; then
    cmake -S . -B build
fi
cmake --build build -j"$(nproc)"

# Vite 8 needs Node.js ^20.19.0 or >= 22.12.0 (see engines in package.json).
node_version_ok() {
    local version major minor
    version=$(node --version 2> /dev/null) || return 1
    version="${version#v}"
    major="${version%%.*}"
    minor="${version#*.}"
    minor="${minor%%.*}"
    case "$major" in '' | *[!0-9]*) return 1 ;; esac
    case "$minor" in '' | *[!0-9]*) return 1 ;; esac
    [ "$major" -gt 22 ] ||
        { [ "$major" -eq 22 ] && [ "$minor" -ge 12 ]; } ||
        { [ "$major" -eq 20 ] && [ "$minor" -ge 19 ]; }
}

stale_ui_warning() {
    echo "warning: serving the existing webui/dist, which may be older than its sources." >&2
}

build_ui() {
    if [ ! -f node_modules/.package-lock.json ] ||
        [ package-lock.json -nt node_modules/.package-lock.json ]; then
        npm ci || return
    fi
    npm run build
}

if command -v node > /dev/null && command -v npm > /dev/null && node_version_ok; then
    if ! build_ui; then
        if [ ! -f webui/dist/index.html ]; then
            echo "error: building the web UI failed (see above)." >&2
            exit 1
        fi
        echo "warning: building the web UI failed (see above)." >&2
        stale_ui_warning
    fi
elif [ ! -f webui/dist/index.html ]; then
    if ! command -v node > /dev/null || ! command -v npm > /dev/null; then
        echo "error: the web UI is not built and node/npm are not installed." >&2
        echo "Install Node.js ^20.19.0 or >= 22.12.0 (with npm) and run this script again," >&2
        echo "or build webui/dist elsewhere and copy it here (see doc/webui.md)." >&2
    else
        echo "error: Node.js $(node --version) cannot build the web UI:" >&2
        echo "Vite needs Node.js ^20.19.0 or >= 22.12.0 (see doc/webui.md)." >&2
    fi
    exit 1
else
    echo "warning: cannot rebuild the web UI (needs Node.js ^20.19.0 or >= 22.12.0 with npm)." >&2
    stale_ui_warning
fi

REST_PORT=$(sed -n 's/.*"rest_port"[^0-9]*\([0-9]*\).*/\1/p' "$CONFIG")
REST_PORT="${REST_PORT:-8080}"
UI_URL="http://127.0.0.1:${REST_PORT}/ui/"

mkdir -p db
"$BINARY" "$CONFIG" &
EIM_PID=$!
trap 'echo; echo "stopping eIM ..."; kill $EIM_PID 2>/dev/null; wait $EIM_PID 2>/dev/null' EXIT

echo -n "waiting for the eIM REST/operator server on port $REST_PORT "
for _ in $(seq 1 50); do
    if curl -s -o /dev/null "$UI_URL"; then
        break
    fi
    echo -n "."
    sleep 0.2
done
echo

# Desktop app window (Chromium --app) when possible, browser tab otherwise.
launch_ui() {
    for browser in chromium chromium-browser google-chrome google-chrome-stable \
                   brave-browser microsoft-edge; do
        if command -v "$browser" > /dev/null; then
            "$browser" --app="$UI_URL" --user-data-dir="${TMPDIR:-/tmp}/eim-demo-app" \
                > /dev/null 2>&1 &
            return
        fi
    done
    if command -v xdg-open > /dev/null; then
        xdg-open "$UI_URL" > /dev/null 2>&1 &
    elif command -v open > /dev/null; then # macOS
        open "$UI_URL" &
    else
        echo "open $UI_URL in your browser"
    fi
}
launch_ui

echo "eIM running (pid $EIM_PID) - web UI: $UI_URL"
echo "operator CLI:  build/eimopctl -s 127.0.0.1:${REST_PORT} info"
echo "press Ctrl-C to stop"
wait $EIM_PID
