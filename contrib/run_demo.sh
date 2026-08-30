#!/bin/bash
# Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
# SPDX-License-Identifier: AGPL-3.0-only
#
# One-shot demo launcher: starts the eIM (config/eim.json by default) and
# opens the live web UI - as a desktop app window when a Chromium-family
# browser is available (--app mode, no address bar), in the default browser
# otherwise. Ctrl-C stops the eIM again.
#
# usage: contrib/run_demo.sh [config.json]

set -e
cd "$(dirname "$0")/.."

CONFIG="${1:-config/eim.json}"
BINARY="build/onomondo_eim"

if [ ! -x "$BINARY" ]; then
    echo "building onomondo_eim first ..."
    cmake -S . -B build
    cmake --build build -j"$(nproc)"
fi

REST_PORT=$(sed -n 's/.*"rest_port"[^0-9]*\([0-9]*\).*/\1/p' "$CONFIG")
REST_PORT="${REST_PORT:-8080}"
UI_URL="http://127.0.0.1:${REST_PORT}/ui"

mkdir -p db
"$BINARY" "$CONFIG" &
EIM_PID=$!
trap 'echo; echo "stopping eIM ..."; kill $EIM_PID 2>/dev/null; wait $EIM_PID 2>/dev/null' EXIT

echo -n "waiting for the eIM REST/operator server on port $REST_PORT "
for _ in $(seq 1 50); do
    if curl -s -o /dev/null "http://127.0.0.1:${REST_PORT}/ui"; then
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
