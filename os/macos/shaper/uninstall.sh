#!/bin/bash
# Stops the shaper (it hands back any held events first), then removes the app, the LaunchAgent and the
# command link. Keeps config.json unless --purge is given.
set -euo pipefail

label="com.egressguard.shaper"
support="$HOME/Library/Application Support/egress-guard/shaper"
app="$support/EgressShaper.app"
exe="$app/Contents/MacOS/egress-shaper"
plist="$HOME/Library/LaunchAgents/$label.plist"
target="gui/$(id -u)/$label"

launchctl bootout "$target" 2>/dev/null || true
pkill -f "$exe" 2>/dev/null || true
rm -f "$plist"
if [ -L "$HOME/.local/bin/egress-shaper" ] && [ "$(readlink "$HOME/.local/bin/egress-shaper")" = "$exe" ]; then
  rm -f "$HOME/.local/bin/egress-shaper"
fi
rm -rf "$app"
rm -f "$support/state.json"
if [ "${1:-}" = "--purge" ]; then
  rm -f "$support/config.json"
  rmdir "$support" 2>/dev/null || true
fi

echo "Removed egress-shaper. Input reaches Chrome untouched again."
[ "${1:-}" = "--purge" ] || echo "Kept $support/config.json (use --purge to remove it)."
echo "To clear its permission too: System Settings › Privacy & Security › Accessibility, select EgressShaper, click −."
