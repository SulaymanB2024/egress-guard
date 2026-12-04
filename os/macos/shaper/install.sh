#!/bin/bash
# Builds egress-shaper, installs it as a small app bundle with a LaunchAgent, and asks macOS to list it under
# Accessibility. The LaunchAgent is not loaded here: the app waits for the grant and loads it itself.
# Safe to re-run; an unchanged build keeps the existing grant.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
label="com.egressguard.shaper"
support="$HOME/Library/Application Support/egress-guard/shaper"
app="$support/EgressShaper.app"
exe="$app/Contents/MacOS/egress-shaper"
plist="$HOME/Library/LaunchAgents/$label.plist"
logfile="$HOME/Library/Logs/egress-shaper.log"
target="gui/$(id -u)/$label"
grant_step="System Settings › Privacy & Security › Accessibility → turn on “EgressShaper”"

echo "Building egress-shaper (release)…"
build_log="$(mktemp -t egress-shaper-build)"
if ! "$here/swiftpm.sh" build -c release >"$build_log" 2>&1; then
  tail -30 "$build_log"
  echo "Build failed (full log: $build_log)." >&2
  exit 1
fi
rm -f "$build_log"
bin="$("$here/swiftpm.sh" build -c release --show-bin-path)/egress-shaper"

mkdir -p "$app/Contents/MacOS" "$HOME/Library/LaunchAgents" "$HOME/Library/Logs"
changed=0
if ! cmp -s "$here/Resources/Info.plist" "$app/Contents/Info.plist"; then
  cp "$here/Resources/Info.plist" "$app/Contents/Info.plist"
  changed=1
fi
# Compare the unsigned build, since signing the bundle rewrites the copy inside it.
sum="$(shasum -a 256 "$bin" | cut -d' ' -f1)"
if [ ! -f "$exe" ] || [ "$sum" != "$(cat "$support/.build.sha256" 2>/dev/null)" ]; then
  cp "$bin" "$exe"
  echo "$sum" > "$support/.build.sha256"
  changed=1
fi
if [ "$changed" = 1 ] || ! codesign --verify "$app" >/dev/null 2>&1; then
  # Ad-hoc signature with a fixed identifier, so Accessibility lists it as EgressShaper.
  codesign --force --sign - --identifier "$label" "$app"
  changed=1
fi

if [ ! -f "$support/config.json" ]; then
  cp "$here/Resources/config.default.json" "$support/config.json"
fi
# A copy that works without this checkout.
cp "$here/uninstall.sh" "$support/uninstall.sh"
chmod +x "$support/uninstall.sh"

sed -e "s|@APP@|$app|g" -e "s|@LOG@|$logfile|g" "$here/Resources/$label.plist.template" > "$plist.tmp"
plutil -lint -s "$plist.tmp"
mv "$plist.tmp" "$plist"

if [ -d "$HOME/.local/bin" ]; then
  ln -sfn "$exe" "$HOME/.local/bin/egress-shaper"
fi

if launchctl print "$target" >/dev/null 2>&1; then
  if [ "$changed" = 0 ]; then
    echo "Already installed and running; nothing changed."
    "$exe" status
    exit 0
  fi
  # A new build has a new ad-hoc signature, which macOS treats as a new app for Accessibility.
  launchctl bootout "$target" 2>/dev/null || true
fi

# Started through LaunchServices so the Accessibility entry belongs to EgressShaper, not to this shell.
if [ "$changed" = 0 ] && pgrep -f "$exe await-grant" >/dev/null 2>&1; then
  echo "Already waiting for the grant."
else
  pkill -f "$exe await-grant" 2>/dev/null || true
  open -g -a "$app" --args await-grant
fi

cat <<MSG

Installed. One step is left, and only you can do it:

  $grant_step

macOS may also show a prompt with an Open System Settings button. As soon as the switch is on, the shaper
loads its LaunchAgent and starts; there is nothing else to run. If EgressShaper is already listed and on
but this is a rebuild, switch it off and on again.

Check:     egress-shaper status   (or "$exe" status)
Turn off:  launchctl bootout $target
Remove:    "$support/uninstall.sh"
MSG
