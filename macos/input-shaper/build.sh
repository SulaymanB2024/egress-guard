#!/bin/zsh
# Build the input shaper with plain swiftc (no SwiftPM or Xcode needed), run its checks, and assemble an ad-hoc
# signed app bundle in build/.
#
#   macos/input-shaper/build.sh            build, test, bundle
#   macos/input-shaper/build.sh --install  also copy the app to ~/Library/Application Support/egress-guard/input-shaper
#
# Installing copies files only: it loads no LaunchAgent and turns nothing on. The control center's toggle does that.
set -euo pipefail
HERE=${0:A:h}
BUILD=$HERE/build
APP="$BUILD/Egress Input Shaper.app"
STATE=${EGRESS_GUARD_STATE:-$HOME/Library/Application Support/egress-guard}
INSTALL_DIR="$STATE/input-shaper"
mkdir -p "$BUILD"

# Some Command Line Tools installs ship a stale usr/include/swift/module.modulemap that redefines SwiftBridging next
# to bridging.modulemap, so no Swift file that imports Foundation compiles. Hide the stale copy with a VFS overlay.
FLAGS=(-O -swift-version 5 -target arm64-apple-macos13.0)
STALE=/Library/Developer/CommandLineTools/usr/include/swift/module.modulemap
if [[ -f $STALE && -f ${STALE:h}/bridging.modulemap ]] && grep -q "module SwiftBridging" $STALE; then
  : > "$BUILD/empty.modulemap"
  print -r -- "{\"version\":0,\"case-sensitive\":\"false\",\"roots\":[{\"type\":\"directory\",\"name\":\"${STALE:h}\",\"contents\":[{\"type\":\"file\",\"name\":\"module.modulemap\",\"external-contents\":\"$BUILD/empty.modulemap\"}]}]}" > "$BUILD/overlay.yaml"
  FLAGS+=(-Xcc -ivfsoverlay -Xcc "$BUILD/overlay.yaml")
fi
[[ $(uname -m) == arm64 ]] || FLAGS=(${FLAGS:#-target} ) FLAGS=(${FLAGS:#arm64-apple-macos13.0})

CORE=($HERE/Sources/Core/*.swift)
swiftc $FLAGS $CORE $HERE/Tests/main.swift -o "$BUILD/shaper-tests"
"$BUILD/shaper-tests"

swiftc $FLAGS $CORE $HERE/Sources/Shaper/*.swift -o "$BUILD/egress-input-shaper"

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS"
cp "$HERE/Info.plist" "$APP/Contents/Info.plist"
cp "$BUILD/egress-input-shaper" "$APP/Contents/MacOS/egress-input-shaper"
codesign --force --sign - --identifier dev.egress-guard.input-shaper "$APP"
codesign --verify --strict "$APP"
print "built $APP"

if [[ ${1:-} == --install ]]; then
  mkdir -p "$INSTALL_DIR"
  rm -rf "$INSTALL_DIR/Egress Input Shaper.app.new"
  cp -R "$APP" "$INSTALL_DIR/Egress Input Shaper.app.new"
  rm -rf "$INSTALL_DIR/Egress Input Shaper.app"
  mv "$INSTALL_DIR/Egress Input Shaper.app.new" "$INSTALL_DIR/Egress Input Shaper.app"
  print "installed $INSTALL_DIR/Egress Input Shaper.app (off until turned on in the control center)"
fi
