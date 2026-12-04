#!/bin/bash
# Runs `swift <subcommand> ...` in this package, working around two stale files that some Command Line Tools
# upgrades leave behind (both seen on this Mac, Dec 2026):
#   1. ManifestAPI/PackageDescription.swiftmodule/*.private.swiftinterface from an older Swift: every manifest
#      then fails to link ("Undefined symbols ... Package.__allocating_init").
#   2. usr/include/swift/module.modulemap next to bridging.modulemap: Foundation then fails to import
#      ("redefinition of module 'SwiftBridging'").
# On a healthy toolchain this adds nothing and is the same as running swift directly.
# The real fix is reinstalling the Command Line Tools (xcode-select --install).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
cd "$here"
dev="$(xcode-select -p 2>/dev/null || true)"
extra=()

pm="$dev/usr/lib/swift/pm"
pd="$pm/ManifestAPI/PackageDescription.swiftmodule"
private_if=("$pd"/arm64-apple-macos.private.swiftinterface)
public_if="$pd/arm64-apple-macos.swiftinterface"
version_of() { grep -m1 'swift-compiler-version' "$1" 2>/dev/null || true; }
if [ -f "${private_if[0]}" ] && [ -f "$public_if" ] && [ "$(version_of "${private_if[0]}")" != "$(version_of "$public_if")" ]; then
  overlay="$here/.build/toolchain-fix/pm"
  rm -rf "$overlay"
  for dir in "$pm"/*; do
    name="$(basename "$dir")"
    mkdir -p "$overlay/$name"
    for entry in "$dir"/*; do
      base="$(basename "$entry")"
      if [ -d "$entry" ] && [[ "$base" == *.swiftmodule ]]; then
        mkdir -p "$overlay/$name/$base"
        for f in "$entry"/*; do
          [[ "$f" == *.private.swiftinterface ]] || ln -s "$f" "$overlay/$name/$base/"
        done
      else
        ln -s "$entry" "$overlay/$name/"
      fi
    done
  done
  export SWIFTPM_CUSTOM_LIBS_DIR="$overlay"
fi

inc="$dev/usr/include/swift"
if [ -f "$inc/module.modulemap" ] && [ -f "$inc/bridging.modulemap" ] \
  && grep -q 'SwiftBridging' "$inc/module.modulemap" && grep -q 'SwiftBridging' "$inc/bridging.modulemap"; then
  vfs="$here/.build/toolchain-fix/vfs"
  mkdir -p "$vfs"
  : > "$vfs/empty.modulemap"
  cat > "$vfs/overlay.yaml" <<EOF
{ "version": 0, "case-sensitive": "false", "roots": [ { "name": "$inc", "type": "directory",
  "contents": [ { "name": "module.modulemap", "type": "file", "external-contents": "$vfs/empty.modulemap" } ] } ] }
EOF
  extra+=(-Xswiftc -vfsoverlay -Xswiftc "$vfs/overlay.yaml")
fi

sub="${1:-build}"
shift || true
exec swift "$sub" ${extra[@]+"${extra[@]}"} "$@"
