#!/bin/bash
# Undoes chrome-policies.sh: puts back the value each policy had before the first apply, or removes it if it
# was not set. Policies it never touched are left alone.
set -euo pipefail

domain="com.google.Chrome"
backup="$HOME/Library/Application Support/egress-guard/chrome/policies-before.tsv"

if [ ! -f "$backup" ]; then
  echo "Nothing to restore: chrome-policies.sh has not changed anything here."
  exit 0
fi
while IFS=$'\t' read -r name type value; do
  [ -n "$name" ] || continue
  case "$type" in
    absent) defaults delete "$domain" "$name" 2>/dev/null || true; echo "removed   $name" ;;
    boolean) defaults write "$domain" "$name" -bool "$([ "$value" = 1 ] && echo true || echo false)"; echo "restored  $name = $value" ;;
    integer) defaults write "$domain" "$name" -int "$value"; echo "restored  $name = $value" ;;
    *) defaults write "$domain" "$name" -string "$value"; echo "restored  $name = $value" ;;
  esac
done < "$backup"
rm -f "$backup"
echo "Chrome picks this up within about 15 minutes, or at once from chrome://policy › Reload policies."
