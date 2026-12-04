#!/bin/bash
# Chrome policies that cut fingerprinting and tracking exposure without making this Chrome rarer than a stock
# Chrome on the wire: no user-agent, client-hint, header or JS-feature changes. Idempotent.
#
#   chrome-policies.sh [apply]   write the policies to the com.google.Chrome user defaults
#   chrome-policies.sh status    show what is set here
#   chrome-policies.sh verify    read chrome://policy and the resulting prefs from a throwaway headless Chrome
#
# Undo with chrome-policies-revert.sh. Why each policy is here, and why others are not: README.md.
#
# Chrome on macOS loads values in the com.google.Chrome user defaults at Recommended level
# (policy_loader_mac.mm). They become the default for each pref: a profile's own setting, or an extension
# such as Egress Guard's optional controls, still wins. That is the same route the policies already on this
# Mac use.
set -euo pipefail

domain="com.google.Chrome"
here="$(cd "$(dirname "$0")" && pwd)"
state_dir="$HOME/Library/Application Support/egress-guard/chrome"
backup="$state_dir/policies-before.tsv"

# name|type|value|pref it sets|value of that pref. Checked against Chromium's policy_definitions, Dec 2026.
policies=(
  # WebRTC gathers candidates only on the default route's public interface: no local addresses, and no
  # Mullvad tunnel address, even on sites granted camera or microphone access.
  "WebRtcIPHandling|string|default_public_interface_only|webrtc.ip_handling_policy|\"default_public_interface_only\""
  # Third-party cookies off by default in every profile (CookieControlsMode 1 = block third-party; 2, the
  # stock default, blocks them in Incognito only).
  "BlockThirdPartyCookies|bool|true|profile.cookie_controls_mode|1"
  # PaymentRequest.canMakePayment() stops revealing whether payment methods are saved.
  "PaymentMethodQueryEnabled|bool|false|payments.can_make_payment_enabled|false"
  # No connection-failure reports to Google.
  "DomainReliabilityAllowed|bool|false||"
)

# How `defaults read` prints a value of this type.
printed() { if [ "$1" = bool ]; then [ "$2" = true ] && echo 1 || echo 0; else echo "$2"; fi; }

current() { defaults read "$domain" "$1" 2>/dev/null; }

apply() {
  mkdir -p "$state_dir"
  touch "$backup"
  for entry in "${policies[@]}"; do
    IFS='|' read -r name type value _ _ <<<"$entry"
    # Record the value before the first change, once, so the revert restores exactly that.
    if ! grep -q "^$name	" "$backup"; then
      if before="$(current "$name")"; then
        printf '%s\t%s\t%s\n' "$name" "$(defaults read-type "$domain" "$name" | awk '{print $NF}')" "$before" >> "$backup"
      else
        printf '%s\tabsent\t\n' "$name" >> "$backup"
      fi
    fi
    if [ "$(current "$name" || true)" = "$(printed "$type" "$value")" ]; then
      echo "already set  $name = $value"
    else
      defaults write "$domain" "$name" "-$type" "$value"
      echo "set          $name = $value"
    fi
  done
  echo
  echo "Chrome reloads policies within about 15 minutes, or at once from chrome://policy › Reload policies."
}

status() {
  for entry in "${policies[@]}"; do
    IFS='|' read -r name type value _ _ <<<"$entry"
    have="$(current "$name" || echo "(not set)")"
    mark="differs"
    [ "$have" = "$(printed "$type" "$value")" ] && mark="ok"
    printf '%-8s %-26s %s\n' "$mark" "$name" "$have"
  done
}

verify() {
  local args=()
  for entry in "${policies[@]}"; do
    IFS='|' read -r name _ _ pref expect <<<"$entry"
    args+=("$name")
    [ -n "$pref" ] && args+=("--pref=$pref=$expect")
  done
  node "$here/chrome-policy-check.mjs" "${args[@]}"
}

case "${1:-apply}" in
  apply) apply ;;
  status) status ;;
  verify) verify ;;
  *) sed -n '2,9p' "$0"; exit 64 ;;
esac
