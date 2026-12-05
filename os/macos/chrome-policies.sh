#!/bin/bash
# Legacy Recommended Chrome reporting/privacy policies, plus an explicit
# generation-only mandatory candidate. The existing apply/revert path is unchanged.
#
#   chrome-policies.sh [apply]   write the policies to the com.google.Chrome user defaults
#   chrome-policies.sh status    show what is set here
#   chrome-policies.sh verify    read chrome://policy and the resulting prefs from a throwaway headless Chrome
#   chrome-policies.sh profiles  read-only: which of your Chrome profiles override a policy with their own setting
#   chrome-policies.sh mobileconfig > x.mobileconfig   Legacy reporting-only profile
#   chrome-policies.sh mobileconfig --tier-a [Tier B options] --output x.mobileconfig   review-only mandatory candidate
#   chrome-policies.sh extension-ids --output ids.txt  read-only installed ID snapshot, no names
#   chrome-policies.sh proxy-fallback-pac              draft PAC, not installed or used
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
  # Third-party cookies off by default in every profile (CookieControlsMode 1 = block third-party; 2, the
  # stock default, blocks them in Incognito only).
  "BlockThirdPartyCookies|bool|true|profile.cookie_controls_mode|1"
  # No connection-failure reports to Google.
  "DomainReliabilityAllowed|bool|false||"
  # Chrome's own ad features. Chrome 158 has removed Topics, Protected Audience ("site-suggested ads"), Shared
  # Storage and Private Aggregation; Attribution Reporting (ad measurement) still parses attributionsrc. The
  # policies are deprecated but still read, so they keep the prefs off and the "ad privacy" prompt away.
  "PrivacySandboxAdTopicsEnabled|bool|false|privacy_sandbox.m1.topics_enabled|false"
  "PrivacySandboxSiteEnabledAdsEnabled|bool|false|privacy_sandbox.m1.fledge_enabled|false"
  "PrivacySandboxAdMeasurementEnabled|bool|false|privacy_sandbox.m1.ad_measurement_enabled|false"
  "PrivacySandboxPromptEnabled|bool|false||"
  # "Make searches and browsing better": no URL of each page visited sent to Google, and no URL-keyed metrics.
  "UrlKeyedAnonymizedDataCollectionEnabled|bool|false|url_keyed_anonymized_data_collection.enabled|false"
  "UrlKeyedMetricsAllowed|bool|false||"
  # No keystrokes from the address bar sent to the search engine for suggestions.
  "SearchSuggestEnabled|bool|false|search.suggest_enabled|false"
  # No DNS prefetch, preconnect or prerender to hosts the page links to before a click (2 = never predict).
  "NetworkPredictionOptions|integer|2|net.network_prediction_options|2"
)
# Usage and crash reports: MetricsReportingEnabled can only be set at Mandatory level, which on macOS needs a
# configuration profile (`chrome-policies.sh mobileconfig`). `profiles` reads whether it is off in Local State.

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
    printf '%-8s %-40s %s\n' "$mark" "$name" "$have"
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

# Read-only: which of your own profiles override a Recommended policy here (their own choice wins).
profiles() {
  local args=(--profiles)
  for entry in "${policies[@]}"; do
    IFS='|' read -r _ _ _ pref expect <<<"$entry"
    [ -n "$pref" ] && args+=("--pref=$pref=$expect")
  done
  node "$here/chrome-policy-check.mjs" "${args[@]}"
}

# A configuration profile for the policies Chrome takes only at Mandatory level, or that a profile's own setting
# overrides: usage and crash reports and URL-keyed collection. Installing it is the owner's choice (System
# Settings asks for the admin password); it changes nothing a page can read. Written to stdout.
mobileconfig() {
  local uuid1 uuid2
  uuid1="$(uuidgen)"; uuid2="$(uuidgen)"
  cat <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadDisplayName</key><string>Egress Guard: Chrome reporting off</string>
  <key>PayloadIdentifier</key><string>local.egress-guard.chrome-reporting</string>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadScope</key><string>User</string>
  <key>PayloadUUID</key><string>$uuid1</string>
  <key>PayloadVersion</key><integer>1</integer>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key><string>com.google.Chrome</string>
      <key>PayloadIdentifier</key><string>local.egress-guard.chrome-reporting.chrome</string>
      <key>PayloadUUID</key><string>$uuid2</string>
      <key>PayloadVersion</key><integer>1</integer>
      <key>MetricsReportingEnabled</key><false/>
      <key>UrlKeyedAnonymizedDataCollectionEnabled</key><false/>
      <key>UrlKeyedMetricsAllowed</key><false/>
    </dict>
  </array>
</dict>
</plist>
PLIST
}

case "${1:-apply}" in
  apply) apply ;;
  status) status ;;
  verify) verify ;;
  profiles) profiles ;;
  mobileconfig)
    shift
    if [ "$#" -eq 0 ]; then mobileconfig; else python3 "$here/chrome-policy-profile.py" "$@"; fi ;;
  extension-ids)
    shift
    python3 "$here/chrome-policy-profile.py" --list-extension-ids "$@" ;;
  proxy-fallback-pac)
    [ "$#" -eq 1 ] || { echo "proxy-fallback-pac takes no arguments" >&2; exit 64; }
    cat <<'PAC'
// Draft only. DIRECT increases availability but can bypass the proxy; not approved for installation.
function FindProxyForURL(url, host) {
  return "PROXY 127.0.0.1:17982; DIRECT";
}
PAC
    ;;
  *) sed -n '2,14p' "$0"; exit 64 ;;
esac
