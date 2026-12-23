#!/usr/bin/env bash
# Notarizes and staples a signed KeySeal.app or disk image:
#
#   helper/packaging/macos/notarize.sh <KeySeal.app | .dmg>
#
# Authenticates with an App Store Connect API key from the environment:
#   APPLE_API_KEY      path to the AuthKey_<id>.p8 file
#   APPLE_API_KEY_ID   its key id
#   APPLE_API_ISSUER   the issuer id
#   NOTARY_WAIT        how long to wait for Apple's answer, 60m by default
# An app is submitted as a zip, since only the app itself can be stapled.
set -euo pipefail

path="$1"
: "${APPLE_API_KEY:?}" "${APPLE_API_KEY_ID:?}" "${APPLE_API_ISSUER:?}"

limit="${NOTARY_WAIT:-60m}"
submission="$path"
if [ -d "$path" ]; then
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  submission="$work/$(basename "$path").zip"
  ditto -c -k --keepParent "$path" "$submission"
fi

auth=(--key "$APPLE_API_KEY" --key-id "$APPLE_API_KEY_ID" --issuer "$APPLE_API_ISSUER")
id="$(xcrun notarytool submit "$submission" "${auth[@]}" --output-format json | plutil -extract id raw -o - -)"
echo "$(basename "$path") is submission $id"
# wait fails on a timeout and on a refusal; info tells them apart.
xcrun notarytool wait "$id" "${auth[@]}" --timeout "$limit" >/dev/null || true
status="$(xcrun notarytool info "$id" "${auth[@]}" --output-format json | plutil -extract status raw -o - -)"
echo "$(basename "$path"): $status"
case "$status" in
  Accepted) ;;
  "In Progress")
    echo "Apple hasn't answered in $limit. Once 'xcrun notarytool info $id' says Accepted, run the failed job again." >&2
    exit 1
    ;;
  *)
    xcrun notarytool log "$id" "${auth[@]}" >&2 || true
    exit 1
    ;;
esac
xcrun stapler staple "$path"
xcrun stapler validate "$path"
