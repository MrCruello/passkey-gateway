#!/bin/sh
# Signs the release build. Usage: android/sign.sh <unsigned.apk> <signed.apk>
# Needs ANDROID_HOME, KEYSTORE_BASE64 and KEYSTORE_PASSWORD.
set -eu
umask 077
tools="$ANDROID_HOME/build-tools/37.0.0"
dir=$(mktemp -d)
trap 'rm -r "$dir"' EXIT
printf %s "$KEYSTORE_BASE64" | base64 -d > "$dir/key.jks"
"$tools/zipalign" -c -P 16 4 "$1"
"$tools/apksigner" sign --ks "$dir/key.jks" --ks-key-alias passkey-gateway \
  --ks-pass env:KEYSTORE_PASSWORD --key-pass env:KEYSTORE_PASSWORD --v4-signing-enabled false --out "$2" "$1"
chmod 644 "$2"
"$tools/apksigner" verify --print-certs "$2"
