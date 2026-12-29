#!/bin/sh
# Compiles the Go gateway into android/app/libs/gateway.aar.
# Usage: android/build-gateway.sh [targets]; needs ANDROID_HOME and ANDROID_NDK_HOME.
set -eu
cd "$(dirname "$0")/.."
tools=$(mktemp -d)
trap 'rm -r "$tools"' EXIT
go build -o "$tools/" golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind
mkdir -p android/app/libs
PATH="$tools:$PATH" gomobile bind -target "${1:-android/arm64,android/amd64}" -androidapi 28 \
  -trimpath -ldflags "-s -w" -javapkg io.github.mrcruello.passkeygateway.go \
  -o android/app/libs/gateway.aar ./mobile
