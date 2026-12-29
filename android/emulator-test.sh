#!/bin/sh
# Runs the app's tests on a connected throwaway emulator.
set -eu
cd "$(dirname "$0")"
app=io.github.mrcruello.passkeygateway
adb install -r app/build/outputs/apk/debug/app-debug.apk
adb install -r app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
adb logcat -c
adb shell am instrument -w "$app.test/androidx.test.runner.AndroidJUnitRunner" | tee result.txt
if ! grep -q '^OK (' result.txt; then
  adb logcat -d | grep -E "AndroidRuntime|DEBUG|GoLog|$app" | tail -150
  exit 1
fi
