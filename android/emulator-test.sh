#!/bin/bash
# Runs the app's tests on a connected throwaway emulator, then checks what a
# test inside the app cannot: that the gateway outlives the app and a reboot.
set -euo pipefail
cd "$(dirname "$0")"
app=io.github.mrcruello.passkeygateway

fail() {
  echo "FAILED: $1"
  adb logcat -d | grep -E "AndroidRuntime|DEBUG  |GoLog|ActivityManager.*$app|ForegroundService|TestRunner|NotificationService|Shedding" | tail -200
  exit 1
}
answers() { [ "$(curl -s -m 5 -o /dev/null -w '%{http_code}' -H 'Host: auth.example.com' http://127.0.0.1:17000/login)" = 200 ]; }
wait_for() { for _ in $(seq 60); do answers && return; sleep 2; done; return 1; }

adb install -r app/build/outputs/apk/debug/app-debug.apk
adb install -r app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
adb logcat -c
rm -f result.txt
# The Go tests for sign-in, access and proxying, built by CI for the emulator.
adb push web.test /data/local/tmp/web.test > /dev/null
adb shell "cd /data/local/tmp && TMPDIR=/data/local/tmp ./web.test -test.v" > go.txt || { cat go.txt; fail "Go tests"; }
grep -E '^(---|PASS|ok)' go.txt

# Separately, because both use the one gateway that a process can run.
for class in GatewayTest AppTest; do
  adb shell am instrument -w -e class "$app.$class" "$app.test/androidx.test.runner.AndroidJUnitRunner" | tee -a result.txt
done
adb exec-out run-as "$app" tar -c -C files shots 2>/dev/null | tar -x || echo "no screenshots"
[ "$(grep -c '^OK (' result.txt)" = 2 ] || fail "tests in the app"

# Opening the app again starts the gateway that the tests set up.
adb forward tcp:17000 tcp:7000
adb shell am start -W -n "$app/.MainActivity"
wait_for || fail "the gateway does not start with the app"
shows() { # uiautomator itself fails now and then
  for _ in $(seq 10); do
    sleep 2
    adb shell "rm -f /sdcard/ui.xml; uiautomator dump /sdcard/ui.xml > /dev/null 2>&1; cat /sdcard/ui.xml 2> /dev/null" | grep -q "text=\"$1\"" && return
  done
  return 1
}
shows Running || fail "the app does not show that the gateway runs"
adb exec-out screencap -p > shots/7-reopened.png

# Swiping the app away leaves it running.
adb shell input keyevent KEYCODE_HOME
# "am stack remove" takes the id in the heading above the app's entry, and says nothing if it is wrong.
stack=$(adb shell am stack list | awk -v app="$app/" '/^ *(Stack|RootTask) id=/ { split($2, a, "="); id = a[2] } index($0, app) { print id; exit }')
adb shell am stack remove "$stack"
sleep 20
if adb shell dumpsys activity activities | grep -E "Hist .*$app/"; then fail "the app was not closed"; fi
echo "OK: the app is closed"
answers || fail "the gateway stopped with the app"
adb shell cmd statusbar expand-notifications; sleep 2
adb exec-out screencap -p > shots/8-notification.png
adb shell cmd statusbar collapse

# A reboot starts it again, with its data, without opening the app.
adb reboot
sleep 10
adb wait-for-device
until [ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ]; do sleep 2; done
adb forward tcp:17000 tcp:7000
wait_for || fail "the gateway does not start after a reboot"
echo "OK: the gateway survives closing the app and a reboot"
