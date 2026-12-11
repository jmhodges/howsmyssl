#!/bin/bash
# Measures how howsmyssl rates Android's own TLS clients just before and just
# after the 2026-12-14 18:00 UTC switch. The server is main's code, run on
# this runner only, with its rating clock pinned by HOWSMYSSL_CLOCK. An
# Android emulator on the same runner reaches it as https://localhost:10443
# through adb reverse, so the development certificate's name matches.
# Nothing here talks to the live site.
#
# Yes, this is shell, and I feel a bit bad about it. It only runs programs
# and saves what they print; the summary table is Python.
#
# Usage: measure.sh <checkout of main> <this directory> <out dir> <system image> [prebuilt apk]
set -uo pipefail

SITE=$(cd "$1" && pwd)
CHECK=$(cd "$2" && pwd)
mkdir -p "$3"
OUT=$(cd "$3" && pwd)
IMG=$4
WORK="${RUNNER_TEMP:-/tmp}/asc"
mkdir -p "$WORK"
CA="$SITE/config/development_ca_cert.pem"
URL='https://localhost:10443/a/check'
PKG=org.howsmyssl.switchcheck
SDKM="$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager"
AVDM="$ANDROID_HOME/cmdline-tools/latest/bin/avdmanager"
ADB="$ANDROID_HOME/platform-tools/adb"
export ANDROID_AVD_HOME="$WORK/avd"
mkdir -p "$ANDROID_AVD_HOME"

# --- SDK packages ---------------------------------------------------------
# No license is accepted here: this only works if the runner image's own
# accepted licenses already cover these packages.
{
  echo "+ sdkmanager --install emulator platform-tools build-tools;36.0.0 platforms;android-36 $IMG"
  "$SDKM" --install emulator platform-tools "build-tools;36.0.0" "platforms;android-36" "$IMG" < /dev/null
  echo "exit $?"
  "$SDKM" --list_installed < /dev/null
} > "$OUT/sdk-install.txt" 2>&1
tail -5 "$OUT/sdk-install.txt"
"$ANDROID_HOME/emulator/emulator" -version > "$OUT/emulator-version.txt" 2>&1

# --- Build the server from main, with the local clock seam -----------------
cp "$CHECK/../windows-switch-check/zz_clock_env.go.txt" "$SITE/zz_clock_env.go"
(cd "$SITE" && go build -mod=vendor -o "$WORK/howsmyssl" .) || { echo "server build failed"; exit 1; }
rm "$SITE/zz_clock_env.go"
go version > "$OUT/go-version.txt" 2>&1

mkdir -p "$WORK/gocontrol"
cp "$CHECK/gocontrol/main.go.txt" "$WORK/gocontrol/main.go"
printf 'module gocontrol\n\ngo 1.27.5\n' > "$WORK/gocontrol/go.mod"
(cd "$WORK/gocontrol" && go build -o "$WORK/gocontrol.bin" .) || { echo "go control build failed"; exit 1; }

# --- Build the test app -------------------------------------------------------
java -version > "$OUT/java-version.txt" 2>&1
if [ -n "${5:-}" ]; then
  cp "$5" "$WORK/switchcheck.apk"
  cp "$(dirname "$5")/probe.jar" "$WORK/probe.jar"
  sha256sum "$WORK/switchcheck.apk" "$WORK/probe.jar" > "$OUT/apk-build.txt"
else
  bash "$CHECK/build-apk.sh" "$CHECK" "$CA" "$WORK/apk" "$WORK/switchcheck.apk" > "$OUT/apk-build.txt" 2>&1 \
    || { cat "$OUT/apk-build.txt"; echo "apk build failed"; exit 1; }
fi

# --- Boot the emulator ------------------------------------------------------
abi=${IMG##*;}
echo no | "$AVDM" create avd -n sc -k "$IMG" --abi "$abi" -d pixel_6 -f -p "$ANDROID_AVD_HOME/sc.avd" > "$OUT/avd-create.txt" 2>&1 \
  || { cat "$OUT/avd-create.txt"; echo "avd create failed"; exit 1; }
# Newer images need more than avdmanager's bare defaults (800M of data,
# 96M of RAM, a 64M heap): the first Android 16 QPR and 17 runs ran out of
# room and their system server never settled.
cfg="$ANDROID_AVD_HOME/sc.avd/config.ini"
sed -i -E '/^(disk\.dataPartition\.size|hw\.ramSize|vm\.heapSize)=/d' "$cfg"
printf 'disk.dataPartition.size=8G\nhw.ramSize=4096M\nvm.heapSize=576M\n' >> "$cfg"
grep -E '^(disk|hw\.ramSize|vm\.heapSize|hw\.device|hw\.lcd|image)' "$cfg" >> "$OUT/avd-create.txt"
"$ANDROID_HOME/emulator/emulator" -list-avds >> "$OUT/avd-create.txt" 2>&1
ls -la "$ANDROID_AVD_HOME" >> "$OUT/avd-create.txt" 2>&1
# On the Android 16 QPR2 and 17 images, SurfaceFlinger died under
# swiftshader_indirect and swangle_indirect, taking the system server with
# it; try rendering inside the guest instead.
gpu=swiftshader_indirect
case "$IMG" in *android-36.1*|*android-37*) gpu=guest ;; esac
echo "gpu=$gpu" > "$OUT/gpu.txt"
"$ANDROID_HOME/emulator/emulator" -avd sc -no-window -no-audio -no-boot-anim -no-snapshot -wipe-data -partition-size 8192 \
  -gpu $gpu -memory 4096 -camera-back none -camera-front none \
  > "$OUT/emulator.log" 2>&1 &
emu=$!
"$ADB" start-server
booted=0
for _ in $(seq 1 180); do
  if [ "$("$ADB" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ]; then booted=1; break; fi
  if ! kill -0 $emu 2>/dev/null; then break; fi
  sleep 5
done
if [ $booted -ne 1 ]; then
  echo "emulator did not boot"; tail -40 "$OUT/emulator.log"; kill $emu 2>/dev/null; exit 1
fi
# sys.boot_completed can come before the package service answers.
for _ in $(seq 1 60); do
  "$ADB" shell pm path android 2>/dev/null | grep -q '^package:' && break
  sleep 5
done
# And the user must be unlocked before an ordinary app's activity resolves.
for _ in $(seq 1 60); do
  "$ADB" shell am get-started-user-state 0 2>/dev/null | grep -q RUNNING_UNLOCKED && break
  sleep 5
done
"$ADB" shell am get-started-user-state 0 > "$OUT/user-state.txt" 2>&1
sleep 20
"$ADB" shell input keyevent 82 >/dev/null 2>&1
"$ADB" shell wm dismiss-keyguard >/dev/null 2>&1

{
  for p in ro.build.version.release ro.build.version.sdk ro.build.version.security_patch \
      ro.build.fingerprint ro.build.date ro.product.cpu.abi ro.build.version.incremental; do
    echo "$p=$("$ADB" shell getprop $p | tr -d '\r')"
  done
  echo "--- apex packages (versions)"
  "$ADB" shell pm list packages --apex-only --show-versioncode 2>&1 | tr -d '\r'
  echo "--- conscrypt and webview packages"
  "$ADB" shell pm list packages --show-versioncode 2>&1 | tr -d '\r' | grep -iE 'conscrypt|webview|chrome|gms|vending'
  echo "--- dumpsys package com.google.android.conscrypt (versionName lines)"
  "$ADB" shell dumpsys package com.google.android.conscrypt 2>&1 | tr -d '\r' | grep -iE 'version|apex' | head -10
  echo "--- dumpsys webviewupdate"
  "$ADB" shell dumpsys webviewupdate 2>&1 | tr -d '\r' | head -30
} > "$OUT/device.txt" 2>&1

inst=0
for _ in 1 2 3 4 5; do
  if "$ADB" install -r -g "$WORK/switchcheck.apk" >> "$OUT/install.txt" 2>&1; then inst=1; break; fi
  sleep 20
done
if [ $inst -ne 1 ]; then
  echo "install failed"
  "$ADB" logcat -d -b crash > "$OUT/crash-buffer.txt" 2>&1
  "$ADB" logcat -d | grep -iE 'system_server|watchdog|FATAL EXCEPTION IN SYSTEM|OutOfMemory' | tail -80 > "$OUT/system-server.txt" 2>&1
fi
{
  echo "--- resolve-activity"
  "$ADB" shell cmd package resolve-activity --brief -n $PKG/.MainActivity
  echo "--- dumpsys package (head)"
  "$ADB" shell dumpsys package $PKG | head -80
  echo "--- user state"
  "$ADB" shell am get-started-user-state 0
} > "$OUT/package-state.txt" 2>&1
"$ADB" push "$WORK/probe.jar" /data/local/tmp/probe.jar > "$OUT/probe-copy.txt" 2>&1
"$ADB" push "$CA" /data/local/tmp/devca.pem >> "$OUT/probe-copy.txt" 2>&1
"$ADB" reverse tcp:10443 tcp:10443 > "$OUT/reverse.txt" 2>&1
"$ADB" reverse --list >> "$OUT/reverse.txt" 2>&1

# --- Measure ----------------------------------------------------------------
for label in 1759 1801; do
  case $label in
    1759) clk=2026-12-14T17:59:00Z ;;
    1801) clk=2026-12-14T18:01:00Z ;;
  esac
  dir="$OUT/at-$label"
  mkdir -p "$dir"
  (cd "$SITE" && HOWSMYSSL_CLOCK=$clk exec "$WORK/howsmyssl" \
      -httpsAddr=127.0.0.1:10443 -httpAddr=127.0.0.1:10080 -adminAddr=127.0.0.1:4567 -vhost=localhost:10443 \
      > "$dir/server.stdout.log" 2> "$dir/server.stderr.log") &
  srv=$!
  up=0
  for _ in $(seq 1 100); do
    if curl -sf -o /dev/null http://127.0.0.1:10080/healthcheck; then up=1; break; fi
    sleep 0.2
  done
  if [ $up -ne 1 ]; then echo "server did not start for $clk"; kill $srv; exit 1; fi

  # Headless: the platform's Conscrypt from app_process, no app needed.
  for _ in 1 2 3; do
    timeout 90 "$ADB" shell "CLASSPATH=/data/local/tmp/probe.jar app_process /system/bin org.howsmyssl.switchcheck.Probe $URL /data/local/tmp/devca.pem" \
      > "$dir/headless.json" 2> "$dir/headless.meta.txt" < /dev/null
    echo "exit $?" >> "$dir/headless.meta.txt"
    grep -q '"rating"' "$dir/headless.json" && break
    sleep 15
  done

  timeout 30 "$ADB" shell am force-stop $PKG < /dev/null
  timeout 30 "$ADB" shell run-as $PKG sh -c "'rm -f files/$label-*'" > /dev/null 2>&1
  for _ in 1 2 3; do
    timeout 90 "$ADB" shell am start -W -n $PKG/.MainActivity --es tag $label >> "$dir/am-start.txt" 2>&1
    grep -q "^Error" "$dir/am-start.txt" || break
    sleep 15
  done
  done_=0
  for _ in $(seq 1 90); do
    if "$ADB" shell run-as $PKG ls files/ 2>/dev/null | tr -d '\r' | grep -qx "$label-done"; then done_=1; break; fi
    sleep 2
  done
  [ $done_ -eq 1 ] || echo "app did not finish for $clk" > "$dir/app-timeout.txt"
  for f in env.txt https.json https.meta.txt okhttp.json okhttp.meta.txt webview.json webview.meta.txt; do
    "$ADB" shell run-as $PKG cat "files/$label-$f" 2>&1 | tr -d '\r' > "$dir/$f"
  done
  "$ADB" logcat -d -s HSSC:V AndroidRuntime:E chromium:V cr_X509Util:V > "$dir/logcat.txt" 2>&1
  "$ADB" logcat -c

  # Control: Go's own TLS on the runner, which offers X25519MLKEM768.
  "$WORK/gocontrol.bin" "$URL" "$dir/go-control.json" "$CA" 2> "$dir/go-control.err"

  "$ADB" shell am force-stop $PKG
  kill $srv
  wait $srv 2>/dev/null
  sleep 1
done

"$ADB" emu kill > /dev/null 2>&1
sleep 3
kill $emu 2>/dev/null

python3 -I "$CHECK/summarize.py" "$OUT" | tee "$OUT/results.txt"
