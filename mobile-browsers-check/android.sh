#!/bin/bash
# Measures how howsmyssl rates the Chrome browser that ships in a Google
# Android emulator image, just before and just after the 2026-12-14 18:00 UTC
# switch. The server is main's code, run on this runner only, with its rating
# clock pinned by HOWSMYSSL_CLOCK. Chrome reaches it as https://localhost:10443
# through adb reverse. tcpdump records every ClientHello on the runner's
# loopback, so the hello Chrome sent is read on the server's side, whether or
# not Chrome accepted the certificate. Nothing here talks to the live site.
#
# Shell again, and I'm sorry: it only runs programs and saves what they
# print. The summary is Python.
#
# Usage: android.sh <checkout of main> <this directory> <out dir> <system image>
set -uo pipefail

SITE=$(cd "$1" && pwd)
CHECK=$(cd "$2" && pwd)
mkdir -p "$3"
OUT=$(cd "$3" && pwd)
IMG=$4
WORK="${RUNNER_TEMP:-/tmp}/mbc"
mkdir -p "$WORK"
CA="$SITE/config/development_ca_cert.pem"
URL='https://localhost:10443/a/check'
CHROME=com.android.chrome
SDKM="$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager"
AVDM="$ANDROID_HOME/cmdline-tools/latest/bin/avdmanager"
ADB="$ANDROID_HOME/platform-tools/adb"
export ANDROID_AVD_HOME="$WORK/avd"
mkdir -p "$ANDROID_AVD_HOME"

# --- SDK packages: no license is accepted here --------------------------------
{
  echo "+ sdkmanager --install emulator platform-tools $IMG"
  "$SDKM" --install emulator platform-tools "$IMG" < /dev/null
  echo "exit $?"
  "$SDKM" --list_installed < /dev/null
} > "$OUT/sdk-install.txt" 2>&1
tail -5 "$OUT/sdk-install.txt"
"$ANDROID_HOME/emulator/emulator" -version > "$OUT/emulator-version.txt" 2>&1

# --- Server from main with the local clock seam, and the helpers -------------
bash "$CHECK/build-server.sh" "$SITE" "$CHECK" "$WORK/howsmyssl" > "$OUT/server-build.txt" 2>&1 \
  || { cat "$OUT/server-build.txt"; echo "server build failed"; exit 1; }
go version > "$OUT/go-version.txt" 2>&1
for t in gocontrol:../android-switch-check/gocontrol/main.go.txt hellocap:hellocap/main.go.txt; do
  n=${t%%:*}; src=${t#*:}
  mkdir -p "$WORK/$n"
  cp "$CHECK/$src" "$WORK/$n/main.go"
  printf 'module %s\n\ngo 1.27.5\n' "$n" > "$WORK/$n/go.mod"
  (cd "$WORK/$n" && go build -o "$WORK/$n.bin" .) || { echo "$n build failed"; exit 1; }
done

# --- Boot (as the 10 December Android check did) ---------------------------------
abi=${IMG##*;}
echo no | "$AVDM" create avd -n sc -k "$IMG" --abi "$abi" -d pixel_6 -f -p "$ANDROID_AVD_HOME/sc.avd" > "$OUT/avd-create.txt" 2>&1 \
  || { cat "$OUT/avd-create.txt"; echo "avd create failed"; exit 1; }
cfg="$ANDROID_AVD_HOME/sc.avd/config.ini"
sed -i -E '/^(disk\.dataPartition\.size|hw\.ramSize|vm\.heapSize)=/d' "$cfg"
printf 'disk.dataPartition.size=8G\nhw.ramSize=4096M\nvm.heapSize=576M\n' >> "$cfg"
# On 10 December the Android 16 QPR2 and 17 images lost their display
# service under swiftshader_indirect, swangle_indirect and guest, and today's
# first run under guest went the same way; this time try without Vulkan.
gpu=swiftshader_indirect
extra=""
case "$IMG" in *android-36.1*|*android-37*) extra="-feature -Vulkan" ;; esac
echo "gpu=$gpu $extra" > "$OUT/gpu.txt"
# The adb server first, so its key exists for the emulator to hand to a
# Play Store image, which otherwise leaves adb unauthorized.
"$ADB" start-server
ls -l "$HOME/.android/" >> "$OUT/gpu.txt" 2>&1
"$ANDROID_HOME/emulator/emulator" -avd sc -no-window -no-audio -no-boot-anim -no-snapshot -wipe-data -partition-size 8192 \
  -gpu $gpu $extra -memory 4096 -camera-back none -camera-front none \
  > "$WORK/emulator.log" 2>&1 &
emu=$!
wait_boot() {
  for _ in $(seq 1 180); do
    [ "$("$ADB" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ] && return 0
    kill -0 $emu 2>/dev/null || return 1
    sleep 5
  done
  return 1
}
if ! wait_boot; then
  echo "emulator did not boot"; tail -40 "$WORK/emulator.log"; kill $emu 2>/dev/null; exit 1
fi
for _ in $(seq 1 60); do "$ADB" shell pm path android 2>/dev/null | grep -q '^package:' && break; sleep 5; done
for _ in $(seq 1 60); do "$ADB" shell am get-started-user-state 0 2>/dev/null | grep -q RUNNING_UNLOCKED && break; sleep 5; done
sleep 20
"$ADB" shell input keyevent 82 >/dev/null 2>&1
"$ADB" shell wm dismiss-keyguard >/dev/null 2>&1

{
  for p in ro.build.version.release ro.build.version.sdk ro.build.version.security_patch \
      ro.build.fingerprint ro.build.type ro.debuggable ro.product.cpu.abi; do
    echo "$p=$("$ADB" shell getprop $p | tr -d '\r')"
  done
  echo "--- packages"
  "$ADB" shell pm list packages --show-versioncode 2>&1 | tr -d '\r' | grep -iE 'conscrypt|webview|chrome|vending'
  echo "--- dumpsys package $CHROME (versions)"
  "$ADB" shell dumpsys package $CHROME 2>&1 | tr -d '\r' | grep -E 'versionName|versionCode|codePath|lastUpdateTime' | head -10
  echo "--- dumpsys webviewupdate"
  "$ADB" shell dumpsys webviewupdate 2>&1 | tr -d '\r' | head -12
} > "$OUT/device.txt" 2>&1

# --- Chrome: skip its first-run screens; trust the dev CA two ways -------------
# The command-line file is read on debuggable images (Google APIs images are);
# --ignore-certificate-errors acts only after the ClientHello is sent, so it
# changes nothing the rating reads. Where root is offered, the dev CA also goes
# into the user CA store, which Chrome on Android honours.
{
  echo "+ adb root"; "$ADB" root; sleep 5; "$ADB" wait-for-device; wait_boot; echo "boot after root: $?"
  echo "+ whoami: $("$ADB" shell whoami | tr -d '\r')"
  flags='_ --disable-fre --no-default-browser-check --no-first-run --ignore-certificate-errors'
  for f in /data/local/tmp/chrome-command-line /data/local/chrome-command-line; do
    "$ADB" shell "echo '$flags' > $f && chmod 644 $f" ; echo "wrote $f: $?"
  done
  "$ADB" shell am set-debug-app --persistent $CHROME; echo "set-debug-app: $?"
  "$ADB" shell pm grant $CHROME android.permission.POST_NOTIFICATIONS 2>&1
  h=$(openssl x509 -in "$CA" -noout -subject_hash_old)
  openssl x509 -in "$CA" -outform PEM > "$WORK/$h.0"
  "$ADB" push "$WORK/$h.0" /data/local/tmp/$h.0
  "$ADB" shell "mkdir -p /data/misc/user/0/cacerts-added && cp /data/local/tmp/$h.0 /data/misc/user/0/cacerts-added/$h.0 && chown system:system /data/misc/user/0/cacerts-added /data/misc/user/0/cacerts-added/$h.0 && chmod 644 /data/misc/user/0/cacerts-added/$h.0 && ls -l /data/misc/user/0/cacerts-added/"
  echo "user CA: $?"
} > "$OUT/chrome-setup.txt" 2>&1
"$ADB" reverse tcp:10443 tcp:10443 > "$OUT/reverse.txt" 2>&1
"$ADB" reverse tcp:8765 tcp:8765 >> "$OUT/reverse.txt" 2>&1
"$ADB" reverse --list >> "$OUT/reverse.txt" 2>&1

python3 -I "$CHECK/resultsrv.py" "$CHECK/probe.html" "$OUT/results" 2> "$OUT/resultsrv.err" &
rsrv=$!

cap_start() { sudo tcpdump -i lo -U -s 0 -w "$1" 'tcp port 10443' > /dev/null 2> "$1.log" & CAP=$!; sleep 1.5; }
# Stop tcpdump by name (sudo did not pass a signal on to it on macOS), wait
# at most 15 seconds, then read the hellos out of the capture.
cap_stop() {
  sleep 1
  sudo pkill -INT -x tcpdump
  for _ in $(seq 1 15); do pgrep -x tcpdump > /dev/null || break; sleep 1; done
  sudo pkill -KILL -x tcpdump 2>/dev/null
  "$WORK/hellocap.bin" pcap "$1" 10443 > "$1-hellos.json" 2> "$1-hellos.err"
}
# A screenshot for the artifact, and the screen's text for the log.
shot() {
  timeout 30 "$ADB" exec-out screencap -p > "$1" 2>/dev/null
  timeout 60 "$ADB" shell uiautomator dump /data/local/tmp/ui.xml > /dev/null 2>&1
  timeout 30 "$ADB" shell cat /data/local/tmp/ui.xml 2>/dev/null | tr -d '\r' \
    | grep -oE '(text|content-desc)="[^"]+"' > "${1%.png}.screen.txt"
}
chrome_open() {
  timeout 30 "$ADB" shell am force-stop $CHROME
  timeout 90 "$ADB" shell am start -W -a android.intent.action.VIEW -d "$1" -n $CHROME/com.google.android.apps.chrome.Main 2>&1 | tr -d '\r'
}

# --- Measure ----------------------------------------------------------------
for label in 1759 1801; do
  case $label in
    1759) clk=2026-12-14T17:59:00Z ;;
    1801) clk=2026-12-14T18:01:00Z ;;
  esac
  dir="$OUT/at-$label"
  mkdir -p "$dir"
  (cd "$SITE" && HOWSMYSSL_CLOCK=$clk HOWSMYSSL_ANSWER_LOG="$dir/answers.jsonl" exec "$WORK/howsmyssl" \
      -httpsAddr=127.0.0.1:10443 -httpAddr=127.0.0.1:10080 -adminAddr=127.0.0.1:4567 -vhost=localhost:10443 \
      > "$dir/server.stdout.log" 2> "$dir/server.stderr.log") &
  srv=$!
  up=0
  for _ in $(seq 1 100); do
    curl -sf -o /dev/null http://127.0.0.1:10080/healthcheck && { up=1; break; }
    sleep 0.2
  done
  [ $up -eq 1 ] || { echo "server did not start for $clk"; kill $srv; exit 1; }

  # 1. Chrome's own network stack, from a page: its answer comes back to us.
  cap_start "$dir/chrome-fetch.pcap"
  for try in 1; do
    tag="chrome-$label-$try"
    chrome_open "http://localhost:8765/probe.html?tag=$tag" >> "$dir/chrome-fetch.am.txt"
    for _ in $(seq 1 30); do [ -s "$OUT/results/$tag.json" ] && break; sleep 2; done
    shot "$dir/chrome-fetch-$try.png"
    [ -s "$OUT/results/$tag.json" ] && { cp "$OUT/results/$tag.json" "$dir/chrome-fetch.json"; break; }
    timeout 30 "$ADB" shell dumpsys activity activities 2>&1 | tr -d '\r' | grep -E 'mResumedActivity|topResumedActivity' >> "$dir/chrome-fetch.am.txt"
  done
  cap_stop "$dir/chrome-fetch.pcap"

  # 2. A plain navigation to the API, for its hello alone.
  cap_start "$dir/chrome-nav.pcap"
  chrome_open "$URL" > "$dir/chrome-nav.am.txt"
  sleep 15
  shot "$dir/chrome-nav.png"
  cap_stop "$dir/chrome-nav.pcap"
  "$ADB" shell am force-stop $CHROME

  # Control: Go's own TLS on the runner, which offers X25519MLKEM768.
  "$WORK/gocontrol.bin" "$URL" "$dir/go-control.json" "$CA" 2> "$dir/go-control.err"
  "$ADB" logcat -d -s chromium:V cr_X509Util:V cr_ChromeTabbedActivity:V > "$dir/logcat.txt" 2>&1
  "$ADB" logcat -c
  kill $srv; wait $srv 2>/dev/null; sleep 1
done

kill $rsrv 2>/dev/null
"$ADB" emu kill > /dev/null 2>&1
sleep 3
kill $emu 2>/dev/null
cp "$WORK/emulator.log" "$OUT/emulator.log.txt" 2>/dev/null
python3 -I "$CHECK/summarize.py" "$OUT" | tee "$OUT/results.txt"
