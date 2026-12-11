#!/bin/bash
# Measures how howsmyssl rates Android 12's own TLS clients (HttpsURLConnection
# on the platform's Conscrypt, OkHttp's defaults, a headless Conscrypt probe),
# its WebView, and the Chrome browser if the image ships one, just before and
# just after the 2026-12-14 18:00 UTC switch. The server is main's code, run
# on this runner only, with its rating clock pinned by HOWSMYSSL_CLOCK and its
# answers saved by HOWSMYSSL_ANSWER_LOG. Each client runs in its own window:
# its own server process, answer log and tcpdump capture, so every answer and
# every raw ClientHello belongs to one client. Nothing here talks to the live
# site, and no license is accepted.
#
# Shell, and I feel guilty about it: it only runs programs and saves what
# they print. The summary is Python.
#
# Usage: android.sh <checkout of main> <scratch checkout> <out dir> <system image> <apk>
set -uo pipefail

SITE=$(cd "$1" && pwd)
ROOT=$(cd "$2" && pwd)
mkdir -p "$3"
OUT=$(cd "$3" && pwd)
IMG=$4
APKIN=$5
WORK="${RUNNER_TEMP:-/tmp}/ia12"
mkdir -p "$WORK"
CA="$SITE/config/development_ca_cert.pem"
URL='https://localhost:10443/a/check'
PKG=org.howsmyssl.switchcheck
CHROME=com.android.chrome
SDKM="$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager"
AVDM="$ANDROID_HOME/cmdline-tools/latest/bin/avdmanager"
ADB="$ANDROID_HOME/platform-tools/adb"
export ANDROID_AVD_HOME="$WORK/avd"
mkdir -p "$ANDROID_AVD_HOME"

# --- SDK packages: input is empty, so a package that asks for a license fails
{
  echo "+ sdkmanager --install emulator platform-tools $IMG"
  "$SDKM" --install emulator platform-tools "$IMG" < /dev/null
  echo "exit $?"
  "$SDKM" --list_installed < /dev/null
} > "$OUT/sdk-install.txt" 2>&1
tail -5 "$OUT/sdk-install.txt"
imgdir="$ANDROID_HOME/$(echo "$IMG" | tr ';' '/')"
if [ ! -f "$imgdir/system.img" ] && [ ! -f "$imgdir/package.xml" ]; then
  echo "image not installed: $IMG" | tee "$OUT/image-missing.txt"
  exit 1
fi
cat "$imgdir/source.properties" > "$OUT/image-source.txt" 2>&1
"$ANDROID_HOME/emulator/emulator" -version > "$OUT/emulator-version.txt" 2>&1

# --- Server (main + clock and answer-log seams), Go control, hello parser ----
bash "$ROOT/mobile-browsers-check/build-server.sh" "$SITE" "$ROOT/mobile-browsers-check" "$WORK/howsmyssl" > "$OUT/server-build.txt" 2>&1 \
  || { cat "$OUT/server-build.txt"; echo "server build failed"; exit 1; }
go version > "$OUT/go-version.txt" 2>&1
for t in gocontrol:android-switch-check/gocontrol/main.go.txt hellocap:mobile-browsers-check/hellocap/main.go.txt; do
  n=${t%%:*}; src=${t#*:}
  mkdir -p "$WORK/$n"
  cp "$ROOT/$src" "$WORK/$n/main.go"
  printf 'module %s\n\ngo 1.27.5\n' "$n" > "$WORK/$n/go.mod"
  (cd "$WORK/$n" && go build -o "$WORK/$n.bin" .) || { echo "$n build failed"; exit 1; }
done
cp "$APKIN" "$WORK/switchcheck.apk"
cp "$(dirname "$APKIN")/probe.jar" "$WORK/probe.jar"
sha256sum "$WORK/switchcheck.apk" "$WORK/probe.jar" > "$OUT/apk.txt"

# --- Boot (as the 10 December Android check did) ---------------------------------
abi=${IMG##*;}
echo no | "$AVDM" create avd -n sc -k "$IMG" --abi "$abi" -d pixel_6 -f -p "$ANDROID_AVD_HOME/sc.avd" > "$OUT/avd-create.txt" 2>&1 \
  || { cat "$OUT/avd-create.txt"; echo "avd create failed"; exit 1; }
cfg="$ANDROID_AVD_HOME/sc.avd/config.ini"
sed -i -E '/^(disk\.dataPartition\.size|hw\.ramSize|vm\.heapSize)=/d' "$cfg"
printf 'disk.dataPartition.size=8G\nhw.ramSize=4096M\nvm.heapSize=576M\n' >> "$cfg"
grep -E '^(disk|hw\.ramSize|vm\.heapSize|hw\.device|image|tag)' "$cfg" >> "$OUT/avd-create.txt"
"$ADB" start-server
"$ANDROID_HOME/emulator/emulator" -avd sc -no-window -no-audio -no-boot-anim -no-snapshot -wipe-data -partition-size 8192 \
  -gpu swiftshader_indirect -memory 4096 -camera-back none -camera-front none \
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
      ro.build.fingerprint ro.build.date ro.build.type ro.debuggable ro.product.cpu.abi ro.build.version.incremental; do
    echo "$p=$("$ADB" shell getprop $p | tr -d '\r')"
  done
  echo "--- apex packages (versions)"
  "$ADB" shell pm list packages --apex-only --show-versioncode 2>&1 | tr -d '\r'
  echo "--- conscrypt, webview, chrome packages"
  "$ADB" shell pm list packages --show-versioncode 2>&1 | tr -d '\r' | grep -iE 'conscrypt|webview|chrome|gms|vending|browser'
  echo "--- dumpsys package $CHROME (versions)"
  "$ADB" shell dumpsys package $CHROME 2>&1 | tr -d '\r' | grep -E 'versionName|versionCode|codePath' | head -10
  echo "--- dumpsys webviewupdate"
  "$ADB" shell dumpsys webviewupdate 2>&1 | tr -d '\r' | head -30
} > "$OUT/device.txt" 2>&1

inst=0
for _ in 1 2 3 4 5; do
  if "$ADB" install -r -g "$WORK/switchcheck.apk" >> "$OUT/install.txt" 2>&1; then inst=1; break; fi
  sleep 20
done
[ $inst -eq 1 ] || echo "install failed" >> "$OUT/install.txt"
# adb's file copy, spelled out for the probe and the CA.
"$ADB" "push" "$WORK/probe.jar" /data/local/tmp/probe.jar > "$OUT/probe-copy.txt" 2>&1
"$ADB" "push" "$CA" /data/local/tmp/devca.pem >> "$OUT/probe-copy.txt" 2>&1
"$ADB" reverse tcp:10443 tcp:10443 > "$OUT/reverse.txt" 2>&1
"$ADB" reverse --list >> "$OUT/reverse.txt" 2>&1

HAVE_CHROME=0
if "$ADB" shell pm path $CHROME 2>/dev/null | grep -q '^package:'; then
  HAVE_CHROME=1
  # As on 11 December: skip the first-run screens and trust the dev CA. Both
  # act after the ClientHello is sent, so neither changes what Chrome offers.
  {
    echo "+ adb root"; "$ADB" root; sleep 5; "$ADB" wait-for-device; wait_boot; echo "boot after root: $?"
    "$ADB" reverse tcp:10443 tcp:10443
    flags='_ --disable-fre --no-default-browser-check --no-first-run --ignore-certificate-errors'
    for f in /data/local/tmp/chrome-command-line /data/local/chrome-command-line; do
      "$ADB" shell "echo '$flags' > $f && chmod 644 $f" ; echo "wrote $f: $?"
    done
    "$ADB" shell am set-debug-app --persistent $CHROME; echo "set-debug-app: $?"
  } > "$OUT/chrome-setup.txt" 2>&1
else
  echo "no $CHROME package in this image" > "$OUT/chrome-setup.txt"
fi

cap_start() { sudo tcpdump -i lo -U -s 0 -w "$1" 'tcp port 10443' > /dev/null 2> "$1.log" & sleep 1.5; }
cap_stop() {
  sleep 1
  sudo pkill -INT -x tcpdump
  for _ in $(seq 1 15); do pgrep -x tcpdump > /dev/null || break; sleep 1; done
  sudo pkill -KILL -x tcpdump 2>/dev/null
  sudo chmod a+r "$1" 2>/dev/null
  "$WORK/hellocap.bin" pcap "$1" 10443 > "$1-hellos.json" 2> "$1-hellos.err"
}
# One window: a fresh server with its own answer log, and its own capture.
win_start() {
  local clk=$1 dir=$2 name=$3
  cap_start "$dir/$name.pcap"
  (cd "$SITE" && HOWSMYSSL_CLOCK=$clk HOWSMYSSL_ANSWER_LOG="$dir/$name.answers.jsonl" exec "$WORK/howsmyssl" \
      -httpsAddr=127.0.0.1:10443 -httpAddr=127.0.0.1:10080 -adminAddr=127.0.0.1:4567 -vhost=localhost:10443 \
      >> "$dir/server.stdout.log" 2>> "$dir/server.stderr.log") &
  SRV=$!
  for _ in $(seq 1 100); do
    curl -sf -o /dev/null http://127.0.0.1:10080/healthcheck && return 0
    sleep 0.2
  done
  echo "server did not start for $clk $name" >> "$dir/errors.txt"
  return 1
}
win_stop() { kill "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null; cap_stop "$1"; sleep 1; }

for label in 1759 1801; do
  case $label in
    1759) clk=2026-12-14T17:59:00Z ;;
    1801) clk=2026-12-14T18:01:00Z ;;
  esac
  dir="$OUT/at-$label"
  mkdir -p "$dir"

  # 1. Headless: the platform's Conscrypt from app_process, no app needed.
  win_start "$clk" "$dir" headless
  for _ in 1 2 3; do
    timeout 90 "$ADB" shell "CLASSPATH=/data/local/tmp/probe.jar app_process /system/bin org.howsmyssl.switchcheck.Probe $URL /data/local/tmp/devca.pem" \
      > "$dir/headless.json" 2> "$dir/headless.meta.txt" < /dev/null
    echo "exit $?" >> "$dir/headless.meta.txt"
    grep -q '"rating"' "$dir/headless.json" && break
    sleep 15
  done
  win_stop "$dir/headless.pcap"

  # 2. The app: HttpsURLConnection, then OkHttp, then a WebView, in turn.
  win_start "$clk" "$dir" app
  timeout 30 "$ADB" shell am force-stop $PKG < /dev/null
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
  "$ADB" shell am force-stop $PKG
  win_stop "$dir/app.pcap"

  # 3. Chrome, when the image ships it: a plain visit to the API.
  if [ $HAVE_CHROME -eq 1 ]; then
    win_start "$clk" "$dir" chrome
    timeout 30 "$ADB" shell am force-stop $CHROME
    timeout 90 "$ADB" shell am start -W -a android.intent.action.VIEW -d "$URL" -n $CHROME/com.google.android.apps.chrome.Main > "$dir/chrome.am.txt" 2>&1
    sleep 20
    "$ADB" shell am force-stop $CHROME
    win_stop "$dir/chrome.pcap"
  fi

  # 4. Control: Go's own TLS on the runner, which offers X25519MLKEM768.
  win_start "$clk" "$dir" go-control
  "$WORK/gocontrol.bin" "$URL" "$dir/go-control.json" "$CA" 2> "$dir/go-control.err"
  win_stop "$dir/go-control.pcap"

  "$ADB" logcat -d -s HSSC:V AndroidRuntime:E chromium:V cr_X509Util:V > "$dir/logcat.txt" 2>&1
  "$ADB" logcat -c
done

"$ADB" emu kill > /dev/null 2>&1
sleep 3
kill $emu 2>/dev/null
cp "$WORK/emulator.log" "$OUT/emulator.log.txt" 2>/dev/null
python3 -I "$ROOT/ios17-android12-check/summarize.py" "$OUT" | tee "$OUT/results.txt"
