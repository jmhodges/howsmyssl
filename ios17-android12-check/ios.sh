#!/bin/bash
# Measures how howsmyssl rates iOS's own TLS clients (URLSession,
# Network.framework, a WKWebView) and Safari in this macOS runner's iOS
# simulators, for the iOS versions asked for, just before and just after the
# 2026-12-14 18:00 UTC switch. A runtime the image lacks is fetched with
# Xcode's own download command when DOWNLOAD names it. The server is main's
# code, run on this runner only, with its rating clock pinned and its answers
# saved. Each client runs in its own window (its own server process, answer
# log and tcpdump capture), so every answer and raw ClientHello belongs to one
# client. Nothing here talks to the live site.
#
# Shell, and yes, I'm sorry about it: it only runs programs and saves what
# they print. Picking runtimes and the summary are Python.
#
# Usage: WANT="17 16 26.3" DOWNLOAD="17.5" ios.sh <checkout of main> <scratch checkout> <out dir>
set -uo pipefail

SITE=$(cd "$1" && pwd)
ROOT=$(cd "$2" && pwd)
mkdir -p "$3"
OUT=$(cd "$3" && pwd)
WORK="${RUNNER_TEMP:-/tmp}/ia12"
mkdir -p "$WORK"
CA="$SITE/config/development_ca_cert.pem"
URL='https://localhost:10443/a/check'
ARCH=$(uname -m)
ANCHOR=$(openssl x509 -in "$CA" -outform der | base64 | tr -d '\n')
SAFARI=com.apple.mobilesafari
WANT=${WANT:-17}
DOWNLOAD=${DOWNLOAD:-}

limit() { local s=$1; shift; perl -e 'alarm shift; exec @ARGV' "$s" "$@"; }

# --- The machine --------------------------------------------------------------
{
  sw_vers
  echo "uname: $(uname -a)"
  echo "ImageOS: ${ImageOS:-}"
  echo "ImageVersion: ${ImageVersion:-}"
  echo "--- disk"
  df -h /
} > "$OUT/macos.txt" 2>&1
{ xcodebuild -version; echo "selected: $(xcode-select -p)"; echo "iOS simulator SDK: $(xcrun --sdk iphonesimulator --show-sdk-version)"; ls -d /Applications/Xcode*.app; } > "$OUT/xcode.txt" 2>&1
xcrun simctl list runtimes > "$OUT/simctl-runtimes-before.txt" 2>&1

# --- Fetch a runtime the image lacks, with Xcode's own command ------------------
for v in $DOWNLOAD; do
  if grep -qE "^iOS $v " "$OUT/simctl-runtimes-before.txt"; then
    echo "iOS $v already here" >> "$OUT/download.txt"
    continue
  fi
  free=$(df -g / | awk 'NR==2 {print $4}')
  echo "free before iOS $v: ${free}G" >> "$OUT/download.txt"
  if [ "${free:-0}" -lt 30 ] && [ -d "$HOME/Library/Android/sdk" ]; then
    # This job never uses the Android SDK; its room is worth more here.
    rm -rf "$HOME/Library/Android/sdk"
    echo "removed the unused Android SDK; free now $(df -g / | awk 'NR==2 {print $4}')G" >> "$OUT/download.txt"
  fi
  ok=0
  for x in "$(xcode-select -p | sed 's|/Contents/Developer$||')" $(ls -d /Applications/Xcode_*.app 2>/dev/null | sort -rV); do
    [ -d "$x" ] || continue
    echo "+ $(basename "$x"): xcodebuild -downloadPlatform iOS -buildVersion $v  ($(date -u +%T))" >> "$OUT/download.txt"
    DEVELOPER_DIR="$x/Contents/Developer" limit 3000 xcodebuild -downloadPlatform iOS -buildVersion "$v" > "$WORK/dl.log" 2>&1
    rc=$?
    # Its progress lines are many; keep the start, the end and any error.
    { head -15 "$WORK/dl.log"; echo "..."; grep -iE "error|fail|denied|not found|unsupported" "$WORK/dl.log" | head -20; tail -15 "$WORK/dl.log"; echo "exit $rc at $(date -u +%T)"; } >> "$OUT/download.txt"
    if [ $rc -eq 0 ]; then ok=1; break; fi
  done
  echo "iOS $v download: $([ $ok = 1 ] && echo ok || echo FAILED)" >> "$OUT/download.txt"
done
xcrun simctl list runtimes > "$OUT/simctl-runtimes.txt" 2>&1
xcrun simctl list runtimes -j > "$WORK/runtimes.json" 2>/dev/null
xcrun simctl list devices available -j > "$WORK/devices.json" 2>/dev/null
df -h / >> "$OUT/macos.txt" 2>&1

# --- Server (main + clock and answer-log seams), Go control, hello parser ----
bash "$ROOT/mobile-browsers-check/build-server.sh" "$SITE" "$ROOT/mobile-browsers-check" "$WORK/howsmyssl" > "$OUT/server-build.txt" 2>&1 \
  || { cat "$OUT/server-build.txt"; echo "server build failed"; exit 1; }
go version > "$OUT/go-version.txt" 2>&1
for t in gocontrol:macos-switch-check/gocontrol/main.go.txt hellocap:mobile-browsers-check/hellocap/main.go.txt; do
  n=${t%%:*}; src=${t#*:}
  mkdir -p "$WORK/$n"
  cp "$ROOT/$src" "$WORK/$n/main.go"
  printf 'module %s\n\ngo 1.27.5\n' "$n" > "$WORK/$n/go.mod"
  (cd "$WORK/$n" && go build -o "$WORK/$n.bin" .) || { echo "$n build failed"; exit 1; }
done

# --- The iOS clients: built with the newest Xcode of each iOS SDK major --------
: > "$OUT/xcodes.txt"
: > "$WORK/xcodes.list"
for x in /Applications/Xcode*.app; do
  [ -d "$x" ] || continue
  [ -L "$x" ] && continue
  v=$(DEVELOPER_DIR="$x/Contents/Developer" xcrun --sdk iphonesimulator --show-sdk-version 2>/dev/null)
  echo "$x iOS simulator SDK ${v:-none}" >> "$OUT/xcodes.txt"
  [ -n "$v" ] && echo "${v%%.*} $v $x" >> "$WORK/xcodes.list"
done
sort -k1,1n -k2,2V "$WORK/xcodes.list" | awk '{last[$1]=$0} END {for (m in last) print last[m]}' > "$WORK/xcodes.pick"
BUILDS=""
while read -r m v x <&3; do
  name="sdk$v"
  if DEVELOPER_DIR="$x/Contents/Developer" xcrun --sdk iphonesimulator swiftc -swift-version 5 -O \
      -target "$ARCH-apple-ios16.0-simulator" "$ROOT/ios-switch-check/iosclient.swift" -o "$WORK/iosclient-$name" \
      > "$OUT/build-iosclient-$name.txt" 2>&1; then
    codesign -f -s - "$WORK/iosclient-$name" >> "$OUT/build-iosclient-$name.txt" 2>&1
    BUILDS="$BUILDS $name"
    echo "built iosclient-$name with $x" >> "$OUT/xcodes.txt"
  else
    echo "iosclient build with $x failed" >> "$OUT/xcodes.txt"
  fi
done 3< "$WORK/xcodes.pick"
echo "iOS client builds:${BUILDS:- none}" >> "$OUT/xcodes.txt"

APP="$WORK/WKCheck.app"
mkdir -p "$APP"
cp "$ROOT/ios-switch-check/Info.plist" "$APP/Info.plist"
WK=0
if xcrun --sdk iphonesimulator swiftc -swift-version 5 -O -parse-as-library \
    -target "$ARCH-apple-ios16.0-simulator" "$ROOT/ios-switch-check/wkcheck.swift" -o "$APP/WKCheck" \
    > "$OUT/build-wkcheck.txt" 2>&1; then
  codesign -f -s - "$APP" >> "$OUT/build-wkcheck.txt" 2>&1
  WK=1
fi

python3 -I "$ROOT/ios17-android12-check/pick.py" "$WORK/runtimes.json" "$WORK/devices.json" "$WANT" > "$WORK/picked.txt" 2> "$OUT/pick.txt"
cat "$WORK/picked.txt" >> "$OUT/pick.txt"

cap_start() { sudo tcpdump -i lo0 -U -s 0 -w "$1" 'tcp port 10443' > /dev/null 2> "$1.log" & sleep 1.5; }
cap_stop() {
  sleep 1
  sudo pkill -INT -x tcpdump
  for _ in $(seq 1 15); do pgrep -x tcpdump > /dev/null || break; sleep 1; done
  sudo pkill -KILL -x tcpdump 2>/dev/null
  sudo chmod a+r "$1" 2>/dev/null
  "$WORK/hellocap.bin" pcap "$1" 10443 > "$1-hellos.json" 2> "$1-hellos.err"
}
win_start() {
  local clk=$1 dir=$2 name=$3
  cap_start "$dir/$name.pcap"
  (cd "$SITE" && HOWSMYSSL_CLOCK=$clk HOWSMYSSL_ANSWER_LOG="$dir/$name.answers.jsonl" exec "$WORK/howsmyssl" \
      -httpsAddr=:10443 -httpAddr=127.0.0.1:10080 -adminAddr=127.0.0.1:4567 -vhost=localhost:10443 \
      >> "$dir/server.stdout.log" 2>> "$dir/server.stderr.log") &
  SRV=$!
  for _ in $(seq 1 100); do
    /usr/bin/curl -sf -o /dev/null http://127.0.0.1:10080/healthcheck && return 0
    sleep 0.2
  done
  echo "server did not start for $clk $name" >> "$dir/errors.txt"
  return 1
}
win_stop() { kill "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null; cap_stop "$1"; sleep 1; }

CLOCKS=("1759 2026-12-14T17:59:00Z" "1801 2026-12-14T18:01:00Z")

# The list is read on fd 3: simctl spawn would otherwise eat it from stdin.
while read -r rt_id rt_ver udid <&3; do
  [ -n "$udid" ] || continue
  rdir="$OUT/ios-$rt_ver"
  mkdir -p "$rdir"
  echo "runtime $rt_id version $rt_ver device $udid" > "$rdir/device.txt"
  xcrun simctl list devices "$udid" >> "$rdir/device.txt" 2>&1
  limit 900 xcrun simctl bootstatus "$udid" -b > "$rdir/boot.txt" 2>&1
  echo "boot exit $? at $(date -u +%T)" >> "$rdir/device.txt"
  {
    for t in 1 2 3; do
      echo "+ simctl keychain add-root-cert <dev CA> (try $t)"
      limit 120 xcrun simctl keychain "$udid" add-root-cert "$CA"
      rc=$?
      echo "exit $rc"
      [ $rc -eq 0 ] && break
      sleep 10
    done
    echo "+ Safari's app info"
    xcrun simctl appinfo "$udid" $SAFARI
    if [ "$WK" = 1 ]; then
      limit 120 xcrun simctl install "$udid" "$APP"
      echo "WKCheck install exit $?"
    fi
  } > "$rdir/setup.txt" 2>&1

  for c in "${CLOCKS[@]}"; do
    label=${c%% *}; clk=${c#* }
    dir="$rdir/at-$label"
    mkdir -p "$dir"

    for b in $BUILDS; do
      for mode in urlsession nw; do
        n="$mode-$b"
        win_start "$clk" "$dir" "$n" || { win_stop "$dir/$n.pcap"; continue; }
        if [ $mode = urlsession ]; then set -- urlsession "$URL"; else set -- nw localhost 10443 /a/check; fi
        limit 40 xcrun simctl spawn "$udid" "$WORK/iosclient-$b" "$@" > "$dir/$n.json" 2> "$dir/$n.err"
        if ! head -c1 "$dir/$n.json" | grep -q '{'; then
          cp "$dir/$n.json" "$dir/$n.system-trust-error.txt"
          echo "simulator trust failed; retried with the dev CA as this request's only anchor" > "$dir/$n.note"
          limit 40 xcrun simctl spawn "$udid" "$WORK/iosclient-$b" "$@" "$ANCHOR" > "$dir/$n.json" 2>> "$dir/$n.err"
        fi
        win_stop "$dir/$n.pcap"
      done
    done

    if [ "$WK" = 1 ]; then
      win_start "$clk" "$dir" wkwebview
      SIMCTL_CHILD_CHECK_URL="$URL" SIMCTL_CHILD_CHECK_ANCHOR="$ANCHOR" \
        limit 60 xcrun simctl launch --terminate-running-process \
        --stdout="$dir/wkwebview.out" --stderr="$dir/wkwebview.stderr" \
        "$udid" org.howsmyssl.switchcheck.wk > "$dir/wkwebview.launch" 2>&1
      for _ in $(seq 1 60); do
        grep -q '^WKRESULT' "$dir/wkwebview.out" 2>/dev/null && break
        sleep 1
      done
      xcrun simctl terminate "$udid" org.howsmyssl.switchcheck.wk >/dev/null 2>&1
      win_stop "$dir/wkwebview.pcap"
    fi

    win_start "$clk" "$dir" safari
    limit 30 xcrun simctl terminate "$udid" $SAFARI > /dev/null 2>&1
    limit 60 xcrun simctl openurl "$udid" "$URL" > "$dir/safari.open.txt" 2>&1
    echo "openurl exit $?" >> "$dir/safari.open.txt"
    for _ in $(seq 1 20); do [ -s "$dir/safari.answers.jsonl" ] && break; sleep 1; done
    sleep 3
    limit 30 xcrun simctl terminate "$udid" $SAFARI > /dev/null 2>&1
    win_stop "$dir/safari.pcap"

    win_start "$clk" "$dir" go-control
    "$WORK/gocontrol.bin" "$URL" "$dir/go-control.json" "$CA" 2> "$dir/go-control.err"
    win_stop "$dir/go-control.pcap"
  done
  limit 120 xcrun simctl shutdown "$udid" >> "$rdir/device.txt" 2>&1
done 3< "$WORK/picked.txt"

python3 -I "$ROOT/ios17-android12-check/summarize.py" "$OUT" | tee "$OUT/results.txt"
