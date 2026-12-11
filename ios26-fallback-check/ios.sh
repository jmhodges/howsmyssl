#!/bin/bash
# Asks whether iOS's WebKit (Safari, a WKWebView) and URLSession send a TLS
# fallback retry (a ClientHello carrying TLS_FALLBACK_SCSV, 0x5600) when the
# first connection fails, and saves every ClientHello they send.
#
# A small proxy (faultproxy) stands in front of main's server and spoils the
# first FAIL connections of each window that carry no fallback signal, in one
# of several ways (MODES); everything else it passes to the server untouched.
# Each client runs in its own window per mode and per try: a fresh server
# with its rating clock pinned (try 1 at 17:59, try 2 at 18:01 UTC on 14
# December) and its own answer log, and a fresh proxy with its own log of
# every hello, raw. Nothing here talks to the live site.
#
# Shell, and yes, I'm sorry about it: it only starts programs and saves what
# they print. The summary is Python.
#
# Usage: WANT="26.5" DOWNLOAD="" ios.sh <checkout of main> <scratch checkout> <out dir>
set -uo pipefail

SITE=$(cd "$1" && pwd)
ROOT=$(cd "$2" && pwd)
mkdir -p "$3"
OUT=$(cd "$3" && pwd)
HERE="$ROOT/ios26-fallback-check"
WORK="${RUNNER_TEMP:-/tmp}/i26fb"
mkdir -p "$WORK"
CA="$SITE/config/development_ca_cert.pem"
URL='https://localhost:10443/a/check'
ARCH=$(uname -m)
SAFARI=com.apple.mobilesafari
WANT=${WANT:-26.5}
DOWNLOAD=${DOWNLOAD:-}
MODES=${MODES:-none eof reset alert hold stall}
CLIENTS=${CLIENTS:-safari wkwebview urlsession}
CLIENTS_SET=${CLIENTS_SET:-}
TRIES=${TRIES:-"1 2"}
FAIL=${FAIL:-2}

limit() { local s=$1; shift; perl -e 'alarm shift; exec @ARGV' "$s" "$@"; }

# --- The machine --------------------------------------------------------------
{
  sw_vers
  echo "uname: $(uname -a)"
  echo "ImageOS: ${ImageOS:-}"
  echo "ImageVersion: ${ImageVersion:-}"
} > "$OUT/macos.txt" 2>&1
{ xcodebuild -version; echo "selected: $(xcode-select -p)"; echo "iOS simulator SDK: $(xcrun --sdk iphonesimulator --show-sdk-version)"; } > "$OUT/xcode.txt" 2>&1
xcrun simctl list runtimes > "$OUT/simctl-runtimes-before.txt" 2>&1

# --- Fetch a runtime the image lacks, with Xcode's own command ------------------
for v in $DOWNLOAD; do
  if grep -qE "^iOS $v " "$OUT/simctl-runtimes-before.txt"; then
    echo "iOS $v already here" >> "$OUT/download.txt"
    continue
  fi
  echo "+ xcodebuild -downloadPlatform iOS -buildVersion $v  ($(date -u +%T))" >> "$OUT/download.txt"
  limit 3000 xcodebuild -downloadPlatform iOS -buildVersion "$v" > "$WORK/dl.log" 2>&1
  rc=$?
  { head -5 "$WORK/dl.log"; echo "..."; grep -iE "error|fail|denied|not found|unsupported" "$WORK/dl.log" | head -20; tail -5 "$WORK/dl.log"; echo "exit $rc at $(date -u +%T)"; } >> "$OUT/download.txt"
done
xcrun simctl list runtimes > "$OUT/simctl-runtimes.txt" 2>&1
xcrun simctl list runtimes -j > "$WORK/runtimes.json" 2>/dev/null
xcrun simctl list devices available -j > "$WORK/devices.json" 2>/dev/null

# --- Server (main + clock and answer-log seams), the proxy --------------------
bash "$ROOT/mobile-browsers-check/build-server.sh" "$SITE" "$ROOT/mobile-browsers-check" "$WORK/howsmyssl" > "$OUT/server-build.txt" 2>&1 \
  || { cat "$OUT/server-build.txt"; echo "server build failed"; exit 1; }
go version > "$OUT/go-version.txt" 2>&1
mkdir -p "$WORK/faultproxy"
cp "$HERE/faultproxy/main.go.txt" "$WORK/faultproxy/main.go"
printf 'module faultproxy\n\ngo 1.24\n' > "$WORK/faultproxy/go.mod"
(cd "$WORK/faultproxy" && go build -o "$WORK/faultproxy.bin" .) || { echo "faultproxy build failed"; exit 1; }

# --- The iOS clients ----------------------------------------------------------
# build_clients <suffix> <developer dir>: the URLSession client and the web
# view app, built with that Xcode's iOS SDK. An app's linked SDK can change
# how Apple's frameworks behave, so WK_SDKS asks for one build per SDK.
build_clients() {
  local sfx=$1 dev=$2
  local app="$WORK/WKCheck$sfx.app"
  mkdir -p "$app"
  cp "$ROOT/ios-switch-check/Info.plist" "$app/Info.plist"
  {
    echo "+ $dev"
    DEVELOPER_DIR="$dev" xcrun --sdk iphonesimulator --show-sdk-version
    DEVELOPER_DIR="$dev" xcrun --sdk iphonesimulator swiftc -swift-version 5 -O -target "$ARCH-apple-ios16.0-simulator" \
      "$HERE/iosclient.swift" -o "$WORK/iosclient$sfx" && codesign -f -s - "$WORK/iosclient$sfx"
    echo "iosclient$sfx exit $?"
    DEVELOPER_DIR="$dev" xcrun --sdk iphonesimulator swiftc -swift-version 5 -O -parse-as-library \
      -target "$ARCH-apple-ios16.0-simulator" "$HERE/wkcheck.swift" -o "$app/WKCheck" && codesign -f -s - "$app"
    echo "WKCheck$sfx exit $?"
    echo "linked SDK, as the binaries record it:"
    otool -l "$WORK/iosclient$sfx" | grep -A4 LC_BUILD_VERSION | grep -E 'minos|sdk'
    otool -l "$app/WKCheck" | grep -A4 LC_BUILD_VERSION | grep -E 'minos|sdk'
  } >> "$OUT/build-clients.txt" 2>&1
}
WK=1
WK_SDKS=${WK_SDKS:-}
if [ -z "$WK_SDKS" ]; then
  build_clients "" "$(xcode-select -p)"
else
  DEFAULT_CLIENTS="safari"
  for v in $WK_SDKS; do
    dev=""
    for x in $(ls -d /Applications/Xcode_*.app | sort -V); do
      [ -L "$x" ] && continue
      if [ "$(DEVELOPER_DIR="$x/Contents/Developer" xcrun --sdk iphonesimulator --show-sdk-version 2>/dev/null)" = "$v" ]; then
        dev="$x/Contents/Developer"
        break
      fi
    done
    if [ -z "$dev" ]; then echo "no Xcode with iOS SDK $v" >> "$OUT/build-clients.txt"; continue; fi
    build_clients "@sdk$v" "$dev"
    DEFAULT_CLIENTS="$DEFAULT_CLIENTS wkwebview@sdk$v urlsession@sdk$v"
  done
  CLIENTS=${CLIENTS_SET:-$DEFAULT_CLIENTS}
fi

python3 -I "$ROOT/ios17-android12-check/pick.py" "$WORK/runtimes.json" "$WORK/devices.json" "$WANT" > "$WORK/picked.txt" 2> "$OUT/pick.txt"
cat "$WORK/picked.txt" >> "$OUT/pick.txt"
# DEVICE_TYPE: use a new device of that type on each picked runtime, so
# runtimes can be compared on the same model.
if [ -n "${DEVICE_TYPE:-}" ]; then
  : > "$WORK/picked2.txt"
  while read -r rt_id rt_ver udid; do
    nu=$(xcrun simctl create "fb-$rt_ver" "$DEVICE_TYPE" "$rt_id" 2>> "$OUT/pick.txt")
    echo "created $DEVICE_TYPE $nu for $rt_id" >> "$OUT/pick.txt"
    [ -n "$nu" ] && echo "$rt_id $rt_ver $nu" >> "$WORK/picked2.txt"
  done < "$WORK/picked.txt"
  mv "$WORK/picked2.txt" "$WORK/picked.txt"
fi

win_start() {
  local clk=$1 dir=$2 name=$3 mode=$4
  (cd "$SITE" && HOWSMYSSL_CLOCK=$clk HOWSMYSSL_ANSWER_LOG="$dir/$name.answers.jsonl" exec "$WORK/howsmyssl" \
      -httpsAddr=:10444 -httpAddr=127.0.0.1:10080 -adminAddr=127.0.0.1:4567 -vhost=localhost:10443 \
      >> "$dir/server.stdout.log" 2>> "$dir/server.stderr.log") &
  SRV=$!
  "$WORK/faultproxy.bin" :10443 127.0.0.1:10444 "$mode" "$FAIL" "$dir/$name.proxy.jsonl" 2>> "$dir/proxy.stderr.log" &
  PRX=$!
  for _ in $(seq 1 100); do
    /usr/bin/curl -sf -o /dev/null http://127.0.0.1:10080/healthcheck && grep -q listening "$dir/$name.proxy.jsonl" 2>/dev/null && return 0
    sleep 0.2
  done
  echo "server or proxy did not start for $clk $name" >> "$dir/errors.txt"
  return 1
}
win_stop() {
  sleep 1
  kill "$PRX" "$SRV" 2>/dev/null
  wait "$PRX" "$SRV" 2>/dev/null
  sleep 1
}

run_client() {
  local c=$1 udid=$2 dir=$3 name=$4
  local t0=$(date +%s)
  local sfx=""
  case $c in *@*) sfx="@${c#*@}" ;; esac
  case $c in
    urlsession*)
      limit 80 xcrun simctl spawn "$udid" "$WORK/iosclient$sfx" urlsession "$URL" > "$dir/$name.out" 2> "$dir/$name.err"
      echo "exit $?" >> "$dir/$name.err"
      ;;
    wkwebview*)
      limit 120 xcrun simctl install "$udid" "$WORK/WKCheck$sfx.app" > "$dir/$name.install" 2>&1
      echo "install WKCheck$sfx exit $?" >> "$dir/$name.install"
      SIMCTL_CHILD_CHECK_URL="$URL" limit 60 xcrun simctl launch --terminate-running-process \
        --stdout="$dir/$name.out" --stderr="$dir/$name.err" \
        "$udid" org.howsmyssl.switchcheck.wk > "$dir/$name.launch" 2>&1
      for _ in $(seq 1 100); do
        grep -q '^WKRESULT' "$dir/$name.out" 2>/dev/null && break
        sleep 1
      done
      xcrun simctl terminate "$udid" org.howsmyssl.switchcheck.wk > /dev/null 2>&1
      ;;
    safari)
      limit 30 xcrun simctl terminate "$udid" $SAFARI > /dev/null 2>&1
      limit 60 xcrun simctl openurl "$udid" "$URL" > "$dir/$name.out" 2>&1
      echo "openurl exit $?" >> "$dir/$name.out"
      for _ in $(seq 1 95); do [ -s "$dir/$name.answers.jsonl" ] && break; sleep 1; done
      sleep 3
      limit 30 xcrun simctl terminate "$udid" $SAFARI > /dev/null 2>&1
      ;;
  esac
  echo "$c $name took $(( $(date +%s) - t0 )) s" >> "$dir/timing.txt"
}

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
  } > "$rdir/setup.txt" 2>&1

  for try in $TRIES; do
    if [ "$try" = 1 ]; then clk=2026-12-14T17:59:00Z; else clk=2026-12-14T18:01:00Z; fi
    dir="$rdir/try-$try"
    mkdir -p "$dir"
    echo "try $try: server clock $clk" > "$dir/clock.txt"
    for mode in $MODES; do
      for c in $CLIENTS; do
        n="$mode-$c"
        echo "$(date -u +%T) start $n" >> "$dir/timing.txt"
        win_start "$clk" "$dir" "$n" "$mode" || { win_stop; continue; }
        run_client "$c" "$udid" "$dir" "$n"
        win_stop
      done
    done
  done
  limit 120 xcrun simctl shutdown "$udid" >> "$rdir/device.txt" 2>&1
done 3< "$WORK/picked.txt"

python3 -I "$HERE/summarize.py" "$OUT" | tee "$OUT/results.txt"
