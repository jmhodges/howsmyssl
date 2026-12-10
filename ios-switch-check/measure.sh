#!/bin/bash
# Measures how howsmyssl rates iOS's own TLS clients, run inside the iOS
# simulators of this macOS runner, just before and just after the
# 2026-12-14 18:00 UTC switch. The server is main's code, run on this runner
# only, with its rating clock pinned by HOWSMYSSL_CLOCK. Nothing here talks
# to any outside site.
#
# Yes, this is shell, and I'm sorry about the arrays. It only runs programs
# and saves what they print; the logic that picks runtimes and the summary
# are Python.
#
# Usage: measure.sh <checkout of main> <this directory> <out directory>
set -uo pipefail

SITE=$(cd "$1" && pwd)
CHECK=$(cd "$2" && pwd)
mkdir -p "$3"
OUT=$(cd "$3" && pwd)
WORK="${RUNNER_TEMP:-/tmp}/isc"
mkdir -p "$WORK"
CA="$SITE/config/development_ca_cert.pem"
URL='https://localhost:10443/a/check'
ARCH=$(uname -m)
# The dev CA as base64 DER, for the clients' per-request anchor fallback.
ANCHOR=$(openssl x509 -in "$CA" -outform der | base64 | tr -d '\n')

# Runs a command with a time limit; macOS ships no timeout(1).
limit() { local s=$1; shift; perl -e 'alarm shift; exec @ARGV' "$s" "$@"; }

# --- The machine --------------------------------------------------------------
{
  sw_vers
  echo "uname: $(uname -a)"
  echo "arch: $ARCH"
  echo "ImageOS: ${ImageOS:-}"
  echo "ImageVersion: ${ImageVersion:-}"
  echo "kern.osversion: $(sysctl -n kern.osversion)"
} > "$OUT/macos.txt" 2>&1
{ xcodebuild -version; echo "SDK: $(xcrun --show-sdk-version)"; echo "iOS simulator SDK: $(xcrun --sdk iphonesimulator --show-sdk-version)"; swiftc --version; } > "$OUT/xcode.txt" 2>&1
xcrun simctl list runtimes > "$OUT/simctl-runtimes.txt" 2>&1
xcrun simctl list runtimes -j > "$WORK/runtimes.json" 2>/dev/null
xcrun simctl list devices available -j > "$WORK/devices.json" 2>/dev/null
xcrun simctl list devicetypes -j > "$WORK/devicetypes.json" 2>/dev/null
go version > "$OUT/go-version.txt" 2>&1

# --- Build the server from main, with the local clock seam -----------------
cp "$CHECK/../windows-switch-check/zz_clock_env.go.txt" "$SITE/zz_clock_env.go"
(cd "$SITE" && go build -mod=vendor -o "$WORK/howsmyssl" .) || { echo "server build failed"; exit 1; }
rm "$SITE/zz_clock_env.go"

# --- Host clients, for comparison: Go's TLS and the host Mac's URLSession ----
mkdir -p "$WORK/gocontrol"
cp "$CHECK/../macos-switch-check/gocontrol/main.go.txt" "$WORK/gocontrol/main.go"
printf 'module gocontrol\n\ngo 1.27.5\n' > "$WORK/gocontrol/go.mod"
(cd "$WORK/gocontrol" && go build -o "$WORK/gocontrol.bin" .) || { echo "go control build failed"; exit 1; }
swiftc -swift-version 5 -O "$CHECK/../macos-switch-check/urlsession.swift" -o "$WORK/host-urlsession" \
  > "$OUT/build-host-urlsession.txt" 2>&1 || echo "host urlsession build failed"

# --- Build the iOS clients ----------------------------------------------------
# Once with each installed Xcode whose iOS simulator SDK has a different major
# version (the newest Xcode of each), since Apple can tie new behaviour to
# the SDK a program was built with. The web view app is built once, with the
# default Xcode.
# (macOS's own bash is 3.2, with no associative arrays: hence the sort.)
: > "$OUT/xcodes.txt"
: > "$WORK/xcodes.list"
for x in /Applications/Xcode*.app; do
  [ -d "$x" ] || continue
  [ -L "$x" ] && continue
  v=$(DEVELOPER_DIR="$x/Contents/Developer" xcrun --sdk iphonesimulator --show-sdk-version 2>/dev/null)
  echo "$x iOS simulator SDK ${v:-none}" >> "$OUT/xcodes.txt"
  [ -n "$v" ] && echo "${v%%.*} $v $x" >> "$WORK/xcodes.list"
done
# The newest Xcode (by its SDK) of each major SDK version.
sort -k1,1n -k2,2V "$WORK/xcodes.list" | awk '{last[$1]=$0} END {for (m in last) print last[m]}' > "$WORK/xcodes.pick"
BUILDS=""
while read -r m v x <&3; do
  name="sdk$v"
  if DEVELOPER_DIR="$x/Contents/Developer" xcrun --sdk iphonesimulator swiftc -swift-version 5 -O \
      -target "$ARCH-apple-ios16.0-simulator" "$CHECK/iosclient.swift" -o "$WORK/iosclient-$name" \
      > "$OUT/build-iosclient-$name.txt" 2>&1; then
    codesign -f -s - "$WORK/iosclient-$name" >> "$OUT/build-iosclient-$name.txt" 2>&1
    BUILDS="$BUILDS $name"
    echo "built iosclient-$name with $x" >> "$OUT/xcodes.txt"
  else
    echo "iosclient build with $x failed" >> "$OUT/xcodes.txt"
    cat "$OUT/build-iosclient-$name.txt"
  fi
done 3< "$WORK/xcodes.pick"
echo "iOS client builds:${BUILDS:- none}" >> "$OUT/xcodes.txt"

APP="$WORK/WKCheck.app"
mkdir -p "$APP"
cp "$CHECK/Info.plist" "$APP/Info.plist"
if xcrun --sdk iphonesimulator swiftc -swift-version 5 -O -parse-as-library \
    -target "$ARCH-apple-ios16.0-simulator" "$CHECK/wkcheck.swift" -o "$APP/WKCheck" \
    > "$OUT/build-wkcheck.txt" 2>&1; then
  codesign -f -s - "$APP" >> "$OUT/build-wkcheck.txt" 2>&1
  WK=1
else
  cat "$OUT/build-wkcheck.txt"
  WK=0
fi

# --- Which runtimes, and a device for each -------------------------------------
python3 -I "$CHECK/pick.py" "$WORK/runtimes.json" "$WORK/devices.json" > "$WORK/picked.txt" 2> "$OUT/pick.txt"
cat "$WORK/picked.txt" >> "$OUT/pick.txt"

# --- A server at a pinned clock ----------------------------------------------
start_server() {
  local clk=$1 dir=$2
  (cd "$SITE" && HOWSMYSSL_CLOCK=$clk exec "$WORK/howsmyssl" \
      -httpsAddr=:10443 -httpAddr=127.0.0.1:10080 -adminAddr=127.0.0.1:4567 -vhost=localhost:10443 \
      >> "$dir/server.stdout.log" 2>> "$dir/server.stderr.log") &
  SRV=$!
  for _ in $(seq 1 100); do
    /usr/bin/curl -sf -o /dev/null http://127.0.0.1:10080/healthcheck && return 0
    sleep 0.2
  done
  echo "server did not start for $clk"
  return 1
}
stop_server() { kill "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null; sleep 1; }

CLOCKS=("1759 2026-12-14T17:59:00Z" "1801 2026-12-14T18:01:00Z")

# --- Host pass ---------------------------------------------------------------
for c in "${CLOCKS[@]}"; do
  label=${c%% *}; clk=${c#* }
  dir="$OUT/host/at-$label"
  mkdir -p "$dir"
  start_server "$clk" "$dir" || exit 1
  "$WORK/gocontrol.bin" "$URL" "$dir/go-control.json" "$CA" 2> "$dir/go-control.err"
  [ -x "$WORK/host-urlsession" ] && limit 30 "$WORK/host-urlsession" "$URL" "$dir/host-urlsession.json" "$CA" 2> "$dir/host-urlsession.err"
  stop_server
done

# --- Simulator passes ---------------------------------------------------------
# The list is read on fd 3: simctl spawn would otherwise eat it from stdin.
while read -r rt_id rt_ver udid <&3; do
  [ -n "$udid" ] || continue
  rdir="$OUT/ios-$rt_ver"
  mkdir -p "$rdir"
  echo "runtime $rt_id version $rt_ver device $udid" > "$rdir/device.txt"
  xcrun simctl list devices "$udid" >> "$rdir/device.txt" 2>&1
  echo "+ boot $(date -u +%T)" >> "$rdir/device.txt"
  limit 900 xcrun simctl bootstatus "$udid" -b >> "$rdir/boot.txt" 2>&1
  echo "boot exit $? at $(date -u +%T)" >> "$rdir/device.txt"
  {
    echo "+ simctl keychain add-root-cert <dev CA>"
    limit 60 xcrun simctl keychain "$udid" add-root-cert "$CA"
    echo "exit $?"
  } > "$rdir/trust-ca.txt" 2>&1
  if [ "$WK" = 1 ]; then
    limit 120 xcrun simctl install "$udid" "$APP" > "$rdir/wk-install.txt" 2>&1
    echo "install exit $?" >> "$rdir/wk-install.txt"
  fi

  for c in "${CLOCKS[@]}"; do
    label=${c%% *}; clk=${c#* }
    dir="$rdir/at-$label"
    mkdir -p "$dir"
    start_server "$clk" "$dir" || { stop_server; continue; }

    for b in $BUILDS; do
      # URLSession, simulator trust first, then this request's own anchor.
      limit 40 xcrun simctl spawn "$udid" "$WORK/iosclient-$b" urlsession "$URL" \
        > "$dir/urlsession-$b.json" 2> "$dir/urlsession-$b.err"
      if ! head -c1 "$dir/urlsession-$b.json" | grep -q '{'; then
        cp "$dir/urlsession-$b.json" "$dir/urlsession-$b.system-trust-error.txt"
        echo "simulator trust failed; retried with the dev CA as this request's only anchor" > "$dir/urlsession-$b.note"
        limit 40 xcrun simctl spawn "$udid" "$WORK/iosclient-$b" urlsession "$URL" "$ANCHOR" \
          > "$dir/urlsession-$b.json" 2>> "$dir/urlsession-$b.err"
      fi
      # Network.framework, the same way.
      limit 40 xcrun simctl spawn "$udid" "$WORK/iosclient-$b" nw localhost 10443 /a/check \
        > "$dir/nw-$b.json" 2> "$dir/nw-$b.err"
      if ! head -c1 "$dir/nw-$b.json" | grep -q '{'; then
        cp "$dir/nw-$b.json" "$dir/nw-$b.system-trust-error.txt"
        echo "simulator trust failed; retried with the dev CA as this connection's only anchor" > "$dir/nw-$b.note"
        limit 40 xcrun simctl spawn "$udid" "$WORK/iosclient-$b" nw localhost 10443 /a/check "$ANCHOR" \
          > "$dir/nw-$b.json" 2>> "$dir/nw-$b.err"
      fi
    done

    # The web view, in a real app.
    if [ "$WK" = 1 ]; then
      rm -f "$dir/wkwebview.out"
      SIMCTL_CHILD_CHECK_URL="$URL" SIMCTL_CHILD_CHECK_ANCHOR="$ANCHOR" \
        limit 60 xcrun simctl launch --terminate-running-process \
        --stdout="$dir/wkwebview.out" --stderr="$dir/wkwebview.stderr" \
        "$udid" org.howsmyssl.switchcheck.wk > "$dir/wkwebview.launch" 2>&1
      for _ in $(seq 1 60); do
        grep -q '^WKRESULT' "$dir/wkwebview.out" 2>/dev/null && break
        sleep 1
      done
      xcrun simctl terminate "$udid" org.howsmyssl.switchcheck.wk >/dev/null 2>&1
      grep '^WKRESULT' "$dir/wkwebview.out" 2>/dev/null | head -1 | sed 's/^WKRESULT //' > "$dir/wkwebview.json"
    fi

    stop_server
  done
  limit 120 xcrun simctl shutdown "$udid" >> "$rdir/device.txt" 2>&1
done 3< "$WORK/picked.txt"

python3 -I "$CHECK/summarize.py" "$OUT" | tee "$OUT/results.txt"
