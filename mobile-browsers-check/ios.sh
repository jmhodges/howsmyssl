#!/bin/bash
# Measures how howsmyssl rates Safari (MobileSafari) in this macOS runner's
# iOS simulators, just before and just after the 2026-12-14 18:00 UTC switch.
# The server is main's code, run on this runner only, with its rating clock
# pinned by HOWSMYSSL_CLOCK. tcpdump records every ClientHello on the
# runner's loopback, so the hello Safari sent is read on the server's side.
# Nothing here talks to the live site.
#
# Shell, and I'm sorry about the arrays. It only runs programs and saves
# what they print; picking runtimes and the summary are Python.
#
# Usage: ios.sh <checkout of main> <this directory> <out directory>
set -uo pipefail

SITE=$(cd "$1" && pwd)
CHECK=$(cd "$2" && pwd)
mkdir -p "$3"
OUT=$(cd "$3" && pwd)
WORK="${RUNNER_TEMP:-/tmp}/mbc"
mkdir -p "$WORK"
CA="$SITE/config/development_ca_cert.pem"
URL='https://localhost:10443/a/check'
SAFARI=com.apple.mobilesafari

limit() { local s=$1; shift; perl -e 'alarm shift; exec @ARGV' "$s" "$@"; }

{
  sw_vers
  echo "uname: $(uname -a)"
  echo "ImageOS: ${ImageOS:-}"
  echo "ImageVersion: ${ImageVersion:-}"
} > "$OUT/macos.txt" 2>&1
xcodebuild -version > "$OUT/xcode.txt" 2>&1
xcrun simctl list runtimes > "$OUT/simctl-runtimes.txt" 2>&1
xcrun simctl list runtimes -j > "$WORK/runtimes.json" 2>/dev/null
xcrun simctl list devices available -j > "$WORK/devices.json" 2>/dev/null
go version > "$OUT/go-version.txt" 2>&1

# --- Server from main with the local clock seam, and the helpers -------------
bash "$CHECK/build-server.sh" "$SITE" "$CHECK" "$WORK/howsmyssl" > "$OUT/server-build.txt" 2>&1 \
  || { cat "$OUT/server-build.txt"; echo "server build failed"; exit 1; }
for t in gocontrol:../macos-switch-check/gocontrol/main.go.txt hellocap:hellocap/main.go.txt; do
  n=${t%%:*}; src=${t#*:}
  mkdir -p "$WORK/$n"
  cp "$CHECK/$src" "$WORK/$n/main.go"
  printf 'module %s\n\ngo 1.27.5\n' "$n" > "$WORK/$n/go.mod"
  (cd "$WORK/$n" && go build -o "$WORK/$n.bin" .) || { echo "$n build failed"; exit 1; }
done

python3 -I "$CHECK/../ios-switch-check/pick.py" "$WORK/runtimes.json" "$WORK/devices.json" > "$WORK/picked.txt" 2> "$OUT/pick.txt"
if [ -n "${RUNTIMES:-}" ]; then
  # Only the versions asked for, for a rerun of one runtime.
  awk -v want=" $RUNTIMES " 'index(want, " " $2 " ")' "$WORK/picked.txt" > "$WORK/picked.only"
  mv "$WORK/picked.only" "$WORK/picked.txt"
fi
cat "$WORK/picked.txt" >> "$OUT/pick.txt"

python3 -I "$CHECK/resultsrv.py" "$CHECK/probe.html" "$OUT/results" 2> "$OUT/resultsrv.err" &
rsrv=$!

start_server() {
  local clk=$1 dir=$2
  (cd "$SITE" && HOWSMYSSL_CLOCK=$clk HOWSMYSSL_ANSWER_LOG="$dir/answers.jsonl" exec "$WORK/howsmyssl" \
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
cap_start() { sudo tcpdump -i lo0 -U -s 0 -w "$1" 'tcp port 10443' > /dev/null 2> "$1.log" & CAP=$!; sleep 1.5; }
# Stop tcpdump by name (sudo did not pass a signal on to it on macOS), wait
# at most 15 seconds, then read the hellos out of the capture.
cap_stop() {
  sleep 1
  sudo pkill -INT -x tcpdump
  for _ in $(seq 1 15); do pgrep -x tcpdump > /dev/null || break; sleep 1; done
  sudo pkill -KILL -x tcpdump 2>/dev/null
  "$WORK/hellocap.bin" pcap "$1" 10443 > "$1-hellos.json" 2> "$1-hellos.err"
}

CLOCKS=("1759 2026-12-14T17:59:00Z" "1801 2026-12-14T18:01:00Z")

while read -r rt_id rt_ver udid <&3; do
  [ -n "$udid" ] || continue
  rdir="$OUT/ios-$rt_ver"
  mkdir -p "$rdir"
  echo "runtime $rt_id version $rt_ver device $udid" > "$rdir/device.txt"
  xcrun simctl list devices "$udid" >> "$rdir/device.txt" 2>&1
  limit 900 xcrun simctl bootstatus "$udid" -b > "$rdir/boot.txt" 2>&1
  echo "boot exit $? at $(date -u +%T)" >> "$rdir/device.txt"
  {
    # On 11 December this timed out once on iOS 18.6; try three times.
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

  for c in "${CLOCKS[@]}"; do
    label=${c%% *}; clk=${c#* }
    dir="$rdir/at-$label"
    mkdir -p "$dir"
    start_server "$clk" "$dir" || { stop_server; continue; }

    # 1. Safari's own network stack, from a page: its answer comes back to us.
    cap_start "$dir/safari-fetch.pcap"
    for try in 1; do
      tag="safari-$rt_ver-$label-$try"
      limit 30 xcrun simctl terminate "$udid" $SAFARI > /dev/null 2>&1
      limit 60 xcrun simctl openurl "$udid" "http://localhost:8765/probe.html?tag=$tag" >> "$dir/safari-fetch.open.txt" 2>&1
      echo "openurl exit $? try $try" >> "$dir/safari-fetch.open.txt"
      for _ in $(seq 1 30); do [ -s "$OUT/results/$tag.json" ] && break; sleep 2; done
      limit 30 xcrun simctl io "$udid" screenshot "$dir/safari-fetch-$try.png" > /dev/null 2>&1
      [ -s "$OUT/results/$tag.json" ] && { cp "$OUT/results/$tag.json" "$dir/safari-fetch.json"; break; }
    done
    cap_stop "$dir/safari-fetch.pcap"

    # 2. A plain navigation to the API, for its hello alone.
    cap_start "$dir/safari-nav.pcap"
    limit 30 xcrun simctl terminate "$udid" $SAFARI > /dev/null 2>&1
    limit 60 xcrun simctl openurl "$udid" "$URL" > "$dir/safari-nav.open.txt" 2>&1
    sleep 12
    limit 30 xcrun simctl io "$udid" screenshot "$dir/safari-nav.png" > /dev/null 2>&1
    cap_stop "$dir/safari-nav.pcap"
    limit 30 xcrun simctl terminate "$udid" $SAFARI > /dev/null 2>&1

    "$WORK/gocontrol.bin" "$URL" "$dir/go-control.json" "$CA" 2> "$dir/go-control.err"
    stop_server
  done
  limit 120 xcrun simctl shutdown "$udid" >> "$rdir/device.txt" 2>&1
done 3< "$WORK/picked.txt"

kill $rsrv 2>/dev/null
python3 -I "$CHECK/summarize.py" "$OUT" | tee "$OUT/results.txt"
