#!/bin/bash
# Measures how howsmyssl rates Apple's own TLS clients on macOS just before
# and just after the 2026-12-14 18:00 UTC switch. The server is main's code,
# run on this runner only, with its rating clock pinned by HOWSMYSSL_CLOCK.
# Nothing here talks to any outside site.
#
# Yes, this is shell. It only runs programs and saves what they print; the
# one bit of real logic (the summary table) is Python.
#
# Usage: measure.sh <checkout of main> <this directory> <out directory>
set -uo pipefail

SITE=$(cd "$1" && pwd)
CHECK=$(cd "$2" && pwd)
mkdir -p "$3"
OUT=$(cd "$3" && pwd)
WORK="${RUNNER_TEMP:-/tmp}/msc"
mkdir -p "$WORK"
CA="$SITE/config/development_ca_cert.pem"
URL='https://localhost:10443/a/check'

# Runs a command with a time limit; macOS ships no timeout(1).
limit() { local s=$1; shift; perl -e 'alarm shift; exec @ARGV' "$s" "$@"; }

# --- The machine --------------------------------------------------------------
{
  sw_vers
  echo "uname: $(uname -a)"
  echo "arch: $(uname -m)"
  echo "ImageOS: ${ImageOS:-}"
  echo "ImageVersion: ${ImageVersion:-}"
  echo "kern.osversion: $(sysctl -n kern.osversion)"
  echo "kern.osproductversion: $(sysctl -n kern.osproductversion 2>/dev/null)"
} > "$OUT/macos.txt" 2>&1
{ xcodebuild -version; echo "SDK: $(xcrun --show-sdk-version)"; swiftc --version; } > "$OUT/xcode.txt" 2>&1
/usr/bin/curl -V > "$OUT/curl-version.txt" 2>&1
{ otool -L /usr/bin/curl; } > "$OUT/curl-libs.txt" 2>&1
go version > "$OUT/go-version.txt" 2>&1

# --- Build the server from main, with the local clock seam -----------------
cp "$CHECK/../windows-switch-check/zz_clock_env.go.txt" "$SITE/zz_clock_env.go"
(cd "$SITE" && go build -mod=vendor -o "$WORK/howsmyssl" .) || { echo "server build failed"; exit 1; }
rm "$SITE/zz_clock_env.go"

# --- Build the clients ------------------------------------------------------
mkdir -p "$WORK/gocontrol"
cp "$CHECK/gocontrol/main.go.txt" "$WORK/gocontrol/main.go"
printf 'module gocontrol\n\ngo 1.27.5\n' > "$WORK/gocontrol/go.mod"
(cd "$WORK/gocontrol" && go build -o "$WORK/gocontrol.bin" .) || { echo "go control build failed"; exit 1; }
swiftc -swift-version 5 -O "$CHECK/urlsession.swift" -o "$WORK/urlsession" > "$OUT/swift-build-urlsession.txt" 2>&1 \
  || { cat "$OUT/swift-build-urlsession.txt"; echo "urlsession build failed"; }
swiftc -swift-version 5 -O "$CHECK/nwconn.swift" -o "$WORK/nwconn" > "$OUT/swift-build-nwconn.txt" 2>&1 \
  || { cat "$OUT/swift-build-nwconn.txt"; echo "nwconn build failed"; }

# Apple can tie new behaviour to the SDK a program was built with, not only
# to the OS it runs on. Build the same two clients again with another
# installed Xcode whose SDK has a different major version: the oldest on a
# newer OS, the newest on an older one.
def_sdk=$(xcrun --show-sdk-version)
alt=""
alt_sdk=""
for x in /Applications/Xcode_*.app; do
  [ -d "$x" ] || continue
  v=$(DEVELOPER_DIR="$x/Contents/Developer" xcrun --sdk macosx --show-sdk-version 2>/dev/null)
  echo "$x SDK $v" >> "$OUT/xcodes.txt"
  [ -n "$v" ] || continue
  [ "${v%%.*}" = "${def_sdk%%.*}" ] && continue
  if [ -z "$alt" ]; then alt=$x; alt_sdk=$v; continue; fi
  if [ "${def_sdk%%.*}" -ge 26 ]; then
    [ "$(printf '%s\n%s\n' "$v" "$alt_sdk" | sort -V | head -1)" = "$v" ] && { alt=$x; alt_sdk=$v; }
  else
    [ "$(printf '%s\n%s\n' "$v" "$alt_sdk" | sort -V | tail -1)" = "$v" ] && { alt=$x; alt_sdk=$v; }
  fi
done
echo "default SDK $def_sdk; other Xcode: ${alt:-none} SDK ${alt_sdk:-none}" >> "$OUT/xcodes.txt"
if [ -n "$alt" ]; then
  for c in urlsession nwconn; do
    DEVELOPER_DIR="$alt/Contents/Developer" xcrun swiftc -swift-version 5 -O "$CHECK/$c.swift" -o "$WORK/$c-othersdk" \
      > "$OUT/swift-build-$c-othersdk.txt" 2>&1 || echo "$c other-SDK build failed"
  done
fi
for b in urlsession nwconn urlsession-othersdk nwconn-othersdk; do
  [ -x "$WORK/$b" ] && { echo "== $b"; otool -l "$WORK/$b" | grep -A4 LC_BUILD_VERSION; }
done > "$OUT/client-build-sdks.txt" 2>&1

# Safari, driven by safaridriver. It needs a one-time sudo to allow remote
# automation; if that fails, Safari is simply not measured.
{
  echo "Safari $(defaults read /Applications/Safari.app/Contents/Info CFBundleShortVersionString 2>&1)"
  limit 60 sudo safaridriver --enable
  echo "enable exit $?"
} > "$OUT/safari-setup.txt" 2>&1
safaridriver -p 4444 > "$OUT/safaridriver.log" 2>&1 &
sd=$!
sleep 2

# --- Trust the dev CA for this run --------------------------------------------
{
  echo "+ sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain <dev CA>"
  limit 60 sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$CA"
  echo "exit $?"
  echo "+ security verify-cert -c <dev cert> -p ssl -s localhost"
  limit 30 security verify-cert -c "$SITE/config/development_cert.pem" -p ssl -s localhost
  echo "exit $?"
} > "$OUT/trust-ca.txt" 2>&1

# --- Measure ----------------------------------------------------------------
for label in 1759 1801; do
  case $label in
    1759) clk=2026-12-14T17:59:00Z ;;
    1801) clk=2026-12-14T18:01:00Z ;;
  esac
  dir="$OUT/at-$label"
  mkdir -p "$dir"
  (cd "$SITE" && HOWSMYSSL_CLOCK=$clk exec "$WORK/howsmyssl" \
      -httpsAddr=:10443 -httpAddr=127.0.0.1:10080 -adminAddr=127.0.0.1:4567 -vhost=localhost:10443 \
      > "$dir/server.stdout.log" 2> "$dir/server.stderr.log") &
  srv=$!
  up=0
  for _ in $(seq 1 100); do
    if /usr/bin/curl -sf -o /dev/null http://127.0.0.1:10080/healthcheck; then up=1; break; fi
    sleep 0.2
  done
  if [ $up -ne 1 ]; then echo "server did not start for $clk"; kill $srv; exit 1; fi

  # The system curl, trusting the system store first.
  if ! /usr/bin/curl -sS --max-time 20 -o "$dir/curl.json" "$URL" 2> "$dir/curl.err"; then
    echo "system trust failed; retried with --cacert <dev CA>" > "$dir/curl.note"
    /usr/bin/curl -sS --max-time 20 --cacert "$CA" -o "$dir/curl.json" "$URL" 2>> "$dir/curl.err"
  fi

  # URLSession, system trust first, then this request's own anchor.
  if [ -x "$WORK/urlsession" ]; then
    if ! limit 30 "$WORK/urlsession" "$URL" "$dir/urlsession.json" 2> "$dir/urlsession.err"; then
      cp "$dir/urlsession.json" "$dir/urlsession.system-trust-error.txt" 2>/dev/null
      echo "system trust failed; retried with the dev CA as this request's only anchor" > "$dir/urlsession.note"
      limit 30 "$WORK/urlsession" "$URL" "$dir/urlsession.json" "$CA" 2>> "$dir/urlsession.err"
    fi
  fi

  # Network.framework, the same way.
  if [ -x "$WORK/nwconn" ]; then
    if ! limit 30 "$WORK/nwconn" localhost 10443 /a/check "$dir/nwconn.json" 2> "$dir/nwconn.err"; then
      cp "$dir/nwconn.json" "$dir/nwconn.system-trust-error.txt" 2>/dev/null
      echo "system trust failed; retried with the dev CA as this connection's only anchor" > "$dir/nwconn.note"
      limit 30 "$WORK/nwconn" localhost 10443 /a/check "$dir/nwconn.json" "$CA" 2>> "$dir/nwconn.err"
    fi
  fi

  # The same two Swift clients, built with the other SDK.
  if [ -x "$WORK/urlsession-othersdk" ]; then
    limit 30 "$WORK/urlsession-othersdk" "$URL" "$dir/urlsession-othersdk.json" 2> "$dir/urlsession-othersdk.err" || {
      echo "system trust failed; retried with the dev CA as this request's only anchor" > "$dir/urlsession-othersdk.note"
      limit 30 "$WORK/urlsession-othersdk" "$URL" "$dir/urlsession-othersdk.json" "$CA" 2>> "$dir/urlsession-othersdk.err"; }
  fi
  if [ -x "$WORK/nwconn-othersdk" ]; then
    limit 30 "$WORK/nwconn-othersdk" localhost 10443 /a/check "$dir/nwconn-othersdk.json" 2> "$dir/nwconn-othersdk.err" || {
      echo "system trust failed; retried with the dev CA as this connection's only anchor" > "$dir/nwconn-othersdk.note"
      limit 30 "$WORK/nwconn-othersdk" localhost 10443 /a/check "$dir/nwconn-othersdk.json" "$CA" 2>> "$dir/nwconn-othersdk.err"; }
  fi

  # Safari, trusting the dev CA through the System keychain.
  limit 90 python3 -I "$CHECK/safari.py" http://127.0.0.1:4444 "$URL" "$dir/safari.json" 2> "$dir/safari.err"

  # Control: Go's own TLS, which offers X25519MLKEM768.
  "$WORK/gocontrol.bin" "$URL" "$dir/go-control.json" "$CA" 2> "$dir/go-control.err"

  kill $srv
  wait $srv 2>/dev/null
  sleep 1
done
kill $sd 2>/dev/null

python3 -I "$CHECK/summarize.py" "$OUT" | tee "$OUT/results.txt"
