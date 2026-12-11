#!/bin/bash
# Builds main's server for the mobile browser check, with two local seams
# that never go to main: the rating clock pinned by HOWSMYSSL_CLOCK (the
# Windows check's file), and every /a/check answer saved to the file
# HOWSMYSSL_ANSWER_LOG names. The second needs one added line in
# howsmyssl.go, right after the answer is rendered; the rating code is not
# touched. The checkout is put back afterwards.
#
# Usage: build-server.sh <checkout of main> <this directory> <output binary>
set -euo pipefail
SITE=$1
CHECK=$2
BIN=$3
cp "$CHECK/../windows-switch-check/zz_clock_env.go.txt" "$SITE/zz_clock_env.go"
cp "$CHECK/zz_answer_log.go.txt" "$SITE/zz_answer_log.go"
cp "$SITE/howsmyssl.go" "$SITE/howsmyssl.go.orig"
trap 'mv "$SITE/howsmyssl.go.orig" "$SITE/howsmyssl.go"; rm -f "$SITE/zz_clock_env.go" "$SITE/zz_answer_log.go"' EXIT
perl -pi -e 's/^(\t*)(bs, status, contentType, err := render\(r, data\))$/$1$2\n$1answerLog(r, bs)/' "$SITE/howsmyssl.go"
if [ "$(grep -c '^[[:space:]]*answerLog(r, bs)$' "$SITE/howsmyssl.go")" != 1 ]; then
  echo "the answer-log line did not go in exactly once"
  exit 1
fi
diff "$SITE/howsmyssl.go.orig" "$SITE/howsmyssl.go" || true
(cd "$SITE" && go build -mod=vendor -o "$BIN" .)
