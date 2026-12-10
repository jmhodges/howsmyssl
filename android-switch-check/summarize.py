"""Prints one row per client and clock time from measure.sh's output."""
import json
import os
import sys

out = sys.argv[1]
clocks = {"at-1759": "2026-12-14T17:59:00Z", "at-1801": "2026-12-14T18:01:00Z"}
clients = ["headless", "https", "okhttp", "webview", "go-control"]


def read(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return ""


dev = dict(
    l.split("=", 1) for l in read(os.path.join(out, "device.txt")).splitlines() if "=" in l and l.startswith("ro.")
)
print(
    "android:",
    dev.get("ro.build.version.release", "?"),
    "api",
    dev.get("ro.build.version.sdk", "?"),
    "patch",
    dev.get("ro.build.version.security_patch", "?"),
    "fp",
    dev.get("ro.build.fingerprint", "?"),
)
print("\t".join(["clock", "client", "rating", "tls_version", "post_quantum", "groups", "meta", "error"]))
for d, clk in clocks.items():
    for c in clients:
        base = os.path.join(out, d, c)
        meta = read(base + ".meta.txt")
        keep = [l for l in meta.splitlines() if l.split("=", 1)[0] in ("cipher_suite", "sslcontext_provider", "protocol", "webview_package", "ssl_error_proceeded", "load_error", "timeout")]
        row = [clk, c, "", "", "", "", "; ".join(keep), ""]
        raw = read(base + ".json")
        try:
            j = json.loads(raw)
            row[2] = j.get("rating", "")
            row[3] = j.get("tls_version", "")
            row[4] = str(j.get("post_quantum_key_agreement", ""))
            row[5] = ",".join(j.get("given_named_groups") or [])
        except ValueError:
            err = [l for l in meta.splitlines() if l.startswith("error=")]
            row[7] = " ".join((raw or (err[0] if err else "") or read(base + ".err") or "no output").split())[:400]
        print("\t".join(row))
