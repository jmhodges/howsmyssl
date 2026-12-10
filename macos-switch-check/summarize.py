"""Prints one row per client and clock time from measure.sh's output."""
import json
import os
import sys

out = sys.argv[1]
clocks = {"at-1759": "2026-12-14T17:59:00Z", "at-1801": "2026-12-14T18:01:00Z"}
clients = [
    "curl",
    "urlsession",
    "nwconn",
    "urlsession-othersdk",
    "nwconn-othersdk",
    "safari",
    "go-control",
]


def read(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return ""


macos = read(os.path.join(out, "macos.txt")).splitlines()
info = dict(l.split(":", 1) for l in macos if ":" in l)
osv = "%s (%s) %s" % (
    info.get("ProductVersion", "").strip(),
    info.get("BuildVersion", "").strip(),
    info.get("arch", "").strip(),
)
print("macOS:", osv, "image:", info.get("ImageOS", "").strip(), info.get("ImageVersion", "").strip())
print("\t".join(["clock", "client", "rating", "tls_version", "post_quantum", "trust", "groups", "error"]))
for d, clk in clocks.items():
    for c in clients:
        base = os.path.join(out, d, c)
        trust = "anchor/cacert" if read(base + ".note") else "system"
        if c == "go-control":
            trust = "RootCAs"
        row = [clk, c, "", "", "", trust, "", ""]
        raw = read(base + ".json")
        try:
            j = json.loads(raw)
            row[2] = j.get("rating", "")
            row[3] = j.get("tls_version", "")
            row[4] = str(j.get("post_quantum_key_agreement", ""))
            row[6] = ",".join(j.get("given_named_groups") or [])
        except ValueError:
            row[7] = " ".join((raw or read(base + ".err") or "no output").split())[:300]
        print("\t".join(row))
