"""Prints one row per place, client and clock time from measure.sh's output."""
import glob
import json
import os
import sys

out = sys.argv[1]
clocks = {"at-1759": "2026-12-14T17:59:00Z", "at-1801": "2026-12-14T18:01:00Z"}


def read(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return ""


info = dict(l.split(":", 1) for l in read(os.path.join(out, "macos.txt")).splitlines() if ":" in l)
print("host macOS:", info.get("ProductVersion", "").strip(), "(%s)" % info.get("BuildVersion", "").strip(),
      info.get("arch", "").strip(), "image:", info.get("ImageOS", "").strip(), info.get("ImageVersion", "").strip())
print("\t".join(["place", "clock", "client", "rating", "tls_version", "post_quantum", "trust", "groups", "tls_images", "error"]))
places = ["host"] + sorted(os.path.basename(p) for p in glob.glob(os.path.join(out, "ios-*")))
for place in places:
    for d, clk in clocks.items():
        base_dir = os.path.join(out, place, d)
        for jpath in sorted(glob.glob(os.path.join(base_dir, "*.json"))):
            c = os.path.basename(jpath)[:-5]
            base = jpath[:-5]
            trust = "anchor" if read(base + ".note") else "system"
            if c in ("go-control", "host-urlsession"):
                trust = "anchor"
            if c == "wkwebview":
                t = [l for l in read(os.path.join(base_dir, "wkwebview.out")).splitlines() if l.startswith("WKINFO trust=")]
                trust = t[0].split("=", 1)[1].split()[0] if t else "-"
            imgs = [l.split(": ", 1)[1] for l in read(base + ".err").splitlines() if l.startswith("image: ")]
            # A path inside the simulator runtime's RuntimeRoot is the runtime's own
            # copy; a bare /System/... path doesn't say which by itself.
            where = sorted({"runtime" if "RuntimeRoot" in i else "unprefixed" for i in imgs})
            row = [place, clk, c, "", "", "", trust, "", "+".join(where) or "-", ""]
            raw = read(jpath)
            try:
                j = json.loads(raw)
                row[3] = j.get("rating", "")
                row[4] = j.get("tls_version", "")
                row[5] = str(j.get("post_quantum_key_agreement", ""))
                row[7] = ",".join(j.get("given_named_groups") or [])
            except ValueError:
                row[9] = " ".join((raw or read(base + ".err") or "no output").split())[:300]
            print("\t".join(row))
