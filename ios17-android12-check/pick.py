"""Picks the iOS simulator runtimes this check wants, and an iPhone for each.

argv: runtimes.json devices.json "<wanted versions or prefixes>"
A wanted entry "17" takes every 17.x runtime; "26.3" takes 26.3 and 26.3.x.
Prints "<runtime id> <version> <device udid>" lines; creates an iPhone
device where the image has none for a runtime. What it saw goes to stderr.
"""
import json
import subprocess
import sys


def vkey(v):
    return tuple(int(p) for p in v.split(".") if p.isdigit())


def wanted(v, wants):
    return any(v == w or v.startswith(w + ".") for w in wants)


runtimes = json.load(open(sys.argv[1]))["runtimes"]
devices = json.load(open(sys.argv[2]))["devices"]
wants = sys.argv[3].split()
ios = [r for r in runtimes
       if r.get("platform") == "iOS" or ".SimRuntime.iOS-" in r.get("identifier", "")]
for r in ios:
    print("runtime on this machine:", r["identifier"], r["version"], r.get("buildversion", ""),
          "available" if r.get("isAvailable") else "NOT available: %s" % r.get("availabilityError", ""),
          file=sys.stderr)
picked = sorted([r for r in ios if r.get("isAvailable") and wanted(r["version"], wants)],
                key=lambda r: vkey(r["version"]))
for w in wants:
    if not any(wanted(r["version"], [w]) for r in picked):
        print("wanted but not here:", w, file=sys.stderr)
for r in picked:
    rid = r["identifier"]
    phones = [d for d in devices.get(rid, []) if d.get("isAvailable") and "iPhone" in d["name"]]
    if phones:
        udid = phones[-1]["udid"]
        print("using", phones[-1]["name"], udid, "for", rid, file=sys.stderr)
    else:
        types = [t for t in r.get("supportedDeviceTypes", []) if t.get("productFamily") == "iPhone"]
        if not types:
            print("no iPhone device type for", rid, file=sys.stderr)
            continue
        # The newest iPhone type, but not a Pro Max or Plus: plain is enough.
        plain = [t for t in types if "Max" not in t["name"] and "Plus" not in t["name"]] or types
        t = plain[-1]
        udid = subprocess.run(
            ["xcrun", "simctl", "create", "switch-check-" + r["version"], t["identifier"], rid],
            capture_output=True, text=True,
        ).stdout.strip()
        print("created", t["name"], udid, "for", rid, file=sys.stderr)
    if udid:
        print(rid, r["version"], udid)
