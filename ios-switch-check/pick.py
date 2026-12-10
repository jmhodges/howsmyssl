"""Picks which iOS simulator runtimes to measure, and a device for each.

For each major iOS version the image carries, the newest and the oldest
available runtime. Prints "<runtime id> <version> <device udid>" lines,
creating an iPhone device where the image has none for a runtime.
"""
import json
import subprocess
import sys


def vkey(v):
    return tuple(int(p) for p in v.split(".") if p.isdigit())


runtimes = json.load(open(sys.argv[1]))["runtimes"]
devices = json.load(open(sys.argv[2]))["devices"]
ios = [r for r in runtimes
       if (r.get("platform") == "iOS" or ".SimRuntime.iOS-" in r.get("identifier", "")) and r.get("isAvailable")]
for r in ios:
    print("available:", r["identifier"], r["version"], r.get("buildversion", ""), file=sys.stderr)
by_major = {}
for r in ios:
    by_major.setdefault(r["version"].split(".")[0], []).append(r)
picked = []
for m in sorted(by_major, key=int):
    rs = sorted(by_major[m], key=lambda r: vkey(r["version"]))
    picked.append(rs[-1])
    if len(rs) > 1:
        picked.append(rs[0])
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
        t = types[-1]
        udid = subprocess.run(
            ["xcrun", "simctl", "create", "switch-check-" + r["version"], t["identifier"], rid],
            capture_output=True, text=True,
        ).stdout.strip()
        print("created", t["name"], udid, "for", rid, file=sys.stderr)
    if udid:
        print(rid, r["version"], udid)
