"""Summarizes the iOS 26 fallback check: for each runtime, try, spoiling mode
and client, what the client sent (in order), what the proxy did to each
connection, whether a fallback retry came, and the server's rating.

argv: <out dir>
"""
import glob
import json
import os
import sys

out = sys.argv[1]


def maxv(r):
    vs = [int(v, 16) for v in r.get("supported_versions") or []
          if (int(v, 16) & 0x0f0f) != 0x0a0a]
    return max(vs) if vs else int(r.get("legacy_version") or "0x0303", 16)


VN = {0x0304: "1.3", 0x0303: "1.2", 0x0302: "1.1", 0x0301: "1.0"}
rows = []
for pf in sorted(glob.glob(os.path.join(out, "ios-*", "try-*", "*.proxy.jsonl"))):
    d = os.path.dirname(pf)
    name = os.path.basename(pf)[: -len(".proxy.jsonl")]
    mode, client = name.split("-", 1)
    rt = os.path.basename(os.path.dirname(d))[4:]
    tr = os.path.basename(d)[4:]
    conns, events = [], {}
    for line in open(pf, errors="replace"):
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if "action" in r:
            conns.append(r)
        elif r.get("event", "").endswith("over") and "conn" in r:
            events[r["conn"]] = r
    answers = {}
    af = os.path.join(d, name + ".answers.jsonl")
    if os.path.exists(af):
        for line in open(af, errors="replace"):
            try:
                rec = json.loads(line)
                a = json.loads(rec.get("answer_body") or "{}")
            except ValueError:
                continue
            answers[rec.get("remote")] = a
    first = maxv(conns[0]) if conns else 0
    seq, retry, down, rating = [], 0, 0, []
    for r in conns:
        v = maxv(r) if "supported_versions" in r or "legacy_version" in r else 0
        tag = "TLS" + VN.get(v, "?")
        if r.get("fallback_scsv"):
            tag += "+SCSV"
            retry += 1
        elif v and first and v < first:
            down += 1
        ev = events.get(r["conn"])
        act = r["action"]
        if ev and "after_s" in ev and act in ("hold", "stall"):
            act += "(%.0fs)" % ev["after_s"]
        a = answers.get(r.get("backend_local"))
        if a:
            rating.append(a.get("rating"))
            act += "=" + a.get("rating", "?")
        seq.append("%s:%s" % (tag, act))
    rows.append((rt, tr, mode, client, len(conns), retry, down, " ".join(seq) or "no connection",
                 ",".join(rating) or "no answer"))

print("runtime | try | mode | client | conns | SCSV retries | lower-version hellos | rating(s) | sequence")
for r in rows:
    print("%s | %s | %s | %s | %d | %d | %d | %s | %s" % (r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[8], r[7]))
print()
tot = {}
for r in rows:
    k = (r[0], r[3], r[2])
    t = tot.setdefault(k, [0, 0])
    t[1] += 1
    if r[5] or r[6]:
        t[0] += 1
print("windows with a fallback retry (SCSV or a lower version), by runtime, client and mode:")
for k in sorted(tot):
    print("  iOS %s %s %s: %d of %d" % (k[0], k[1], k[2], tot[k][0], tot[k][1]))
