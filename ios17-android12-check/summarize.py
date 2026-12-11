"""Summarizes one job of the iOS 17 / Android 12 switch check.

Walks <out>, finds every at-1759 and at-1801 folder, and for each client
window there prints:
  - one ANSWER row per answer main's server sent (from <window>.answers.jsonl),
    with the client named from its User-Agent;
  - one HELLO row per ClientHello tcpdump saw (from <window>.pcap-hellos.json).
GREASE values are left out of the group lists here; the saved files keep them.

Usage: python3 -I summarize.py <out dir>
"""
import glob
import json
import os
import re
import sys

OUT = os.path.abspath(sys.argv[1])
CLOCKS = {"at-1759": "17:59", "at-1801": "18:01"}


def nogrease(xs):
    return [re.sub(r"\(0x[0-9a-f]+\)$", "", x) for x in (xs or []) if not str(x).startswith("GREASE")]


def who(ua):
    ua = ua or ""
    for pat, name in ((r"okhttp/[\d.]+", None), (r"Chrome/[\d.]+", None),
                      (r"Version/[\d.]+ Mobile/\w+ Safari/[\d.]+", None),
                      (r"CFNetwork/[\d.]+", None), (r"Dalvik/[\d.]+", None), (r"Go-http-client/[\d.]+", None)):
        m = re.search(pat, ua)
        if m:
            s = m.group(0)
            if "Chrome/" in s and "; wv)" in ua:
                s = "WebView " + s
            return s
    return ua[:60] or "(no user agent)"


def place():
    p = []
    dev = os.path.join(OUT, "device.txt")
    if os.path.exists(dev):
        d = {}
        for line in open(dev, errors="replace"):
            if line.startswith("ro.") and "=" in line:
                k, v = line.strip().split("=", 1)
                d[k] = v
        p.append("android %s api %s patch %s fp %s" % (
            d.get("ro.build.version.release", "?"), d.get("ro.build.version.sdk", "?"),
            d.get("ro.build.version.security_patch", "?"), d.get("ro.build.fingerprint", "?")))
    return p


for line in place():
    print("place:", line)
print("\t".join(["kind", "where", "clock", "window", "client", "rating", "tls", "pq", "groups", "suites", "detail"]))
for clockdir in sorted(glob.glob(os.path.join(OUT, "**", "at-*"), recursive=True)):
    clk = CLOCKS.get(os.path.basename(clockdir), os.path.basename(clockdir))
    where = os.path.relpath(os.path.dirname(clockdir), OUT)
    where = "." if where == "." else where
    windows = sorted({re.sub(r"\.(answers\.jsonl|pcap)$", "", os.path.basename(f))
                      for f in glob.glob(os.path.join(clockdir, "*.answers.jsonl")) + glob.glob(os.path.join(clockdir, "*.pcap"))})
    for w in windows:
        n = 0
        try:
            lines = open(os.path.join(clockdir, w + ".answers.jsonl"), errors="replace").read().splitlines()
        except OSError:
            lines = []
        for line in lines:
            try:
                rec = json.loads(line)
                a = json.loads(rec.get("answer_body") or "{}")
            except ValueError:
                continue
            n += 1
            print("\t".join(["ANSWER", where, clk, w, who(rec.get("user_agent")), str(a.get("rating")),
                             str(a.get("tls_version")), str(a.get("post_quantum_key_agreement")),
                             ",".join(nogrease(a.get("given_named_groups"))),
                             str(len(a.get("given_cipher_suites") or [])), rec.get("remote", "")]))
        if n == 0:
            print("\t".join(["ANSWER", where, clk, w, "-", "no answer", "-", "-", "-", "-", ""]))
        try:
            hs = json.load(open(os.path.join(clockdir, w + ".pcap-hellos.json"), errors="replace"))
        except (OSError, ValueError):
            hs = None
        if not hs:
            print("\t".join(["HELLO", where, clk, w, "-", "no hello captured" if hs == [] else "no capture",
                             "-", "-", "-", "-", ""]))
            continue
        for h in hs:
            if h.get("error"):
                print("\t".join(["HELLO", where, clk, w, "-", "error", "-", "-", "-", "-", h["error"]]))
                continue
            print("\t".join(["HELLO", where, clk, w, "-", "-", ",".join(h.get("supported_versions") or []) or h.get("legacy_version", ""),
                             "-", ",".join(nogrease(h.get("supported_groups"))), str(len(h.get("cipher_suites") or [])),
                             "%s %s" % (h.get("flow", ""), h.get("server_hello", ""))]))
