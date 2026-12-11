"""Summarizes one job of the mobile browser switch check.

For each place (an Android image, or an iOS runtime) and each pinned clock:
the browser's answer from main's server (rating, TLS version, post-quantum,
groups), and every ClientHello tcpdump saw on the server's port, for the
page's request and for a plain navigation. GREASE values are left out of the
group lists here; the saved files keep them.

Usage: python3 -I summarize.py <out dir>
"""
import glob
import json
import os
import re
import sys

OUT = os.path.abspath(sys.argv[1])


def load(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def nogrease(xs):
    return [re.sub(r"\(0x[0-9a-f]+\)$", "", x) for x in (xs or []) if not x.startswith("GREASE")]


def browser(ua):
    for pat in (r"(Chrome/[\d.]+)", r"(Version/[\d.]+ Mobile/\w+ Safari/[\d.]+)", r"(Safari/[\d.]+)"):
        m = re.search(pat, ua or "")
        if m:
            return m.group(1)
    return "?"


def answer(path):
    j = load(path)
    if j is None:
        return ["no answer"] + ["-"] * 5
    if j.get("error") or not j.get("body"):
        return ["error: %s" % (j.get("error") or "empty body (status %s)" % j.get("status")), "-", "-", "-", browser(j.get("ua")), "-"]
    try:
        a = json.loads(j["body"])
    except ValueError:
        return ["unparsed body", "-", "-", "-", browser(j.get("ua")), "-"]
    return [a.get("rating"), a.get("tls_version"), str(a.get("post_quantum_key_agreement")),
            ",".join(nogrease(a.get("given_named_groups"))), browser(j.get("ua")),
            str(len(a.get("given_cipher_suites") or []))]


def hellos(path):
    hs = load(path)
    if hs is None:
        return "no capture"
    if not hs:
        return "no hello captured"
    seen = {}
    for h in hs:
        if h.get("error") and not h.get("supported_groups"):
            k = "unparsed: " + h["error"]
        else:
            k = "groups=%s shares=%s versions=%s" % (
                ",".join(nogrease(h.get("supported_groups"))), ",".join(nogrease(h.get("key_shares"))),
                ",".join(nogrease(h.get("supported_versions"))))
        seen[k] = seen.get(k, 0) + 1
    return " | ".join("%dx %s" % (n, k) for k, n in seen.items())


places = []
if glob.glob(os.path.join(OUT, "at-*")):
    dev = open(os.path.join(OUT, "device.txt"), errors="replace").read() if os.path.exists(os.path.join(OUT, "device.txt")) else ""
    rel = re.search(r"ro.build.version.release=(.*)", dev)
    sdk = re.search(r"ro.build.version.sdk=(.*)", dev)
    places.append(("android-%s(api%s)" % (rel.group(1).strip() if rel else "?", sdk.group(1).strip() if sdk else "?"), OUT, "chrome"))
for d in sorted(glob.glob(os.path.join(OUT, "ios-*"))):
    places.append((os.path.basename(d), d, "safari"))

print("place\tclock\tbrowser_answer\trating\ttls_version\tpost_quantum\tgroups\tua_version\tsuites\tgo_control")
for name, d, b in places:
    for at in sorted(glob.glob(os.path.join(d, "at-*"))):
        clock = os.path.basename(at)[3:]
        r = answer(os.path.join(at, b + "-fetch.json"))
        gc = load(os.path.join(at, "go-control.json"))
        gcr = gc.get("rating") if isinstance(gc, dict) else "?"
        print("\t".join([name, clock, b] + [str(x) for x in r[:4]] + [r[4], r[5], str(gcr)]))
print()
print("place\tclock\tserver-side answers (every /a/check the server answered; count, client, rating, TLS, post-quantum, groups)")
for name, d, b in places:
    for at in sorted(glob.glob(os.path.join(d, "at-*"))):
        clock = os.path.basename(at)[3:]
        seen = {}
        try:
            lines = open(os.path.join(at, "answers.jsonl"), errors="replace").read().splitlines()
        except OSError:
            lines = []
        for ln in lines:
            try:
                j = json.loads(ln)
                a = json.loads(j["answer_body"])
            except (ValueError, KeyError):
                continue
            k = "%s | %s | %s | %s | %s" % (browser(j.get("user_agent")) if "Go-http-client" not in j.get("user_agent", "") else "go-control",
                                           a.get("rating"), a.get("tls_version"), a.get("post_quantum_key_agreement"),
                                           ",".join(nogrease(a.get("given_named_groups"))))
            seen[k] = seen.get(k, 0) + 1
        print("\t".join([name, clock, " || ".join("%dx %s" % (n, k) for k, n in seen.items()) or "none"]))
print()
print("place\tclock\tcapture\thellos seen on the server's port (GREASE left out)")
for name, d, b in places:
    for at in sorted(glob.glob(os.path.join(d, "at-*"))):
        clock = os.path.basename(at)[3:]
        for kind in ("fetch", "nav"):
            print("\t".join([name, clock, b + "-" + kind, hellos(os.path.join(at, "%s-%s.pcap-hellos.json" % (b, kind)))]))
