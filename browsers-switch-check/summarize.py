"""Prints one row per browser and clock time from measure.py's output, with
the server's answer next to the hello read from the capture."""
import glob
import json
import os
import sys

out = sys.argv[1]
clocks = {"at-1759": "2026-12-14T17:59:00Z", "at-1801": "2026-12-14T18:01:00Z"}


def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def short(groups):
    return ",".join(g.split("(")[0] for g in groups if not g.startswith("GREASE"))


print(load(os.path.join(out, "machine.txt")).splitlines()[0:4])
for d, clk in clocks.items():
    for sp in sorted(glob.glob(os.path.join(out, d, "*.session.json"))):
        b = os.path.basename(sp).split(".")[0]
        s = json.loads(load(sp) or "{}")
        c = s.get("capabilities", {})
        row = {"clock": clk, "browser": b, "method": s.get("method", "go" if b == "go-control" else ""),
               "version": "%s %s" % (c.get("browserName", ""), c.get("browserVersion", "")),
               "binary_version": s.get("binary_version", ""),
               "ua": s.get("user_agent", "")}
        raw = load(os.path.join(out, d, b + ".json"))
        try:
            j = json.loads(raw)
            row.update({
                "rating": j.get("rating"), "tls_version": j.get("tls_version"),
                "post_quantum": j.get("post_quantum_key_agreement"),
                "given_named_groups": j.get("given_named_groups"),
                "insecure_cipher_suites": j.get("insecure_cipher_suites"),
                "flags": {k: j.get(k) for k in ("ephemeral_keys_supported", "session_ticket_supported",
                                                 "tls_compression_supported", "unknown_cipher_suite_supported",
                                                 "beast_vuln")},
                "suites": len(j.get("given_cipher_suites") or []),
            })
        except ValueError:
            row["error"] = " ".join((raw or "no answer").split())[:400]
            row["session_errors"] = s.get("session_errors")
        ph = load(os.path.join(out, d, b + ".pcap-hellos.json"))
        if ph:
            try:
                hs = [h for h in json.loads(ph) if not h.get("error")]
                row["pcap_hellos"] = len(hs)
                row["pcap_distinct"] = sorted({"groups=%s keyshares=%s versions=%s alpn=%s" % (
                    short(h["supported_groups"]), short(h["key_shares"]),
                    short(h["supported_versions"]), ",".join(h["alpn"])) for h in hs})
            except ValueError:
                row["pcap_error"] = ph[:300]
        side = []
        for f in s.get("side_hellos", []):
            h = json.loads(load(os.path.join(out, d, "side", f)) or "{}")
            side.append("groups=%s keyshares=%s" % (short(h.get("supported_groups", [])), short(h.get("key_shares", []))))
        if side:
            row["side_hellos"] = len(side)
            row["side_distinct"] = sorted(set(side))
        row["fetch_error"] = s.get("fetch_error")
        row["answer_from"] = s.get("answer_from", "fetch")
        print(json.dumps(row))
