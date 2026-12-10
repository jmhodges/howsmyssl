"""Loads a URL in Safari through safaridriver (WebDriver) and saves the page's
text. Safari runs with its own default TLS settings; this only drives it.

Usage: safari.py <webdriver base URL> <url> <out-file>
"""
import json
import sys
import urllib.request

base, url, out = sys.argv[1], sys.argv[2], sys.argv[3]


def call(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        base + path, data=data, method=method, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


try:
    s = call("POST", "/session", {"capabilities": {"alwaysMatch": {"browserName": "safari"}}})
    sid = s["value"]["sessionId"]
    with open(out + ".caps.json", "w") as f:
        json.dump(s["value"].get("capabilities", {}), f)
    try:
        call("POST", "/session/%s/url" % sid, {"url": url})
        # Read the answer with fetch() rather than the page's text, in case
        # Safari shows JSON in a viewer of its own.
        v = call(
            "POST",
            "/session/%s/execute/async" % sid,
            {
                "script": "const done = arguments[arguments.length - 1];"
                " fetch(arguments[0], {cache: 'no-store'}).then(r => r.text())"
                ".then(done, e => done('ERROR: fetch: ' + e));",
                "args": [url],
            },
        )["value"]
        with open(out, "w") as f:
            f.write(v)
    finally:
        call("DELETE", "/session/%s" % sid)
except Exception as e:
    msg = str(e)
    if hasattr(e, "read"):
        msg += " " + e.read().decode(errors="replace")
    with open(out, "w") as f:
        f.write("ERROR: " + msg)
    sys.exit(1)
