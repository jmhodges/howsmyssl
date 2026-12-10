"""Measures how howsmyssl rates the desktop browsers on a GitHub runner just
before and just after the 2026-12-14 18:00 UTC switch.

The server is main's code, built and run on this runner only, with its rating
clock pinned by HOWSMYSSL_CLOCK. Each browser is driven by its own WebDriver
to https://localhost:10443/a/check and its answer saved. Where tcpdump exists
(Linux, macOS) the loopback traffic of each browser is captured too, so the
hello that was rated can be read byte for byte. Every browser is also sent
once to a second local port where hellocap saves its hello and hangs up.

Nothing here talks to any outside site. Only /a/check is loaded: the HTML
front page carries an analytics script that would call out.

Usage: python3 -I measure.py <checkout of main> <this directory> <out dir>
"""
import glob
import html
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request

SITE = os.path.abspath(sys.argv[1])
CHECK = os.path.abspath(sys.argv[2])
OUT = os.path.abspath(sys.argv[3])
os.makedirs(OUT, exist_ok=True)
WORK = os.path.join(os.environ.get("RUNNER_TEMP", "/tmp"), "bsc")
os.makedirs(WORK, exist_ok=True)
WIN = os.name == "nt"
MAC = sys.platform == "darwin"
EXE = ".exe" if WIN else ""
CA = os.path.join(SITE, "config", "development_ca_cert.pem")
URL = "https://localhost:10443/a/check"
SIDE = "https://localhost:10444/side-hello"
CLOCKS = {"1759": "2026-12-14T17:59:00Z", "1801": "2026-12-14T18:01:00Z"}


def log(*a):
    print(*a, flush=True)


def save(path, text):
    with open(os.path.join(OUT, path), "w", encoding="utf-8") as f:
        f.write(text)


def run(cmd, **kw):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=kw.pop("timeout", 120), **kw)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except Exception as e:  # noqa: BLE001 - every failure is recorded, not raised
        return -1, "ERROR: %r" % (e,)


# --- The machine ------------------------------------------------------------
info = ["platform: " + platform.platform(), "machine: " + platform.machine()]
for k in ("ImageOS", "ImageVersion", "RUNNER_OS", "RUNNER_ARCH"):
    info.append("%s: %s" % (k, os.environ.get(k, "")))
for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "no_proxy", "ALL_PROXY"):
    info.append("env %s: %s" % (k, "set" if os.environ.get(k) else "unset"))
if MAC:
    info.append(run(["sw_vers"])[1])
elif WIN:
    info.append(run(["cmd", "/c", "ver"])[1])
else:
    info.append(run(["cat", "/etc/os-release"])[1])
save("machine.txt", "\n".join(info) + "\n")

# --- Build the server from main with the local clock seam, and the helpers ---
seam = os.path.join(SITE, "zz_clock_env.go")
shutil.copy(os.path.join(CHECK, "..", "windows-switch-check", "zz_clock_env.go.txt"), seam)
code, outp = run(["go", "build", "-mod=vendor", "-o", os.path.join(WORK, "howsmyssl" + EXE), "."], cwd=SITE, timeout=600)
os.remove(seam)
if code != 0:
    log(outp)
    sys.exit("server build failed")


def build_tool(name, src):
    d = os.path.join(WORK, name)
    os.makedirs(d, exist_ok=True)
    shutil.copy(src, os.path.join(d, "main.go"))
    with open(os.path.join(d, "go.mod"), "w") as f:
        f.write("module %s\n\ngo 1.27.5\n" % name)
    code, outp = run(["go", "build", "-o", os.path.join(WORK, name + ".bin" + EXE), "."], cwd=d, timeout=300)
    if code != 0:
        log(outp)
        sys.exit(name + " build failed")
    return os.path.join(WORK, name + ".bin" + EXE)


GOCONTROL = build_tool("gocontrol", os.path.join(CHECK, "..", "macos-switch-check", "gocontrol", "main.go.txt"))
HELLOCAP = build_tool("hellocap", os.path.join(CHECK, "hellocap", "main.go.txt"))
save("go-version.txt", run(["go", "version"])[1])


# --- Find the browsers and their drivers -----------------------------------
def first(*paths):
    for p in paths:
        if p and os.path.isfile(p):
            return p
    return None


def driver(envvar, exe):
    d = os.environ.get(envvar, "")
    return first(os.path.join(d, exe + EXE) if d else None, shutil.which(exe))


PF = os.environ.get("ProgramFiles", r"C:\Program Files")
PF86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
if WIN:
    bins = {
        "chrome": first(os.path.join(PF, r"Google\Chrome\Application\chrome.exe"), os.path.join(PF86, r"Google\Chrome\Application\chrome.exe")),
        "edge": first(os.path.join(PF86, r"Microsoft\Edge\Application\msedge.exe"), os.path.join(PF, r"Microsoft\Edge\Application\msedge.exe")),
        "firefox": first(os.path.join(PF, r"Mozilla Firefox\firefox.exe"), os.path.join(PF86, r"Mozilla Firefox\firefox.exe")),
    }
elif MAC:
    bins = {
        "chrome": first("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
        "edge": first("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
        "firefox": first("/Applications/Firefox.app/Contents/MacOS/firefox"),
        "safari": first("/Applications/Safari.app/Contents/MacOS/Safari"),
    }
else:
    bins = {
        "chrome": first("/usr/bin/google-chrome-stable", "/usr/bin/google-chrome", "/opt/google/chrome/chrome"),
        "edge": first("/usr/bin/microsoft-edge-stable", "/usr/bin/microsoft-edge", "/opt/microsoft/msedge/msedge"),
        "firefox": first(os.path.realpath(shutil.which("firefox")) if shutil.which("firefox") else None, "/usr/lib/firefox/firefox"),
    }
drivers = {
    "chrome": driver("CHROMEWEBDRIVER", "chromedriver"),
    "edge": driver("EDGEWEBDRIVER", "msedgedriver"),
    "firefox": driver("GECKOWEBDRIVER", "geckodriver"),
    "safari": first("/usr/bin/safaridriver") if MAC else None,
}


def file_version(path):
    if not path:
        return "not installed"
    if WIN:
        return run(["powershell", "-NoProfile", "-Command", "(Get-Item '%s').VersionInfo.ProductVersion" % path])[1].strip()
    if path.endswith("/Safari"):
        return run(["defaults", "read", "/Applications/Safari.app/Contents/Info", "CFBundleShortVersionString"])[1].strip()
    return (run([path, "--version"])[1].strip().splitlines() or [""])[0]


inv = []
for b in ("chrome", "edge", "firefox", "safari"):
    if b == "safari" and not MAC:
        continue
    inv.append("%s binary: %s (%s)" % (b, bins.get(b), file_version(bins.get(b))))
    d = drivers.get(b)
    inv.append("%s driver: %s (%s)" % (b, d, run([d, "--version"])[1].strip() if d and b != "safari" else "-"))
save("browsers.txt", "\n".join(inv) + "\n")
log("\n".join(inv))

# Browser policies the image may set; a TLS or post-quantum policy here would
# change what the browser offers, so it is recorded.
pol = []
if WIN:
    for k in (r"HKLM\SOFTWARE\Policies\Google\Chrome", r"HKLM\SOFTWARE\Policies\Microsoft\Edge", r"HKLM\SOFTWARE\Policies\Mozilla\Firefox"):
        pol.append("== reg query %s /s\n%s" % (k, run(["reg", "query", k, "/s"])[1]))
elif MAC:
    for d in ("com.google.Chrome", "com.microsoft.Edge", "org.mozilla.firefox"):
        pol.append("== defaults read %s\n%s" % (d, run(["defaults", "read", "/Library/Preferences/" + d])[1]))
    pol.append("== /Library/Managed Preferences\n" + "\n".join(glob.glob("/Library/Managed Preferences/**", recursive=True)))
else:
    for g in ("/etc/opt/chrome/policies/**/*.json", "/etc/opt/edge/policies/**/*.json", "/etc/firefox/policies/*.json", "/usr/lib/firefox/distribution/policies.json"):
        for p in glob.glob(g, recursive=True):
            pol.append("== %s\n%s" % (p, open(p).read()))
for p in glob.glob(os.path.join(os.path.dirname(bins["firefox"] or "/nonexistent"), "distribution", "policies.json")):
    pol.append("== %s\n%s" % (p, open(p).read()))
save("browser-policies.txt", "\n".join(pol) + "\n(end)\n")

# --- Trust for Safari, which has no insecure-certificate option -------------
if MAC and bins.get("safari"):
    t = [run(["sudo", "safaridriver", "--enable"], timeout=60)[1]]
    t.append(run(["sudo", "security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", "/Library/Keychains/System.keychain", CA], timeout=60)[1])
    t.append(run(["security", "verify-cert", "-c", os.path.join(SITE, "config", "development_cert.pem"), "-p", "ssl", "-s", "localhost"])[1])
    save("safari-setup.txt", "\n".join(t))


# --- WebDriver --------------------------------------------------------------
def wd(base, method, path, body=None, timeout=90):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        raise RuntimeError("%s %s: %s" % (method, path, e.read().decode(errors="replace")[:2000]))


def caps(b, extra_args):
    if b == "chrome":
        return {"browserName": "chrome", "acceptInsecureCerts": True,
                "goog:chromeOptions": {"binary": bins[b], "args": ["--headless=new", "--no-first-run", "--no-default-browser-check"] + extra_args}}
    if b == "edge":
        return {"browserName": "MicrosoftEdge", "acceptInsecureCerts": True,
                "ms:edgeOptions": {"binary": bins[b], "args": ["--headless=new", "--no-first-run", "--no-default-browser-check"] + extra_args}}
    if b == "firefox":
        return {"browserName": "firefox", "acceptInsecureCerts": True,
                # Firefox's JSON viewer page can't fetch(); turning the viewer
                # off shows the answer as plain text. It touches no TLS setting.
                "moz:firefoxOptions": {"binary": bins[b], "args": ["-headless"],
                                       "prefs": {"devtools.jsonview.enabled": False}}}
    return {"browserName": "safari"}


PORTS = {"chrome": 9515, "edge": 9516, "firefox": 4444, "safari": 4445}


def start_driver(b, d):
    port = PORTS[b]
    if b == "firefox":
        args = [drivers[b], "--port", str(port)]
    elif b == "safari":
        args = [drivers[b], "-p", str(port)]
    else:
        args = [drivers[b], "--port=%d" % port]
    lf = open(os.path.join(d, b + ".driver.log"), "w")
    p = subprocess.Popen(args, stdout=lf, stderr=subprocess.STDOUT)
    base = "http://127.0.0.1:%d" % port
    for _ in range(100):
        try:
            if wd(base, "GET", "/status", timeout=5)["value"].get("ready", True):
                return p, base
        except Exception:  # noqa: BLE001
            time.sleep(0.3)
    return p, base


FETCH = ("const done = arguments[arguments.length - 1];"
         " fetch(arguments[0], {cache: 'no-store'}).then(r => r.text())"
         ".then(done, e => done('ERROR: fetch: ' + e));")


def drive(b, d):
    """Returns a dict of what the session saw. Writes <b>.json, the answer."""
    res = {"browser": b, "method": "webdriver", "binary_version": file_version(bins[b])}
    p, base = start_driver(b, d)
    try:
        sess = None
        tries = [[]] if b in ("firefox", "safari") else [[], ["--no-sandbox"]]
        for extra in tries:
            try:
                s = wd(base, "POST", "/session", {"capabilities": {"alwaysMatch": caps(b, extra)}})
                sess = s["value"]["sessionId"]
                res["capabilities"] = s["value"].get("capabilities", {})
                res["extra_args"] = extra
                break
            except Exception as e:  # noqa: BLE001
                res.setdefault("session_errors", []).append(str(e)[:600])
        if not sess:
            return res
        try:
            try:
                wd(base, "POST", "/session/%s/url" % sess, {"url": URL})
            except Exception as e:  # noqa: BLE001
                res["navigate_error"] = str(e)[:1000]
            ans = wd(base, "POST", "/session/%s/execute/async" % sess, {"script": FETCH, "args": [URL]})["value"]
            try:
                json.loads(ans)
            except ValueError:
                # Fall back to the text of the page the navigation loaded.
                res["fetch_error"] = ans[:300]
                ans = wd(base, "POST", "/session/%s/execute/sync" % sess, {"script": "return document.body ? document.body.innerText : ''", "args": []})["value"]
                res["answer_from"] = "navigation page text"
            with open(os.path.join(d, b + ".json"), "w", encoding="utf-8") as f:
                f.write(ans)
            res["user_agent"] = wd(base, "POST", "/session/%s/execute/sync" % sess, {"script": "return navigator.userAgent", "args": []})["value"]
            # The browser's own view of its flags and settings.
            pages = {"chrome": ["chrome://version", "chrome://policy"], "edge": ["edge://version", "edge://policy"],
                     "firefox": ["about:policies"], "safari": []}[b]
            for pg in pages:
                try:
                    wd(base, "POST", "/session/%s/url" % sess, {"url": pg})
                    time.sleep(1)
                    txt = wd(base, "POST", "/session/%s/execute/sync" % sess, {"script": "return document.body ? document.body.innerText : ''", "args": []})["value"]
                    with open(os.path.join(d, "%s.%s.txt" % (b, re.sub(r"\W+", "_", pg))), "w", encoding="utf-8") as f:
                        f.write(txt)
                except Exception as e:  # noqa: BLE001
                    res.setdefault("page_errors", []).append("%s: %s" % (pg, str(e)[:300]))
            # One more hello, to the side port, for its key shares.
            try:
                wd(base, "POST", "/session/%s/url" % sess, {"url": SIDE}, timeout=30)
            except Exception as e:  # noqa: BLE001
                res["side_navigate"] = str(e)[:200]
        finally:
            prof = res.get("capabilities", {}).get("moz:profile")
            if prof:
                tls = []
                for fn in ("prefs.js", "user.js"):
                    fp = os.path.join(prof, fn)
                    if os.path.exists(fp):
                        tls += [fn + ": " + l.strip() for l in open(fp, encoding="utf-8", errors="replace")
                                if re.search(r"security\.(tls|ssl)|kyber|mlkem|xyber|curve|ech", l, re.I)]
                res["firefox_profile_tls_prefs"] = tls
            try:
                wd(base, "DELETE", "/session/%s" % sess)
            except Exception:  # noqa: BLE001
                pass
    finally:
        p.terminate()
        try:
            p.wait(10)
        except Exception:  # noqa: BLE001
            p.kill()
    return res


def dump_dom(b, d):
    """Driverless fallback for Chrome and Edge: the browser prints the page."""
    for extra in ([], ["--no-sandbox"]):
        prof = os.path.join(WORK, "profile-%s-%d" % (b, int(time.time() * 1000)))
        # The same background-traffic switch chromedriver passes.
        code, outp = run([bins[b], "--headless=new", "--ignore-certificate-errors", "--no-first-run",
                          "--disable-background-networking", "--user-data-dir=" + prof] + extra + ["--dump-dom", URL], timeout=90)
        m = re.search(r"\{.*\}", outp, re.S)
        if m:
            break
    with open(os.path.join(d, b + ".json"), "w", encoding="utf-8") as f:
        f.write(html.unescape(m.group(0)) if m else "ERROR: dump-dom: " + outp[-1500:])
    return {"browser": b, "method": "dump-dom", "exit": code, "extra_args": extra, "binary_version": file_version(bins[b])}


def tcpdump_start(path):
    if WIN or not shutil.which("tcpdump"):
        return None
    iface = "lo0" if MAC else "lo"
    p = subprocess.Popen(["sudo", "tcpdump", "-i", iface, "-U", "-s", "0", "-w", path, "tcp port 10443"],
                         stdout=subprocess.DEVNULL, stderr=open(path + ".log", "w"))
    time.sleep(1.5)
    return p


def tcpdump_stop(p):
    if not p:
        return
    time.sleep(1)
    subprocess.run(["sudo", "kill", "-INT", str(p.pid)])
    try:
        p.wait(10)
    except Exception:  # noqa: BLE001
        subprocess.run(["sudo", "kill", "-9", str(p.pid)])


# --- Measure ----------------------------------------------------------------
browsers = [b for b in ("chrome", "edge", "firefox", "safari") if bins.get(b) and (drivers.get(b) or b in ("chrome", "edge"))]
for label, clk in CLOCKS.items():
    d = os.path.join(OUT, "at-" + label)
    os.makedirs(d, exist_ok=True)
    env = dict(os.environ, HOWSMYSSL_CLOCK=clk)
    srv = subprocess.Popen([os.path.join(WORK, "howsmyssl" + EXE), "-httpsAddr=:10443", "-httpAddr=127.0.0.1:10080",
                            "-adminAddr=127.0.0.1:4567", "-vhost=localhost:10443"],
                           cwd=SITE, env=env, stdout=open(os.path.join(d, "server.stdout.log"), "w"),
                           stderr=open(os.path.join(d, "server.stderr.log"), "w"))
    side = subprocess.Popen([HELLOCAP, "listen", "127.0.0.1:10444", os.path.join(d, "side")],
                            stdout=subprocess.DEVNULL, stderr=open(os.path.join(d, "side.log"), "w"))
    up = False
    for _ in range(100):
        try:
            urllib.request.urlopen("http://127.0.0.1:10080/healthcheck", timeout=2)
            up = True
            break
        except Exception:  # noqa: BLE001
            time.sleep(0.2)
    if not up:
        sys.exit("server did not start for " + clk)
    runs = []
    for b in browsers:
        log("== %s at %s" % (b, clk))
        before = set(glob.glob(os.path.join(d, "side", "*.json")))
        cap = tcpdump_start(os.path.join(d, b + ".pcap"))
        r = drive(b, d) if drivers.get(b) else {"browser": b, "session_errors": ["no driver"]}
        if b in ("chrome", "edge") and not os.path.exists(os.path.join(d, b + ".json")):
            tcpdump_stop(cap)
            r["webdriver"] = dict(r)
            cap = tcpdump_start(os.path.join(d, b + ".pcap"))
            r.update(dump_dom(b, d))
        tcpdump_stop(cap)
        time.sleep(0.5)
        r["side_hellos"] = sorted(os.path.basename(x) for x in set(glob.glob(os.path.join(d, "side", "*.json"))) - before)
        if cap:
            code, outp = run([HELLOCAP, "pcap", os.path.join(d, b + ".pcap"), "10443"])
            with open(os.path.join(d, b + ".pcap-hellos.json"), "w") as f:
                f.write(outp)
        with open(os.path.join(d, b + ".session.json"), "w") as f:
            json.dump(r, f, indent=1, default=str)
        runs.append(r)
    code, outp = run([GOCONTROL, URL, os.path.join(d, "go-control.json"), CA])
    with open(os.path.join(d, "go-control.session.json"), "w") as f:
        json.dump({"browser": "go-control", "method": "go", "exit": code, "output": outp[-500:]}, f)
    for p in (srv, side):
        p.terminate()
        try:
            p.wait(10)
        except Exception:  # noqa: BLE001
            p.kill()
    time.sleep(1)

code, outp = run([sys.executable, "-I", os.path.join(CHECK, "summarize.py"), OUT])
save("results.txt", outp)
log(outp)
