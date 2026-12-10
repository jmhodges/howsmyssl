"""Asks whether pull request 1255 changes the session_ticket_supported answer
the desktop browsers get, on their first and on their resumed connections.

Two servers are built on this runner: main (2cfd9d4) and the pull request's
head (0f8d3e0), each with the same local clock seam the earlier switch checks
used (HOWSMYSSL_CLOCK pins the rating clock; the rating code is untouched).
Each runs in turn on https://localhost:10443. For each, at 17:59 and 18:01 UTC
on 14 December, each browser on the image gets a fresh WebDriver session that
loads /a/check, then fetches it three times from the page (default, with
credentials omitted, with credentials included), which in the 10 December runs
made browsers open further, resumed, connections. Every answer is saved.
Where tcpdump exists the loopback traffic is captured, and hellocap writes out
each ClientHello whole (hex), its psk_key_exchange_modes values, whether it
carried session_ticket or pre_shared_key, and whether the server's ServerHello
took the pre-shared key.

Nothing here talks to any outside site. Only /a/check is loaded.

Usage: python3 -I measure.py <main checkout> <pr checkout> <this directory> <out dir>
"""
import glob
import json
import os
import platform
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

SITES = {"main": os.path.abspath(sys.argv[1]), "pr1255": os.path.abspath(sys.argv[2])}
CHECK = os.path.abspath(sys.argv[3])
OUT = os.path.abspath(sys.argv[4])
os.makedirs(OUT, exist_ok=True)
WORK = os.path.join(os.environ.get("RUNNER_TEMP", "/tmp"), "r1255")
os.makedirs(WORK, exist_ok=True)
WIN = os.name == "nt"
MAC = sys.platform == "darwin"
EXE = ".exe" if WIN else ""
URL = "https://localhost:10443/a/check"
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


info = ["platform: " + platform.platform(), "machine: " + platform.machine()]
for k in ("ImageOS", "ImageVersion", "RUNNER_OS", "RUNNER_ARCH"):
    info.append("%s: %s" % (k, os.environ.get(k, "")))
for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
    info.append("env %s: %s" % (k, "set" if os.environ.get(k) else "unset"))
if MAC:
    info.append(run(["sw_vers"])[1])
elif WIN:
    info.append(run(["cmd", "/c", "ver"])[1])
else:
    info.append(run(["cat", "/etc/os-release"])[1])
for name, site in SITES.items():
    info.append("%s commit: %s" % (name, run(["git", "-C", site, "rev-parse", "HEAD"])[1].strip()))
info.append(run(["go", "version"])[1])
save("machine.txt", "\n".join(info) + "\n")

# --- Build both servers with the clock seam, and hellocap --------------------
for name, site in SITES.items():
    seam = os.path.join(site, "zz_clock_env.go")
    shutil.copy(os.path.join(CHECK, "zz_clock_env.go.txt"), seam)
    code, outp = run(["go", "build", "-mod=vendor", "-o", os.path.join(WORK, "howsmyssl-%s%s" % (name, EXE)), "."], cwd=site, timeout=600)
    os.remove(seam)
    if code != 0:
        log(outp)
        sys.exit("server build failed: " + name)

d = os.path.join(WORK, "hellocap-src")
os.makedirs(d, exist_ok=True)
shutil.copy(os.path.join(CHECK, "hellocap", "main.go.txt"), os.path.join(d, "main.go"))
with open(os.path.join(d, "go.mod"), "w") as f:
    f.write("module hellocap\n\ngo 1.27.5\n")
code, outp = run(["go", "build", "-o", os.path.join(WORK, "hellocap" + EXE), "."], cwd=d, timeout=300)
if code != 0:
    log(outp)
    sys.exit("hellocap build failed")
HELLOCAP = os.path.join(WORK, "hellocap" + EXE)


# --- Browsers and drivers (as in browsers-switch-check) ---------------------
def first(*paths):
    for p in paths:
        if p and os.path.isfile(p):
            return p
    return None


def driver(envvar, exe):
    dd = os.environ.get(envvar, "")
    return first(os.path.join(dd, exe + EXE) if dd else None, shutil.which(exe))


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
save("browsers.txt", "\n".join("%s: %s / %s" % (b, bins.get(b), drivers.get(b)) for b in bins) + "\n")

if MAC and bins.get("safari"):
    site = SITES["main"]
    t = [run(["sudo", "safaridriver", "--enable"], timeout=60)[1]]
    t.append(run(["sudo", "security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", "/Library/Keychains/System.keychain",
                  os.path.join(site, "config", "development_ca_cert.pem")], timeout=60)[1])
    t.append(run(["security", "verify-cert", "-c", os.path.join(site, "config", "development_cert.pem"), "-p", "ssl", "-s", "localhost"])[1])
    save("safari-setup.txt", "\n".join(t))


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
                "moz:firefoxOptions": {"binary": bins[b], "args": ["-headless"],
                                       "prefs": {"devtools.jsonview.enabled": False}}}
    return {"browserName": "safari"}


PORTS = {"chrome": 9515, "edge": 9516, "firefox": 4444, "safari": 4445}


def start_driver(b, dd):
    port = PORTS[b]
    if b == "firefox":
        args = [drivers[b], "--port", str(port)]
    elif b == "safari":
        args = [drivers[b], "-p", str(port)]
    else:
        args = [drivers[b], "--port=%d" % port]
    lf = open(os.path.join(dd, b + ".driver.log"), "w")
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
         " fetch(arguments[0], Object.assign({cache: 'no-store'}, arguments[1])).then(r => r.text())"
         ".then(done, e => done('ERROR: fetch: ' + e));")
STEPS = [("fetch-default", {}), ("fetch-omit", {"credentials": "omit"}), ("fetch-include", {"credentials": "include"})]


def drive(b, dd):
    res = {"browser": b}
    p, base = start_driver(b, dd)
    try:
        sess = None
        for extra in ([[]] if b in ("firefox", "safari") else [[], ["--no-sandbox"]]):
            try:
                s = wd(base, "POST", "/session", {"capabilities": {"alwaysMatch": caps(b, extra)}})
                sess = s["value"]["sessionId"]
                c = s["value"].get("capabilities", {})
                res["browser_version"] = c.get("browserVersion")
                res["extra_args"] = extra
                break
            except Exception as e:  # noqa: BLE001
                res.setdefault("session_errors", []).append(str(e)[:600])
        if not sess:
            return res
        try:
            answers = {}
            try:
                wd(base, "POST", "/session/%s/url" % sess, {"url": URL})
                answers["navigate"] = wd(base, "POST", "/session/%s/execute/sync" % sess,
                                         {"script": "return document.body ? document.body.innerText : ''", "args": []})["value"]
            except Exception as e:  # noqa: BLE001
                answers["navigate"] = "ERROR: " + str(e)[:500]
            for name, opt in STEPS:
                time.sleep(0.5)
                try:
                    answers[name] = wd(base, "POST", "/session/%s/execute/async" % sess, {"script": FETCH, "args": [URL, opt]})["value"]
                except Exception as e:  # noqa: BLE001
                    answers[name] = "ERROR: " + str(e)[:500]
            for name, text in answers.items():
                with open(os.path.join(dd, "%s.%s.json" % (b, name)), "w", encoding="utf-8") as f:
                    f.write(text)
            res["user_agent"] = wd(base, "POST", "/session/%s/execute/sync" % sess, {"script": "return navigator.userAgent", "args": []})["value"]
        finally:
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


def field(text, key):
    try:
        return json.loads(text).get(key)
    except Exception:  # noqa: BLE001
        return "no answer"


browsers = [b for b in ("chrome", "edge", "firefox", "safari") if bins.get(b) and drivers.get(b)]
summary = []
for tree, site in SITES.items():
    for label, clk in CLOCKS.items():
        dd = os.path.join(OUT, tree, "at-" + label)
        os.makedirs(dd, exist_ok=True)
        env = dict(os.environ, HOWSMYSSL_CLOCK=clk)
        srv = subprocess.Popen([os.path.join(WORK, "howsmyssl-%s%s" % (tree, EXE)), "-httpsAddr=:10443", "-httpAddr=127.0.0.1:10080",
                                "-adminAddr=127.0.0.1:4567", "-vhost=localhost:10443"],
                               cwd=site, env=env, stdout=open(os.path.join(dd, "server.stdout.log"), "w"),
                               stderr=open(os.path.join(dd, "server.stderr.log"), "w"))
        up = False
        for _ in range(100):
            try:
                urllib.request.urlopen("http://127.0.0.1:10080/healthcheck", timeout=2)
                up = True
                break
            except Exception:  # noqa: BLE001
                time.sleep(0.2)
        if not up:
            sys.exit("server did not start: %s %s" % (tree, clk))
        for b in browsers:
            log("== %s %s %s" % (tree, b, clk))
            cap = tcpdump_start(os.path.join(dd, b + ".pcap"))
            r = drive(b, dd)
            tcpdump_stop(cap)
            hellos = []
            if cap:
                code, outp = run([HELLOCAP, "pcap", os.path.join(dd, b + ".pcap"), "10443"])
                with open(os.path.join(dd, b + ".pcap-hellos.json"), "w") as f:
                    f.write(outp)
                try:
                    hellos = json.loads(outp)
                except ValueError:
                    pass
            with open(os.path.join(dd, b + ".session.json"), "w") as f:
                json.dump(r, f, indent=1, default=str)
            row = "%s %s %s %s |" % (tree, label, b, r.get("browser_version"))
            for name in ["navigate"] + [s[0] for s in STEPS]:
                fp = os.path.join(dd, "%s.%s.json" % (b, name))
                text = open(fp, encoding="utf-8").read() if os.path.exists(fp) else ""
                row += " %s=%s/%s" % (name, field(text, "session_ticket_supported"), field(text, "rating"))
            row += " | hellos:"
            for h in hellos:
                row += " [ticket_ext=%s modes=%s psk_ids=%s %s]" % (h.get("session_ticket_extension"), h.get("psk_key_exchange_modes"),
                                                                   h.get("pre_shared_key_identities"), h.get("server_hello"))
            summary.append(row)
            log(row)
        srv.terminate()
        try:
            srv.wait(10)
        except Exception:  # noqa: BLE001
            srv.kill()
        time.sleep(1)

save("results.txt", "\n".join(summary) + "\n")
