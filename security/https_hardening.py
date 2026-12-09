#!/usr/bin/env python3
"""https_hardening.py - one-file HTTPS hardening tool (stdlib only).

Usage:
  python3 https_hardening.py audit   example.com
  python3 https_hardening.py monitor example.com [--state ct_seen.json]
  sudo python3 https_hardening.py setup example.com [--email you@x.com] [--www] [--apply]

audit   : cert expiry/issuer, CAA records, HSTS header, HTTP->HTTPS redirect
monitor : queries Certificate Transparency (crt.sh) and flags NEW certs since last run
setup   : prints (or with --apply runs) certbot install + Nginx HSTS + renewal test,
          and prints the CAA record to add at your DNS host
Cron example (daily monitor):  0 7 * * * python3 /opt/https_hardening.py monitor example.com
"""
import argparse, json, os, shutil, socket, ssl, subprocess, sys, urllib.request
from datetime import datetime, timezone

WARN_DAYS = 21          # alert threshold (47-day certs renew ~ every 30 days)
HSTS_MIN = 31536000     # 1 year
LE_CAA = 'letsencrypt.org'


def ok(m): print(f"[ OK ] {m}")
def warn(m): print(f"[WARN] {m}")
def bad(m): print(f"[FAIL] {m}")


def check_cert(host):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=10) as s:
            with ctx.wrap_socket(s, server_hostname=host) as t:
                c = t.getpeercert()
    except Exception as e:
        bad(f"TLS handshake/validation failed: {e}")
        return False
    exp = datetime.strptime(c["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    days = (exp - datetime.now(timezone.utc)).days
    issuer = dict(x[0] for x in c["issuer"]).get("organizationName", "?")
    (ok if days > WARN_DAYS else warn)(f"cert issuer={issuer}, expires in {days} days")
    return days > 0


def check_caa(host):
    if not shutil.which("dig"):
        warn("dig not installed; skipping CAA check"); return
    parts = host.split(".")
    for i in range(len(parts) - 1):          # CAA is inherited up the tree
        name = ".".join(parts[i:])
        out = subprocess.run(["dig", "+short", "CAA", name], capture_output=True, text=True).stdout.strip()
        if out:
            ok(f"CAA at {name}: {out.replace(chr(10), ' | ')}")
            return
    bad("no CAA record: any CA may issue for this domain")


def fetch_headers(url):
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k): return None
    op = urllib.request.build_opener(NoRedirect)
    try:
        r = op.open(urllib.request.Request(url, method="HEAD"), timeout=10)
        return r.status, dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers)
    except Exception as e:
        return None, {"error": str(e)}


def check_hsts(host):
    st, h = fetch_headers(f"https://{host}/")
    v = {k.lower(): x for k, x in h.items()}.get("strict-transport-security")
    if not v:
        bad("HSTS header missing"); return
    age = next((int(p.split("=")[1]) for p in (s.strip() for s in v.split(";")) if p.startswith("max-age=")), 0)
    (ok if age >= HSTS_MIN else warn)(f"HSTS: {v}")
    if "includesubdomains" not in v.lower(): warn("HSTS lacks includeSubDomains")
    if "preload" not in v.lower(): warn("HSTS lacks preload (optional, enable only after testing)")


def check_redirect(host):
    st, h = fetch_headers(f"http://{host}/")
    loc = {k.lower(): x for k, x in h.items()}.get("location", "")
    (ok if st in (301, 308) and loc.startswith("https://") else bad)(f"HTTP->HTTPS redirect: status={st} location={loc or '-'}")


def audit(host):
    print(f"== Audit {host} ==")
    check_cert(host); check_caa(host); check_hsts(host); check_redirect(host)


def monitor(host, state):
    url = f"https://crt.sh/?q=%25.{host}&output=json"
    try:
        data = json.load(urllib.request.urlopen(url, timeout=60))
    except Exception as e:
        bad(f"CT query failed: {e}"); return 1
    seen = set(json.load(open(state))) if os.path.exists(state) else None
    cur = {str(d["id"]): d for d in data}
    if seen is None:
        ok(f"baseline saved: {len(cur)} certificates logged")
    else:
        new = [d for i, d in cur.items() if i not in seen]
        for d in new:
            bad(f"NEW cert id={d['id']} names={d['name_value'].replace(chr(10), ',')} issuer={d['issuer_name']} logged={d['entry_timestamp']}")
        if not new: ok("no new certificates in CT logs")
    json.dump(sorted(cur), open(state, "w"))
    return 0


def run(cmd, apply):
    print("$", " ".join(cmd))
    if apply: subprocess.run(cmd, check=True)


def setup(host, email, www, apply):
    names = ["-d", host] + (["-d", f"www.{host}"] if www else [])
    run(["apt", "update"], apply)
    run(["apt", "install", "-y", "certbot", "python3-certbot-nginx"], apply)
    cb = ["certbot", "--nginx", "--redirect", "--agree-tos"] + names
    cb += ["-m", email] if email else ["--register-unsafely-without-email"]
    run(cb, apply)
    run(["certbot", "renew", "--dry-run"], apply)
    print("\nAdd to your Nginx server{} block (start short, raise after testing):")
    print('  add_header Strict-Transport-Security "max-age=300; includeSubDomains" always;')
    print("Final (after ~1 month, all subdomains on HTTPS):")
    print('  add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;')
    print("Then: sudo nginx -t && sudo systemctl reload nginx")
    print(f'\nAdd at your DNS host:\n  {host}. CAA 0 issue "{LE_CAA}"')
    print("(add an issue line for any other CA you actually use, or its renewals will fail)")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("cmd", choices=["audit", "monitor", "setup"])
    p.add_argument("host")
    p.add_argument("--state", default="ct_seen.json")
    p.add_argument("--email"); p.add_argument("--www", action="store_true")
    p.add_argument("--apply", action="store_true", help="actually run setup commands")
    a = p.parse_args()
    if a.cmd == "audit": audit(a.host)
    elif a.cmd == "monitor": sys.exit(monitor(a.host, a.state))
    else: setup(a.host, a.email, a.www, a.apply)
