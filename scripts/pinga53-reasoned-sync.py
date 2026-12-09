#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""pinga53-reasoned-sync - subscribe an install to the Pinga53 reasoned block list.

Fetches the signed `pinga53-reasoned` feed, verifies its ed25519 signature against
the pinned Pinga53 signer key, checks freshness, and writes a verified RPZ zone the
resolver enforces. Every domain on the list arrived through Pinga53's system
reasoning (feed consensus + model), so this is a cryptographically verified,
reasoned blocklist -- not a maintained opinion list. Fails closed: on any fetch,
signature, or freshness failure the existing zone is left untouched.

  pinga53-reasoned-sync.py sync     fetch, verify, write the zone (for the timer/cron)
  pinga53-reasoned-sync.py verify   fetch + verify only; print the result, write nothing
  pinga53-reasoned-sync.py show     print current local zone stats

Config: /etc/pinga53/reasoned-sync.json (see --print-config for a template), or env
PINGA53_REASONED_*. The signer public key ships in the resolver's signers.json.

Dependency: python3-cryptography (audited ed25519). apt install python3-cryptography
"""
import base64, hashlib, json, os, sys, time, urllib.request
from datetime import datetime, timezone

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
except ImportError:
    sys.exit("pinga53-reasoned-sync: needs python3-cryptography (apt install python3-cryptography)")

CFG_PATH = os.environ.get("PINGA53_REASONED_CONFIG", "/etc/pinga53/reasoned-sync.json")
DEFAULTS = {
    # where the feed is published (the Pinga53 factory / a mirror / CDN)
    "feed_base": "http://10.1.10.2/pinga53/reasoned",
    # the Pinga53 signer public key (base64 ed25519) and its id, from signers.json
    "public_key_b64": "",
    "key_id": "pinga53-local-1",
    # trust/freshness: reject a list older than this many hours (fail closed)
    "max_age_hours": 48,
    "max_entries": 70000,
    # enforcement output
    "zone_out": "/etc/unbound/rpz/pinga53-reasoned.zone",
    "zone_origin": "pinga53reasoned.rpz.",
    "allowlist": "/var/lib/scamwall/allowlist.json",
    "reload_cmd": "",            # e.g. "systemctl reload unbound"; empty = write only
    "state_dir": "/var/lib/pinga53/reasoned",
}


def cfg():
    c = dict(DEFAULTS)
    try:
        c.update(json.load(open(CFG_PATH)))
    except FileNotFoundError:
        pass
    except Exception as e:
        sys.exit("pinga53-reasoned-sync: bad config %s: %s" % (CFG_PATH, e))
    for k in c:
        env = os.environ.get("PINGA53_REASONED_" + k.upper())
        if env is not None:
            c[k] = type(c[k])(env) if not isinstance(c[k], bool) else env not in ("0", "", "false")
    return c


def _get(url, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": "pinga53-reasoned-sync"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def _load_allowlist(path):
    """Accept either a list of domains or scamwall's allowlist snapshot; best-effort."""
    out = set()
    try:
        d = json.load(open(path))
    except Exception:
        return out
    items = d if isinstance(d, list) else (d.get("entries") or d.get("domains") or d.get("allow") or [])
    for it in items:
        dom = it.get("domain") if isinstance(it, dict) else it
        if isinstance(dom, str) and "." in dom:
            out.add(dom.strip(".").lower())
    return out


def fetch_and_verify(c):
    base = c["feed_base"].rstrip("/")
    if not c["public_key_b64"]:
        sys.exit("pinga53-reasoned-sync: no public_key_b64 configured (copy it from signers.json)")
    pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(c["public_key_b64"]))

    body = _get(base + "/pinga53-reasoned.json")
    sig = base64.b64decode(_get(base + "/pinga53-reasoned.json.sig").strip())
    # 1) authenticity: ed25519 over the exact published bytes
    try:
        pub.verify(sig, body)
    except InvalidSignature:
        raise SystemExit("FAIL: signature invalid -- not authentic Pinga53 feed; zone left unchanged")
    d = json.loads(body)
    # 2) key id matches what we pinned
    if d.get("signer_key_id") != c["key_id"]:
        raise SystemExit("FAIL: signer_key_id %r != pinned %r" % (d.get("signer_key_id"), c["key_id"]))
    # 3) freshness: reject a stale list (fail closed)
    gen = d.get("generated_at", "")
    try:
        age_h = (datetime.now(timezone.utc) - datetime.strptime(gen, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)).total_seconds() / 3600
    except Exception:
        raise SystemExit("FAIL: unparseable generated_at %r" % gen)
    if age_h > c["max_age_hours"]:
        raise SystemExit("FAIL: feed is %.1fh old (> %dh); stale, zone left unchanged" % (age_h, c["max_age_hours"]))
    return d, age_h


def write_zone(c, d):
    allow = _load_allowlist(c["allowlist"])
    entries = d.get("entries", [])[: c["max_entries"]]
    now = time.strftime("%Y%m%d%H", time.gmtime())
    lines = ["; Pinga53 reasoned RPZ -- verified signed feed, do not edit by hand.",
             "; source=pinga53-reasoned generated_at=%s count=%d" % (d.get("generated_at"), len(entries)),
             "$ORIGIN " + c["zone_origin"], "$TTL 300",
             "@ IN SOA localhost. hostmaster.%s ( %s 3600 600 604800 300 )" % (c["zone_origin"], now),
             "@ IN NS localhost."]
    n = skipped = 0
    for e in entries:
        dom = (e.get("domain") or "").strip(".").lower()
        if not dom or "." not in dom:
            continue
        if dom in allow:
            skipped += 1; continue
        lines.append("%s IN CNAME ." % dom)
        n += 1
    data = ("\n".join(lines) + "\n").encode()
    os.makedirs(os.path.dirname(c["zone_out"]) or ".", exist_ok=True)
    tmp = c["zone_out"] + ".tmp"
    open(tmp, "wb").write(data); os.replace(tmp, c["zone_out"])
    return n, skipped


def record_state(c, d, n):
    try:
        os.makedirs(c["state_dir"], exist_ok=True)
        json.dump({"synced_at": int(time.time()), "generated_at": d.get("generated_at"),
                   "entries_written": n, "feed_count": d.get("count")},
                  open(os.path.join(c["state_dir"], "last-sync.json"), "w"))
    except Exception:
        pass


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "sync"
    if cmd == "--print-config":
        print(json.dumps(DEFAULTS, indent=2)); return 0
    c = cfg()
    if cmd == "show":
        try:
            print(open(os.path.join(c["state_dir"], "last-sync.json")).read())
        except Exception:
            print("{}")
        return 0
    d, age_h = fetch_and_verify(c)
    if cmd == "verify":
        print("OK: authentic Pinga53 reasoned feed, %d entries, %.1fh old, key=%s"
              % (d.get("count"), age_h, d.get("signer_key_id")))
        return 0
    # sync
    n, skipped = write_zone(c, d)
    record_state(c, d, n)
    print("pinga53-reasoned-sync: verified + wrote %d entries (%d allowlisted) to %s (feed %.1fh old)"
          % (n, skipped, c["zone_out"], age_h))
    if c.get("reload_cmd"):
        import subprocess
        r = subprocess.run(c["reload_cmd"].split(), capture_output=True, text=True)
        print("reload:", "ok" if r.returncode == 0 else ("FAILED: " + (r.stderr or r.stdout).strip()))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:
        print("pinga53-reasoned-sync: ERROR %s" % e, file=sys.stderr)
        sys.exit(1)
