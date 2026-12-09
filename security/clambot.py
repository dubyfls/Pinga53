#!/usr/bin/env python3
"""ClamBOT v6 - single-file defense: ClamAV + nftables (+UFW) + bot protection + bad mail domains + PoW gate.

  sudo python3 clambot.py install [--admin-ip IP]... [--no-deps] [--no-start]
        one command: installs packages, creates user/dirs/units/config, allowlists your SSH IP,
        starts everything in dry-run mode, then runs doctor.
  clambot.py doctor [--fix]    verify permissions, nft syntax variant, UFW coexistence, services
  clambot.py uninstall [--purge]   stop services, remove nft table and units (--purge also removes config/state/logs)
  clambot.py nginx             print the nginx snippet (log format + challenge routes)
  clambot.py helper | run      the two services (systemd runs these)
  clambot.py status | unban <ip> | checkmail <addr>

UFW integration:
  * ClamBOT keeps its own nft table (inet clambot) at priority -10, so bans/throttles run BEFORE ufw's chains.
  * "ALLOW from <ip/cidr>" rules in ufw are imported as the ClamBOT allowlist (never banned), refreshed every 5 min.
  * Optional: ufw_permanent_after=N mirrors a host into 'ufw deny from' after N strikes (permanent until you delete it).
"""
import re, os, sys, json, time, math, stat, pwd, grp, socket, struct, signal, shutil, secrets, hmac, hashlib, queue
import threading, subprocess, ipaddress
from datetime import datetime
from collections import defaultdict, deque, OrderedDict
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
from urllib.request import urlopen, Request

# ======================= CONFIG =======================
CONFIG_PATH = os.environ.get("CLAMBOT_CONFIG", "/etc/clambot.json")
CFG = dict(
    weblog="/var/log/nginx/access.log", sshlog="/var/log/auth.log", maillog="/var/log/mail.log",
    upload_dir="/var/www/uploads", upload_path_rx=r"^/upload", quarantine="/var/quarantine",
    clamd_sock="/var/run/clamav/clamd.ctl",
    audit="/var/log/clambot/clambot.jsonl", state="/var/lib/clambot/state.json", token_file="/var/lib/clambot/token",
    secret_file="/var/lib/clambot/secret", lists_dir="/var/lib/clambot/lists",
    sock="/run/clambot/helper.sock", user="clambot",
    allow=["127.0.0.0/8", "10.0.0.0/8", "192.168.0.0/16", "::1/128"],      # install adds your SSH IP; or 'ufw allow from <ip>'
    trusted_proxies=[],
    chain_priority=-10, ufw_import=True, ufw_permanent_after=0,           # 0 = never write ufw deny rules
    half_life=300, throttle_at=6, ban_at=10, max_hosts=50000,
    ladder=[3600, 6 * 3600, 86400, 7 * 86400], strike_memory=30 * 86400, max_secs=30 * 86400,
    throttle_secs=900, throttle_rate="3/second", max_bans_per_min=20, group_flag_members=5,
    honeypots=[r"/\.env", r"/\.git/", r"wp-login\.php", r"phpmyadmin", r"/etc/passwd", r"\.\./", r"^/trap/"],
    api_rx=r"^/api/", login_rx=r"^/(login|signin|wp-login\.php|api/auth)", assets_rx=r"\.(css|js|png|jpe?g|gif|svg|ico|woff2?|webp|map)(\?|$)",
    headless_rx=r"HeadlessChrome|PhantomJS|Selenium|puppeteer|playwright|Nightmare|webdriver",
    tool_rx=r"curl|python-requests|sqlmap|nikto|masscan|nmap|zgrab|go-http|libwww|scrapy|httpclient|wget",
    ai_crawler_rx=r"GPTBot|ClaudeBot|CCBot|PerplexityBot|Bytespider|Amazonbot|meta-externalagent", ai_crawler_points=3,
    verified_bots={"googlebot": [r"Googlebot", [".googlebot.com", ".google.com"]], "bingbot": [r"bingbot", [".search.msn.com"]]},
    good_domains=["gmail.com", "outlook.com", "yahoo.com", "icloud.com", "proton.me", "hotmail.com", "live.com"],
    risky_tlds=["top", "xyz", "click", "work", "gq", "tk", "ml", "cf", "ga", "buzz", "rest"],
    bad_domains_file="/etc/clambot/bad_domains.txt", disposable_mx=[],
    list_urls=["https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/main/disposable_email_blocklist.conf",
               "https://raw.githubusercontent.com/disposable/disposable-email-domains/master/domains.txt",
               "https://raw.githubusercontent.com/castle/disposable-email-domains/master/disposable-email-domains.txt"],
    rdap=True, rdap_timeout=5, age_points=[(7, 5), (30, 3), (90, 1)],
    postfix_map="/etc/postfix/clambot_sender_access", auto_bad_after=3, api_port=8099,
    gate_mode="adaptive", pow_min_bits=14, pow_max_bits=22, pass_ttl=3600,
    dry_run=True,
)
def load_cfg_file(path=None):
    path = path or CONFIG_PATH
    if not os.path.exists(path): return {}
    st = os.stat(path)
    if st.st_uid != 0 and os.geteuid() == 0 or st.st_mode & 0o022:
        sys.exit(f"{path}: must be owned by root and not group/world-writable")
    return json.load(open(path))
CFG.update(load_cfg_file())

# ======================= SHARED HELPERS =======================
lock = threading.RLock()
UAH = {"User-Agent": "clambot"}
def sh(*a, inp=None):
    try: return subprocess.run(a, input=inp, capture_output=True, text=True)
    except FileNotFoundError: return subprocess.CompletedProcess(a, 127, "", "not found: " + a[0])
def audit(**kw):
    kw["ts"] = int(time.time())
    try:
        with open(CFG["audit"], "a") as f: f.write(json.dumps(kw) + "\n")
    except Exception: print(json.dumps(kw), file=sys.stderr)
def valid_ip(s):
    try: return str(ipaddress.ip_address(s))
    except ValueError: return None
def net_key(s):
    if "/" in s: return s
    a = ipaddress.ip_address(s)
    return str(ipaddress.ip_network(s + "/64", strict=False)) if a.version == 6 else s
def group_key(k):
    if ":" in k: return str(ipaddress.ip_network(k.split("/")[0] + "/48", strict=False))
    return str(ipaddress.ip_network(k + "/24", strict=False))
def fam(k): return "6" if ":" in k else "4"
NETS = [ipaddress.ip_network(n) for n in CFG["allow"]]          # mutated in place when ufw allow rules are imported
PROXIES = [ipaddress.ip_network(n) for n in CFG["trusted_proxies"]]
def in_nets(a, nets): return any(a in n for n in list(nets) if n.version == a.version)
def protected(k):
    try: a = ipaddress.ip_network(k, strict=False).network_address
    except ValueError: return True
    return in_nets(a, NETS)

# ======================= UFW (root side) =======================
UFW_RX = re.compile(r"\bALLOW(?: IN)?\s+(?P<src>[0-9a-fA-F:.]+(?:/\d{1,3})?)\s*(?:\(v6\))?\s*(?:#.*)?$")
def h_ufw_active(): return bool(shutil.which("ufw")) and "Status: active" in sh("ufw", "status").stdout
def parse_ufw_allow(text):
    """'ALLOW <ip|cidr>' lines from `ufw status`; overly broad ranges are ignored so a stray rule can't disable protection."""
    nets = []
    for line in text.splitlines():
        m = UFW_RX.search(line.strip())
        if not m: continue
        try: n = ipaddress.ip_network(m["src"], strict=False)
        except ValueError: continue
        if n.prefixlen < (8 if n.version == 4 else 32): continue
        nets.append(n)
    return nets
def h_ufw_allow_nets():
    if not CFG["ufw_import"] or not shutil.which("ufw"): return []
    return parse_ufw_allow(sh("ufw", "status").stdout)

# ======================= HELPER MODE (root) =======================
H_DOM = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")
h_calls = deque()
PREFIX = {"ban": {4: {32}, 6: {64}}, "throttle": {4: {32, 24}, 6: {64, 48}}, "any": {4: {32, 24}, 6: {64, 48}}}
ADDRT = {"4": "ipv4_addr", "6": "ipv6_addr"}

def h_validate_cfg():
    def under(p, prefix): return os.path.isabs(p) and ".." not in p.split("/") and p.startswith(prefix)
    if not re.fullmatch(r"\d{1,4}/(second|minute)", CFG["throttle_rate"]): sys.exit("bad throttle_rate")
    if not isinstance(CFG["chain_priority"], int) or not -300 <= CFG["chain_priority"] <= -1: sys.exit("chain_priority must be an int in -300..-1 (ufw runs at 0)")
    if not under(CFG["sock"], "/run/"): sys.exit("sock must be under /run/")
    if not under(CFG["quarantine"], "/var/"): sys.exit("quarantine must be under /var/")
    if not under(CFG["postfix_map"], "/etc/postfix/"): sys.exit("postfix_map must be under /etc/postfix/")
    if not under(CFG["upload_dir"], "/"): sys.exit("bad upload_dir")
    if pwd.getpwnam(CFG["user"]).pw_uid == 0: sys.exit("helper user must not be root")

def h_ruleset(variant):
    s = ["add table inet clambot"]
    for v in "46":
        t = ADDRT[v]
        s += [f"add set inet clambot allow{v} {{ type {t}; flags interval; }}",
              f"add set inet clambot bans{v} {{ type {t}; flags interval,timeout; }}",
              f"add set inet clambot thr{v} {{ type {t}; flags interval,timeout; }}"]
        if variant == "dynset": s.append(f"add set inet clambot thrm{v} {{ type {t}; size 65535; flags dynamic,timeout; timeout 1m; }}")
    s += [f"add chain inet clambot input {{ type filter hook input priority {CFG['chain_priority']}; policy accept; }}", "flush chain inet clambot input"]
    rate = CFG["throttle_rate"]
    for v in "46":
        ip = "ip" if v == "4" else "ip6"
        s += [f"add rule inet clambot input {ip} saddr @allow{v} accept", f"add rule inet clambot input {ip} saddr @bans{v} drop"]
        if variant == "dynset": s.append(f"add rule inet clambot input {ip} saddr @thr{v} ct state new add @thrm{v} {{ {ip} saddr limit rate over {rate} burst 5 packets }} drop")
        elif variant == "meter": s.append(f"add rule inet clambot input {ip} saddr @thr{v} ct state new meter m{v} {{ {ip} saddr limit rate over {rate} burst 5 packets }} drop")
        else: s.append(f"add rule inet clambot input {ip} saddr @thr{v} ct state new drop")   # degraded: throttled = no new connections
    return "\n".join(s) + "\n"

def h_pick_variant(apply=False):
    for variant in ("dynset", "meter", "newdrop"):
        script = h_ruleset(variant)
        if sh("nft", "-c", "-f", "-", inp=script).returncode == 0:
            if apply and sh("nft", "-f", "-", inp=script).returncode: continue
            return variant
    return None

def h_refresh_allow():
    nets = [ipaddress.ip_network(n) for n in CFG["allow"]] + h_ufw_allow_nets()
    NETS[:] = nets
    for v in "46": sh("nft", "flush", "set", "inet", "clambot", f"allow{v}")
    for n in nets: sh("nft", "add", "element", "inet", "clambot", f"allow{n.version}", f"{{ {n} }}")
    return nets

def h_allow_loop():
    while True:
        time.sleep(300)
        try: h_refresh_allow()
        except Exception as e: print("allow refresh failed:", e, file=sys.stderr)

def h_setup_nft():
    v = h_pick_variant(apply=True)
    if not v:                                           # -c may be unsupported; try applying directly
        for variant in ("dynset", "meter", "newdrop"):
            if sh("nft", "-f", "-", inp=h_ruleset(variant)).returncode == 0: v = variant; break
    if not v: sys.exit("nft: no ruleset variant could be applied (is nftables installed and are you root?)")
    n = h_refresh_allow()
    print(f"nft ruleset applied, throttle mode: {v}, allowlist entries: {len(n)}" + (" (DEGRADED: per-source rate limit unsupported)" if v == "newdrop" else ""), file=sys.stderr)
    return v

def h_parse_key(key, kind):
    n = ipaddress.ip_network(key, strict=False)
    if n.prefixlen not in PREFIX[kind][n.version]: raise ValueError("bad prefix")
    if kind != "any" and any(n.overlaps(a) for a in list(NETS) if a.version == n.version): raise ValueError("protected")
    return n, (str(n.network_address) if n.prefixlen == n.max_prefixlen else str(n))

def h_quarantine(path):
    rp, up = os.path.realpath(path), os.path.realpath(CFG["upload_dir"])
    if not rp.startswith(up + os.sep) or not stat.S_ISREG(os.lstat(rp).st_mode): raise ValueError("path rejected")
    os.makedirs(CFG["quarantine"], mode=0o700, exist_ok=True)
    dest = os.path.join(CFG["quarantine"], f"{int(time.time())}_{os.path.basename(rp)}")
    shutil.move(rp, dest); os.chmod(dest, 0o400); return dest

def h_handle(r):
    now = time.time()
    while h_calls and now - h_calls[0] > 60: h_calls.popleft()
    if len(h_calls) >= 120: raise RuntimeError("rate limited")
    h_calls.append(now); cmd = r.get("cmd")
    if cmd in ("ban", "throttle"):
        secs = int(r["secs"]); n, el = h_parse_key(r["key"], cmd)
        if not 1 <= secs <= CFG["max_secs"]: raise ValueError("secs")
        if not CFG["dry_run"]:
            sh("nft", "add", "element", "inet", "clambot", f"{'bans' if cmd == 'ban' else 'thr'}{n.version}", f"{{ {el} timeout {secs}s }}")
        print(f"{cmd} {el} {secs}s dry={CFG['dry_run']}", file=sys.stderr); return {"ok": True}
    if cmd == "unban":
        n, el = h_parse_key(r["key"], "any")
        for s in ("bans", "thr"): sh("nft", "delete", "element", "inet", "clambot", f"{s}{n.version}", f"{{ {el} }}")
        return {"ok": True}
    if cmd == "ufw_deny":
        n, el = h_parse_key(r["key"], "ban")
        if CFG["dry_run"]: return {"ok": True, "dry": True}
        if not h_ufw_active(): raise ValueError("ufw inactive")
        res = sh("ufw", "insert", "1", "deny", "from", el, "comment", "clambot")
        if res.returncode: res = sh("ufw", "deny", "from", el, "comment", "clambot")     # insert fails when no rules exist yet
        if res.returncode: raise RuntimeError("ufw failed: " + res.stderr[:80])
        return {"ok": True}
    if cmd == "ufw_delete":
        n, el = h_parse_key(r["key"], "any")
        if not h_ufw_active(): return {"ok": True, "skipped": True}
        sh("ufw", "--force", "delete", "deny", "from", el); return {"ok": True}
    if cmd == "allowlist": return {"ok": True, "nets": [str(n) for n in list(NETS)]}
    if cmd == "mapwrite":
        doms = sorted({d for d in r["domains"] if H_DOM.match(d)})[:5000]
        if CFG["dry_run"]: return {"ok": True, "dry": True}
        tmp = CFG["postfix_map"] + ".tmp"
        with open(tmp, "w") as f: f.writelines(f"{d} REJECT Sender domain blocked\n" for d in doms)
        os.replace(tmp, CFG["postfix_map"]); sh("postmap", CFG["postfix_map"]); return {"ok": True}
    if cmd == "quarantine": return {"ok": True, "dest": h_quarantine(r["path"])}
    if cmd == "status": return {"ok": True, "out": sh("nft", "list", "table", "inet", "clambot").stdout}
    raise ValueError("unknown command")

def run_helper():
    if os.geteuid() != 0: sys.exit("helper must run as root")
    h_validate_cfg(); uid = pwd.getpwnam(CFG["user"]).pw_uid; h_setup_nft()
    threading.Thread(target=h_allow_loop, daemon=True).start()
    os.makedirs(os.path.dirname(CFG["sock"]), exist_ok=True)
    try: os.unlink(CFG["sock"])
    except FileNotFoundError: pass
    s = socket.socket(socket.AF_UNIX); s.bind(CFG["sock"]); os.chown(CFG["sock"], uid, -1); os.chmod(CFG["sock"], 0o600); s.listen(8)
    print("helper ready dry_run=%s ufw_active=%s" % (CFG["dry_run"], h_ufw_active()), file=sys.stderr)
    while True:
        c, _ = s.accept(); c.settimeout(5)
        try:
            _, u, _ = struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
            if u not in (uid, 0): raise PermissionError("uid")
            resp = h_handle(json.loads(c.makefile("rb").readline(65536)))
        except Exception as e: resp = {"ok": False, "err": str(e)[:100]}
        try: c.sendall((json.dumps(resp) + "\n").encode())
        except Exception: pass
        c.close()

# ======================= BRAIN: state & helper client =======================
HONEY = re.compile("|".join(CFG["honeypots"]), re.I)
UPLOAD, API, LOGIN, ASSET = (re.compile(CFG[k], re.I) for k in ("upload_path_rx", "api_rx", "login_rx", "assets_rx"))
HEADLESS, TOOL, AICR = (re.compile(CFG[k], re.I) for k in ("headless_rx", "tool_rx", "ai_crawler_rx"))
BOTS = {n: (re.compile(rx, re.I), tuple(sfx)) for n, (rx, sfx) in CFG["verified_bots"].items()}
WEB_RX = re.compile(r'^(?P<ip>[0-9a-fA-F:.]{2,45}) - \S+ \[[^\]]+\] "(?P<m>[A-Z]{3,7}) (?P<path>[^\s"]+) HTTP/[\d.]+" (?P<st>\d{3}) \S+ "(?P<ref>[^"]*)" "(?P<ua>[^"]*)"(?: "(?P<xff>[^"]*)")?\s*$')
SSH_RX = re.compile(r'sshd(?:\[\d+\])?: (?P<msg>.*) from (?P<ip>[0-9a-fA-F:.]+) port \d+(?: ssh2)?(?: \[preauth\])?$')
M_CLIENT = re.compile(r'postfix/smtpd\[\d+\]: (?P<qid>[0-9A-F]{6,}): client=\S+\[(?P<ip>[0-9a-fA-F:.]+)\]$')
M_FROM   = re.compile(r'postfix/qmgr\[\d+\]: (?P<qid>[0-9A-F]{6,}): from=<(?P<addr>[^>]*)>')
M_REJECT = re.compile(r'postfix/smtpd\[\d+\]: NOQUEUE: reject: RCPT from \S+\[(?P<ip>[0-9a-fA-F:.]+)\]: (?P<code>\d{3}) .*? from=<(?P<addr>[^>]*)>')
M_SASL   = re.compile(r'postfix/smtpd\[\d+\]: warning: \S+\[(?P<ip>[0-9a-fA-F:.]+)\]: SASL \S+ authentication failed')

class Host:
    __slots__ = ("score", "t", "times", "paths", "errs", "reasons", "thr_until", "ua_flag", "last_eval", "assets", "pages")
    def __init__(s):
        s.score = 0.0; s.t = time.time(); s.times = deque(maxlen=80); s.paths = deque(maxlen=80); s.errs = deque(maxlen=80)
        s.reasons = deque(maxlen=8); s.thr_until = 0; s.ua_flag = False; s.last_eval = 0; s.assets = 0; s.pages = 0
hosts = defaultdict(Host); strikes = {}; bans = {}; verified = set(); groups = defaultdict(set); grp_thr = {}; ufw_set = set()
uploads = deque(maxlen=500); ban_ts = deque(); base = dict(mu=1.0, var=1.0, n=0); botcache = {}
qid_ip = OrderedDict(); bad_hits = defaultdict(set); auto_bad = set(); static_bad = set(); dns_cache = {}; dom_cache = {}
botq = queue.Queue(maxsize=1000); TOKEN = ""; SECRET = b""; used = OrderedDict()

def helper(cmd, **kw):
    try:
        s = socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(CFG["sock"])
        s.sendall(json.dumps(dict(cmd=cmd, **kw)).encode() + b"\n"); return json.loads(s.makefile().readline())
    except Exception as e: audit(action="helper_error", cmd=cmd, err=str(e)); return {"ok": False}
def nft_add(setname, k, secs):
    if not CFG["dry_run"]: helper("ban" if setname == "bans" else "throttle", key=k, secs=int(secs))
def nft_del(k): helper("unban", key=k)
def write_postfix_map():
    if not CFG["dry_run"] and CFG["postfix_map"]: helper("mapwrite", domains=sorted(auto_bad))
def refresh_allow():
    r = helper("allowlist")
    if r.get("ok"):
        try: NETS[:] = [ipaddress.ip_network(n) for n in r["nets"]]
        except ValueError: pass

def save_state():
    os.makedirs(os.path.dirname(CFG["state"]), exist_ok=True)
    with lock, open(CFG["state"], "w") as f: json.dump(dict(strikes=strikes, bans=bans, auto_bad=sorted(auto_bad), ufw=sorted(ufw_set)), f)
def load_state():
    try: d = json.load(open(CFG["state"]))
    except Exception: return
    now = time.time()
    strikes.update({k: v for k, v in d.get("strikes", {}).items() if now - v[1] < CFG["strike_memory"]})
    auto_bad.update(d.get("auto_bad", [])); ufw_set.update(d.get("ufw", []))
    for k, exp in d.get("bans", {}).items():
        if exp > now: bans[k] = exp; nft_add("bans", k, exp - now)

# ======================= ACT & SCORE =======================
def ban(k, why):
    now = time.time()
    while ban_ts and now - ban_ts[0] > 60: ban_ts.popleft()
    if len(ban_ts) >= CFG["max_bans_per_min"]: return audit(action="circuit_breaker", key=k)
    c, last = strikes.get(k, [0, now])
    if now - last > CFG["strike_memory"]: c = 0
    secs = CFG["ladder"][min(c, len(CFG["ladder"]) - 1)]
    strikes[k] = [c + 1, now]; bans[k] = now + secs; ban_ts.append(now); nft_add("bans", k, secs)
    audit(action="would_ban" if CFG["dry_run"] else "ban", key=k, seconds=secs, strike=c + 1, why=list(why))
    pa = CFG["ufw_permanent_after"]
    if pa and c + 1 >= pa and not CFG["dry_run"] and k not in ufw_set and helper("ufw_deny", key=k).get("ok"):
        ufw_set.add(k); audit(action="ufw_deny", key=k, strikes=c + 1)
    save_state()
def throttle(k, why):
    nft_add("thr", k, CFG["throttle_secs"])
    audit(action="would_throttle" if CFG["dry_run"] else "throttle", key=k, why=list(why))
def unban(ip):
    k = net_key(ip)
    with lock: bans.pop(k, None); strikes.pop(k, None); hosts.pop(k, None); verified.discard(k)
    nft_del(k)
    if k in ufw_set: helper("ufw_delete", key=k); ufw_set.discard(k)
    save_state(); audit(action="unban", key=k)

def add(ip, pts, reason):
    try: k = net_key(ip)
    except ValueError: return
    if protected(k) or k in bans or k in verified: return
    now = time.time()
    with lock:
        h = hosts[k]
        h.score = h.score * 0.5 ** ((now - h.t) / CFG["half_life"]) + pts; h.t = now; h.reasons.append(reason)
        if h.score >= CFG["ban_at"]: ban(k, h.reasons); hosts.pop(k, None); return
        if h.score >= CFG["throttle_at"] and now > h.thr_until:
            h.thr_until = now + CFG["throttle_secs"]; throttle(k, h.reasons)
            g = group_key(k); groups[g].add(k)
            if len(groups[g]) >= CFG["group_flag_members"] and now > grp_thr.get(g, 0):
                grp_thr[g] = now + CFG["throttle_secs"]; throttle(g, [f"group:{len(groups[g])}_members_flagged"])

def update_baseline(rate):
    b = base; b["n"] += 1; a = 0.02 if b["n"] > 50 else 1 / b["n"]
    d = rate - b["mu"]; b["mu"] += a * d; b["var"] = (1 - a) * (b["var"] + a * d * d)
def behavior(k, h):
    ts = h.times
    if len(ts) < 12: return
    span = max(ts[-1] - ts[0], 0.5); rate = len(ts) / span
    gaps = [y - x for x, y in zip(ts, list(ts)[1:])]; mean = sum(gaps) / len(gaps) or 1e-6
    cv = math.sqrt(sum((g - mean) ** 2 for g in gaps) / len(gaps)) / mean
    uniq = len(set(h.paths)) / len(h.paths); err = sum(h.errs) / len(h.errs)
    z = (rate - base["mu"]) / (math.sqrt(base["var"]) + 0.5); update_baseline(rate)
    pts, tags = 0, []
    if cv < 0.2 and len(ts) >= 20: pts += 3; tags.append("robotic")
    if z > 3 and rate > 3: pts += 3; tags.append(f"rate_z{z:.0f}")
    if uniq > 0.85 and err > 0.5: pts += 3; tags.append("scanner")
    if h.pages >= 15 and h.assets == 0: pts += 2; tags.append("no_assets")
    if pts: add(k, pts, "behavior:" + ",".join(tags))

# ======================= SENSORS: web, ssh =======================
def tail(path, handler):
    p = subprocess.Popen(["tail", "-F", "-n0", path], stdout=subprocess.PIPE, text=True, errors="replace")
    for line in p.stdout:
        try: handler(line.rstrip("\n"))
        except Exception as e: audit(action="handler_error", src=path, err=str(e))

def client_ip(ip, xff):
    a = ipaddress.ip_address(ip)
    if not in_nets(a, PROXIES) or not xff: return ip
    for hop in reversed([x.strip() for x in xff.split(",")]):
        v = valid_ip(hop)
        if v and not in_nets(ipaddress.ip_address(v), PROXIES): return v
    return ip

def web_line(line):
    m = WEB_RX.match(line)
    if not m: return
    ip = valid_ip(m["ip"])
    if not ip: return
    ip = client_ip(ip, m["xff"]); meth, path, st, ua = m["m"], m["path"], int(m["st"]), m["ua"]
    now = time.time(); k = net_key(ip)
    if HONEY.search(path): add(ip, 6, "honeypot")
    if LOGIN.search(path) and meth == "POST" and st in (401, 403): add(ip, 2, "login_fail")
    elif st in (401, 403, 404, 429): add(ip, 0.7, f"http_{st}")
    if meth in ("POST", "PUT") and st < 300 and UPLOAD.search(path): uploads.append((now, ip))
    for name, (rx, sfx) in BOTS.items():
        if rx.search(ua) and ip not in botcache:
            botcache[ip] = now
            try: botq.put_nowait((ip, name, sfx))
            except queue.Full: pass
    with lock:
        if len(hosts) > CFG["max_hosts"]:
            for kk in sorted(hosts, key=lambda x: hosts[x].score)[: CFG["max_hosts"] // 10]: hosts.pop(kk, None)
        h = hosts[k]; h.times.append(now); h.paths.append(path); h.errs.append(st >= 400)
        if ASSET.search(path): h.assets += 1
        elif meth == "GET" and st < 400 and not API.search(path): h.pages += 1
        if not h.ua_flag:
            if HEADLESS.search(ua): h.ua_flag = True; add(ip, 4, "headless_ua")
            elif not ua or ua == "-" or TOOL.search(ua): h.ua_flag = True; add(ip, 1.5, "tool_ua")
            elif CFG["ai_crawler_points"] and AICR.search(ua): h.ua_flag = True; add(ip, CFG["ai_crawler_points"], "ai_crawler")
        if now - h.last_eval > 10: h.last_eval = now; behavior(k, h)

def bot_worker():
    while True:
        ip, name, sfx = botq.get(); ok = False
        try:
            host = socket.gethostbyaddr(ip)[0].lower()
            ok = host.endswith(sfx) and ip in {a[4][0] for a in socket.getaddrinfo(host, None)}
        except Exception: pass
        if ok: verified.add(net_key(ip)); audit(action="verified_bot", ip=ip, bot=name)
        else: add(ip, 8, f"fake_{name}")

def ssh_line(line):
    m = SSH_RX.search(line)
    if not m: return
    ip, msg = valid_ip(m["ip"]), m["msg"]
    if not ip: return
    if msg.startswith("Failed password"): add(ip, 2, "ssh_fail")
    elif msg.startswith("Invalid user"): add(ip, 3, "ssh_invalid")
    elif msg.startswith(("Connection closed by authenticating", "Connection closed by invalid")): add(ip, 1, "ssh_closed")

# ======================= BAD MAIL DOMAINS =======================
DOM_RX = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z0-9-]{2,63}$")
def lev(a, b):
    """Damerau-Levenshtein (optimal string alignment): a swap like gmial/gmail counts as 1."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1): d[i][0] = i
    for j in range(len(b) + 1): d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            c = a[i - 1] != b[j - 1]
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + c)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]: d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]
def entropy(s): return -sum(s.count(ch) / len(s) * math.log2(s.count(ch) / len(s)) for ch in set(s)) if s else 0
def dig(rtype, name):
    key = (rtype, name); c = dns_cache.get(key)
    if c and time.time() - c[0] < 3600: return c[1]
    if not shutil.which("dig"): return None
    r = sh("dig", "+short", "+time=2", "+tries=1", rtype, name); out = [l.strip() for l in r.stdout.splitlines() if l.strip()]
    dns_cache[key] = (time.time(), out); return out

def load_bad_domains():
    os.makedirs(CFG["lists_dir"], exist_ok=True); fresh = set()
    for u in CFG["list_urls"]:
        fn = os.path.join(CFG["lists_dir"], hashlib.sha1(u.encode()).hexdigest())
        cached = set(open(fn).read().split()) if os.path.exists(fn) else set()
        try:
            raw = urlopen(Request(u, headers=UAH), timeout=30).read(5_000_000).decode(errors="replace")
            doms = {l.strip().lower() for l in raw.splitlines() if DOM_RX.match(l.strip().lower())}
            if not doms: raise ValueError("empty list")
            if cached and len(doms) < len(cached) * 0.5: raise ValueError("list shrank >50%")
            if doms & set(CFG["good_domains"]): raise ValueError("list contains a good domain")
            open(fn, "w").write("\n".join(sorted(doms))); cached = doms
        except Exception as e: audit(action="list_error", url=u, err=str(e))
        fresh |= cached
    try: fresh |= {l.strip().lower() for l in open(CFG["bad_domains_file"]) if DOM_RX.match(l.strip().lower())}
    except FileNotFoundError: pass
    static_bad.clear(); static_bad.update(fresh); dom_cache.clear(); audit(action="lists_loaded", domains=len(static_bad))

rdap_cache = {}; rdap_boot = {}; rdap_boot_ts = 0; rdapq = queue.Queue(maxsize=2000); rdap_pending = set()
SLD2 = {"co", "com", "org", "net", "ac", "gov", "edu", "or", "ne", "go"}
def registrable(d):
    p = d.split(".")
    return ".".join(p[-3:]) if len(p) >= 3 and len(p[-1]) == 2 and p[-2] in SLD2 else ".".join(p[-2:])
def rdap_bootstrap():
    global rdap_boot_ts
    if rdap_boot and time.time() - rdap_boot_ts < 7 * 86400: return
    data = json.load(urlopen(Request("https://data.iana.org/rdap/dns.json", headers=UAH), timeout=20))
    for tlds, urls in data["services"]:
        u = next((x for x in urls if x.startswith("https")), urls[0])
        for t in tlds: rdap_boot[t.lower()] = u
    rdap_boot_ts = time.time()
def rdap_fetch(reg):
    try:
        rdap_bootstrap(); b = rdap_boot.get(reg.rsplit(".", 1)[1])
        if not b: return -1
        req = Request(b.rstrip("/") + "/domain/" + reg, headers={"Accept": "application/rdap+json", **UAH})
        for ev in json.load(urlopen(req, timeout=CFG["rdap_timeout"])).get("events", []):
            if ev.get("eventAction") == "registration":
                return datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00")).timestamp()
    except Exception: pass
    return -1
def rdap_age(d, wait=False):
    reg = registrable(d); c = rdap_cache.get(reg)
    if c and time.time() - c[1] < (86400 if c[0] < 0 else 7 * 86400): return -1 if c[0] < 0 else int((time.time() - c[0]) / 86400)
    if wait:
        ts = rdap_fetch(reg); rdap_cache[reg] = (ts, time.time()); return -1 if ts < 0 else int((time.time() - ts) / 86400)
    if reg not in rdap_pending:
        try: rdapq.put_nowait(reg); rdap_pending.add(reg)
        except queue.Full: pass
    return None
def rdap_worker():
    while True:
        reg = rdapq.get(); rdap_cache[reg] = (rdap_fetch(reg), time.time()); rdap_pending.discard(reg)
        for d in [x for x in dom_cache if registrable(x) == reg]: dom_cache.pop(d, None)
        time.sleep(1)

def domain_risk(domain, use_dns=True, wait=False):
    d = domain.lower().strip("."); c = dom_cache.get(d)
    if c and time.time() - c[0] < c[2]: return c[1]
    ttl = 3600
    if d in CFG["good_domains"]: res = (0, ["known_good"])
    else:
        score, why = 0, []
        if d in static_bad or d in auto_bad: score += 10; why.append("blocklisted")
        if any(d.endswith("." + b) for b in static_bad | auto_bad): score += 8; why.append("subdomain_of_blocklisted")
        label, _, tld = d.rpartition("."); bl = label.split(".")[-1] if label else d
        if d.startswith("xn--") or ".xn--" in d: score += 2; why.append("idn")
        if tld in CFG["risky_tlds"]: score += 2; why.append("risky_tld")
        if len(bl) >= 10 and entropy(bl) > 3.5: score += 2; why.append("random_looking")
        if bl and sum(ch.isdigit() for ch in bl) / len(bl) > 0.3: score += 1; why.append("digit_heavy")
        for g in CFG["good_domains"]:
            if d != g and lev(d, g) <= 1 and abs(len(d) - len(g)) <= 1: score += 6; why.append(f"lookalike:{g}"); break
        if use_dns:
            mx = dig("MX", d)
            if mx is None: why.append("dns_unchecked")
            else:
                mxh = [x.split()[-1].rstrip(".").lower() for x in mx]
                if mx and all(x.split()[-1] == "." for x in mx): score += 6; why.append("null_mx")
                elif not mx and not dig("A", d): score += 6; why.append("no_mx_no_a")
                elif CFG["disposable_mx"] and any(h.endswith(tuple(CFG["disposable_mx"])) for h in mxh): score += 6; why.append("disposable_mx")
        if CFG["rdap"]:
            days = rdap_age(d, wait)
            if days is None: why.append("age_pending"); ttl = 60
            elif days < 0: why.append("age_unknown")
            else:
                for lim, pts in CFG["age_points"]:
                    if days < lim: score += pts; why.append(f"age_{days}d"); break
        res = (score, why)
    dom_cache[d] = (time.time(), res, ttl); return res
def verdict(s): return "reject" if s >= 6 else "review" if s >= 3 else "ok"

def note_bad_domain(d, ip):
    with lock:
        bad_hits[d].add(ip)
        if len(bad_hits[d]) >= CFG["auto_bad_after"] and d not in auto_bad:
            auto_bad.add(d); audit(action="auto_bad_domain", domain=d, sources=len(bad_hits[d])); save_state(); write_postfix_map(); dom_cache.pop(d, None)

def mail_line(line):
    m = M_CLIENT.search(line)
    if m:
        qid_ip[m["qid"]] = valid_ip(m["ip"])
        while len(qid_ip) > 5000: qid_ip.popitem(last=False)
        return
    m = M_SASL.search(line)
    if m and valid_ip(m["ip"]): return add(m["ip"], 3, "smtp_sasl_fail")
    m = M_REJECT.search(line)
    if m and valid_ip(m["ip"]):
        add(m["ip"], 1.5 + (1 if m["code"] == "554" else 0), "smtp_reject")
        if "@" in m["addr"] and domain_risk(m["addr"].rsplit("@", 1)[1], use_dns=False)[0] >= 6: add(m["ip"], 2, "reject_bad_domain")
        return
    m = M_FROM.search(line)
    if m and "@" in m["addr"]:
        ip = qid_ip.get(m["qid"]); d = m["addr"].rsplit("@", 1)[1].lower(); s, _ = domain_risk(d); v = verdict(s)
        if ip and v == "reject": add(ip, 4, "bad_sender_domain:" + d); note_bad_domain(d, ip)
        elif ip and v == "review": add(ip, 1.5, "suspect_sender_domain:" + d)

def check_email(addr):
    if not re.fullmatch(r"[^@\s]{1,64}@[A-Za-z0-9.-]{3,253}", addr or ""): return dict(email=addr, verdict="reject", score=10, reasons=["malformed"])
    s, why = domain_risk(addr.rsplit("@", 1)[1], wait=True); return dict(email=addr, verdict=verdict(s), score=s, reasons=why)

# ======================= POW GATE + LOCAL API =======================
def hm(s): return hmac.new(SECRET, s.encode(), "sha256").hexdigest()[:32]
def cur_score(ip):
    h = hosts.get(net_key(ip)); return 0 if not h else h.score * 0.5 ** ((time.time() - h.t) / CFG["half_life"])
def pow_bits(ip): return min(CFG["pow_max_bits"], CFG["pow_min_bits"] + int(cur_score(ip)))
def lead_bits(d): return len(d) * 8 - int.from_bytes(d, "big").bit_length()
def make_pass(ip): exp = int(time.time()) + CFG["pass_ttl"]; return f"{exp}:{hm(f'pass|{ip}|{exp}')}"
def check_pass(ip, tok):
    try: exp, sig = tok.split(":"); return int(exp) > time.time() and hmac.compare_digest(sig, hm(f"pass|{ip}|{exp}"))
    except Exception: return False
def cookie_val(hdr):
    for part in (hdr or "").split(";"):
        n, _, v = part.strip().partition("=")
        if n == "clambot_pass": return v
    return ""
PAGE = b"""<!doctype html><meta charset=utf-8><title>Checking your browser</title>
<body style="font-family:sans-serif;max-width:30em;margin:4em auto"><h3>Checking your browser...</h3><p id=m>This takes a few seconds.</p>
<script>
const lead=h=>{let b=0;for(const x of h){if(x===0){b+=8;continue}b+=Math.clz32(x)-24;break}return b};
(async()=>{const ch=await(await fetch('/clambot/challenge')).json(),enc=new TextEncoder(),pre=`${ch.c}:${ch.s}:`;
for(let n=0;;n++){const h=new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(pre+n)));
if(lead(h)>=ch.bits){const r=await fetch(`/clambot/solve?c=${encodeURIComponent(ch.c)}&s=${ch.s}&n=${n}`);
if(r.ok)location.reload();else document.getElementById('m').textContent='Verification failed.';break}}})();
</script>"""

class API_H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, obj=None, hdrs=(), raw=None, ctype="application/json"):
        b = raw if raw is not None else json.dumps(obj or {}).encode()
        self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(b)))
        for k, v in hdrs: self.send_header(k, v)
        self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        u = urlparse(self.path); q = parse_qs(u.query)
        ip = valid_ip(self.headers.get("X-Real-IP", "")) or self.client_address[0]
        if u.path == "/check" and "email" in q: return self._send(200, check_email(q["email"][0]))
        if u.path == "/unban" and hmac.compare_digest(q.get("token", [""])[0], TOKEN) and "ip" in q:
            try: unban(q["ip"][0]); return self._send(200, {"ok": True})
            except ValueError: return self._send(400)
        if u.path == "/page": return self._send(200, raw=PAGE, ctype="text/html")
        if u.path == "/gate":
            if check_pass(ip, cookie_val(self.headers.get("Cookie"))): return self._send(200)
            if CFG["gate_mode"] == "adaptive" and cur_score(ip) < 2: return self._send(200)
            return self._send(401)
        if u.path == "/challenge":
            bits = pow_bits(ip); c = f"{int(time.time())}|{bits}|{ip}"; return self._send(200, {"c": c, "s": hm(c), "bits": bits})
        if u.path == "/solve" and all(k in q for k in "csn"):
            c, s, n = q["c"][0], q["s"][0], q["n"][0]
            try:
                ts, bits, cip = c.split("|"); ts, bits = int(ts), int(bits)
                ok = (hmac.compare_digest(s, hm(c)) and cip == ip and time.time() - ts < 120 and s not in used
                      and CFG["pow_min_bits"] <= bits <= CFG["pow_max_bits"] and n.isdigit() and len(n) <= 12)
                ok = ok and lead_bits(hashlib.sha256(f"{c}:{s}:{n}".encode()).digest()) >= bits
            except Exception: ok = False
            if not ok: add(ip, 2, "pow_fail"); return self._send(403)
            used[s] = ts
            while len(used) > 20000: used.popitem(last=False)
            with lock:
                h = hosts.get(net_key(ip))
                if h: h.score *= 0.5
            ck = f"clambot_pass={make_pass(ip)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={CFG['pass_ttl']}"
            return self._send(200, {"ok": True}, [("Set-Cookie", ck)])
        self._send(404)

# ======================= CLAMAV =======================
def clamd_scan(path):
    s = socket.socket(socket.AF_UNIX); s.settimeout(60); s.connect(CFG["clamd_sock"])
    try:
        s.sendall(b"zINSTREAM\0")
        with open(path, "rb") as f:
            while chunk := f.read(65536): s.sendall(struct.pack("!I", len(chunk)) + chunk)
        s.sendall(struct.pack("!I", 0)); r = s.recv(4096).decode(errors="replace").strip("\0\n ")
    finally: s.close()
    return r.endswith("FOUND"), r

def watch_uploads():
    seen = {}
    for root, _, files in os.walk(CFG["upload_dir"]):
        for fn in files:
            p = os.path.join(root, fn)
            try: st = os.stat(p); seen[p] = (st.st_mtime, st.st_size)
            except FileNotFoundError: pass
    while True:
        for root, _, files in os.walk(CFG["upload_dir"]):
            for fn in files:
                path = os.path.join(root, fn)
                try: st = os.stat(path)
                except FileNotFoundError: continue
                key = (st.st_mtime, st.st_size)
                if seen.get(path) == key or time.time() - st.st_mtime < 1: continue
                seen[path] = key
                try: bad, out = clamd_scan(path)
                except Exception as e: audit(action="clamd_error", err=str(e)); continue
                if not bad: continue
                dest = helper("quarantine", path=path).get("dest", "?"); time.sleep(3)
                ips = list({ip for ts, ip in uploads if st.st_mtime - 5 <= ts <= st.st_mtime + 20})
                audit(action="quarantine", file=dest, clam=out, candidates=ips)
                for ip in ips: add(ip, CFG["ban_at"] if len(ips) == 1 else CFG["throttle_at"] + 1, "clamav:" + out.split(":")[-1].replace("FOUND", "").strip())
        time.sleep(2)

def janitor():
    n = 0
    while True:
        time.sleep(60); now = time.time(); n += 1
        with lock:
            for k in [i for i, e in bans.items() if e < now]: bans.pop(k)
            for k in [i for i, h in hosts.items() if now - h.t > 600 and h.score * 0.5 ** ((now - h.t) / CFG["half_life"]) < 0.3]: hosts.pop(k)
            for k in [i for i, t in botcache.items() if now - t > 86400]: botcache.pop(k)
        save_state()
        if n % 5 == 0: refresh_allow()
        if n % 1440 == 0: load_bad_domains()

# ======================= RUN =======================
def run_brain():
    global TOKEN, SECRET
    os.makedirs(os.path.dirname(CFG["state"]), exist_ok=True)
    TOKEN = secrets.token_hex(16)
    fd = os.open(CFG["token_file"], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, TOKEN.encode()); os.close(fd)
    if not os.path.exists(CFG["secret_file"]):
        fd = os.open(CFG["secret_file"], os.O_WRONLY | os.O_CREAT, 0o600); os.write(fd, secrets.token_bytes(32)); os.close(fd)
    SECRET = open(CFG["secret_file"], "rb").read()
    refresh_allow(); load_state(); load_bad_domains()
    signal.signal(signal.SIGTERM, lambda *_: (save_state(), sys.exit(0)))
    jobs = [(janitor, ()), (bot_worker, ()), (rdap_worker, ()), (HTTPServer(("127.0.0.1", CFG["api_port"]), API_H).serve_forever, ())]
    for key, h in (("weblog", web_line), ("sshlog", ssh_line), ("maillog", mail_line)):
        p = CFG[key]
        if os.access(p, os.R_OK): jobs.append((tail, (p, h)))
        elif os.path.exists(p): audit(action="preflight_unreadable", path=p, hint="run: clambot.py doctor --fix")
    ud, cs = CFG["upload_dir"], CFG["clamd_sock"]
    if ud and os.path.isdir(ud) and os.access(ud, os.R_OK | os.X_OK) and os.path.exists(cs) and os.access(cs, os.W_OK): jobs.append((watch_uploads, ()))
    elif ud and os.path.isdir(ud): audit(action="preflight_clamav_disabled", upload_dir=ud, clamd=cs, hint="run: clambot.py doctor --fix")
    for fn, a in jobs: threading.Thread(target=fn, args=a, daemon=True).start()
    audit(action="start", dry_run=CFG["dry_run"], threads=len(jobs), bad_domains=len(static_bad), allow_entries=len(NETS))
    while True: time.sleep(3600)

# ======================= INSTALL / UNINSTALL / DOCTOR / NGINX =======================
CLAMD_SOCKETS = ["/var/run/clamav/clamd.ctl", "/run/clamav/clamd.ctl", "/run/clamd.scan/clamd.sock", "/var/run/clamd.scan/clamd.sock"]
SERVICES = ["clambot-helper", "clambot"]

def units():
    rw = " ".join(f"-{p}" for p in (CFG["upload_dir"], CFG["quarantine"], "/etc/postfix"))
    return {
"clambot-helper.service": f"""[Unit]
Description=ClamBOT root helper
[Service]
ExecStart=/usr/bin/python3 /opt/clambot/clambot.py helper
RuntimeDirectory=clambot
RuntimeDirectoryPreserve=yes
CapabilityBoundingSet=CAP_NET_ADMIN CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER
ProtectSystem=strict
ReadWritePaths={rw} -/etc/ufw -/lib/ufw -/var/lib/ufw
ProtectHome=yes
PrivateTmp=yes
Restart=always
[Install]
WantedBy=multi-user.target
""",
"clambot.service": f"""[Unit]
Description=ClamBOT brain
After=clambot-helper.service clamav-daemon.service
Requires=clambot-helper.service
[Service]
User={CFG['user']}
ExecStart=/usr/bin/python3 /opt/clambot/clambot.py run
StateDirectory=clambot
LogsDirectory=clambot
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
Restart=always
[Install]
WantedBy=multi-user.target
"""}

def nginx_snippet():
    return f"""# --- add inside http {{ }} ---
log_format clambot '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" "$http_x_forwarded_for"';
access_log /var/log/nginx/access.log clambot;

# --- add inside server {{ }} ---
location = /_gate {{ internal; proxy_pass http://127.0.0.1:{CFG['api_port']}/gate; proxy_pass_request_body off;
    proxy_set_header Content-Length ""; proxy_set_header X-Real-IP $remote_addr; proxy_set_header Cookie $http_cookie; }}
location = /clambot/challenge {{ proxy_pass http://127.0.0.1:{CFG['api_port']}/challenge; proxy_set_header X-Real-IP $remote_addr; }}
location = /clambot/solve     {{ proxy_pass http://127.0.0.1:{CFG['api_port']}/solve;     proxy_set_header X-Real-IP $remote_addr; }}
location @challenge         {{ proxy_pass http://127.0.0.1:{CFG['api_port']}/page; }}
location ~ ^/(login|signup) {{ auth_request /_gate; error_page 401 = @challenge; proxy_pass http://app; }}   # your upstream
# Behind a CDN/proxy: also set real_ip_header + set_real_ip_from so $remote_addr is the visitor.
# Signup forms can call: http://127.0.0.1:{CFG['api_port']}/check?email=<address>   ->  {{verdict, score, reasons}}
"""

def detect_admin_ips():
    ips = set()
    for var in ("SSH_CONNECTION", "SSH_CLIENT"):
        v = os.environ.get(var, "").split()
        if v and valid_ip(v[0]): ips.add(valid_ip(v[0]))
    for m in re.finditer(r"\(([0-9a-fA-F:.]+)\)", sh("who", "-m").stdout):
        if valid_ip(m.group(1)): ips.add(valid_ip(m.group(1)))
    return sorted(ips)

def detect_clamd_socket():
    return next((p for p in CLAMD_SOCKETS if os.path.exists(p)), None)

def pkg_install():
    if shutil.which("apt-get"):
        r = subprocess.run(["apt-get", "install", "-y", "clamav-daemon", "nftables", "dnsutils", "acl"], env=dict(os.environ, DEBIAN_FRONTEND="noninteractive"))
    elif shutil.which("dnf"):
        r = subprocess.run(["dnf", "install", "-y", "clamd", "nftables", "bind-utils", "acl"])
    else:
        print("[WARN] no apt-get/dnf: install clamd, nftables, dig and acl manually"); return False
    return r.returncode == 0

def write_config(admin_ips, clamd=None, path=None):
    path = path or CONFIG_PATH
    cfg = json.load(open(path)) if os.path.exists(path) else {}
    allow = cfg.get("allow", list(CFG["allow"]))
    for ip in admin_ips:
        if ip not in allow: allow.append(ip)
    cfg["allow"] = allow; cfg.setdefault("dry_run", True)
    if clamd: cfg.setdefault("clamd_sock", clamd)
    with open(path, "w") as f: json.dump(cfg, f, indent=1)
    try: os.chown(path, 0, 0); os.chmod(path, 0o644)
    except (PermissionError, OSError): pass
    return cfg

def doctor(fix=False):
    ok = True
    def say(level, msg, fixcmd=None):
        nonlocal ok
        if level == "FAIL": ok = False
        print(f"[{level}] {msg}" + (f"\n       fix: {fixcmd}" if fixcmd else ""))
    root = os.geteuid() == 0; user = CFG["user"]
    try: st = os.stat(CONFIG_PATH); say("OK" if st.st_uid == 0 and not st.st_mode & 0o022 else "FAIL", f"{CONFIG_PATH} owner/mode", f"chown root:root {CONFIG_PATH}; chmod 644 {CONFIG_PATH}")
    except FileNotFoundError: say("WARN", f"{CONFIG_PATH} missing (defaults in use, dry_run=True)")
    try: pwd.getpwnam(user); say("OK", f"user '{user}' exists")
    except KeyError: say("FAIL", f"user '{user}' missing", f"useradd -r -s /usr/sbin/nologin {user}"); return
    groups = sh("id", "-nG", user).stdout.split()
    for g in ("adm", "clamav", "www-data"):
        try: grp.getgrnam(g)
        except KeyError: continue
        if g in groups: say("OK", f"{user} in group {g}")
        else:
            cmd = f"usermod -aG {g} {user}"
            if fix and root: sh("usermod", "-aG", g, user); say("OK", f"added {user} to {g} (restart clambot.service to apply)")
            else: say("FAIL", f"{user} not in group {g}", cmd)
    def can(path, flag):
        return sh("runuser", "-u", user, "--", "test", flag, path).returncode == 0 if root else os.access(path, {"-r": os.R_OK, "-w": os.W_OK, "-x": os.X_OK}[flag])
    for key in ("weblog", "sshlog", "maillog"):
        p = CFG[key]
        if not os.path.exists(p): say("WARN", f"{key} {p} not found (sensor disabled)")
        elif can(p, "-r"): say("OK", f"{user} can read {p}")
        else: say("FAIL", f"{user} cannot read {p}", f"setfacl -m u:{user}:r {p}   # or add {user} to the file's group")
    cs = CFG["clamd_sock"]
    if not os.path.exists(cs): say("WARN", f"clamd socket {cs} missing (ClamAV disabled): is clamav-daemon running and the signature DB downloaded? (systemctl status clamav-daemon)")
    elif can(cs, "-w"): say("OK", f"{user} can use clamd socket")
    else: say("FAIL", f"{user} cannot write {cs}", f"usermod -aG clamav {user}")
    ud = CFG["upload_dir"]
    if os.path.isdir(ud):
        if can(ud, "-r") and can(ud, "-x"): say("OK", f"{user} can read {ud}")
        else:
            cmd = f"setfacl -R -m u:{user}:rX {ud} && setfacl -R -d -m u:{user}:rX {ud}"
            if fix and root and shutil.which("setfacl"): sh("bash", "-c", cmd); say("OK", f"ACL applied on {ud}")
            else: say("FAIL", f"{user} cannot read {ud}", cmd)
    else: say("WARN", f"upload_dir {ud} not found (ClamAV watcher disabled)")
    if not shutil.which("nft"): say("FAIL", "nft not installed", "apt install nftables")
    elif not root: say("WARN", "run doctor as root to test nft syntax")
    else:
        v = h_pick_variant(apply=False)
        say({"dynset": "OK", "meter": "OK", "newdrop": "WARN", None: "FAIL"}[v], f"nft per-source throttle mode: {v}" + (" (degraded: throttled hosts get no new connections)" if v == "newdrop" else ""))
    if shutil.which("ufw"):
        if not root: say("WARN", "ufw installed; run doctor as root to inspect it")
        else:
            act = h_ufw_active(); imp = h_ufw_allow_nets() if act else []
            say("OK" if act else "WARN", "ufw " + (f"active; ClamBOT chain priority {CFG['chain_priority']} runs before ufw (priority 0); imported {len(imp)} ALLOW-from entries" if act else "installed but inactive (ClamBOT works without it)"))
            if act and CFG["ufw_permanent_after"]: say("WARN", f"ufw_permanent_after={CFG['ufw_permanent_after']}: permanent 'ufw deny' rules will accumulate", "list/clean: ufw status numbered | grep clambot")
    else: say("OK", "ufw not installed (nothing to integrate)")
    say("OK" if shutil.which("dig") else "WARN", "dig present" if shutil.which("dig") else "dig missing: MX/A checks disabled (apt install dnsutils)")
    try:
        s = socket.socket(socket.AF_UNIX); s.settimeout(2); s.connect(CFG["sock"]); s.close(); say("OK", "helper socket reachable")
    except Exception as e: say("WARN", f"helper socket not reachable ({e}); start: systemctl enable --now clambot-helper clambot")
    if shutil.which("systemd-analyze") and os.path.exists("/etc/systemd/system/clambot.service"):
        r = sh("systemd-analyze", "verify", "/etc/systemd/system/clambot-helper.service", "/etc/systemd/system/clambot.service")
        say("OK" if not r.stderr.strip() else "WARN", "systemd units verify" + (": " + r.stderr.strip()[:300] if r.stderr.strip() else ""))
    print("\nRESULT:", "all required checks passed" if ok else "fix the FAIL items above"); return ok

def install(args):
    if os.geteuid() != 0: sys.exit("install must run as root: sudo python3 clambot.py install")
    admin = [valid_ip(args[i + 1]) for i, a in enumerate(args) if a == "--admin-ip" and i + 1 < len(args)]
    if None in admin: sys.exit("--admin-ip needs a valid IP address")
    admin = sorted(set(admin) | set(detect_admin_ips()))
    print(f"[1/7] packages" + (" (skipped)" if "--no-deps" in args else ""))
    if "--no-deps" not in args: pkg_install()
    for svc in ("clamav-daemon", "clamd@scan"):
        if sh("systemctl", "enable", "--now", svc).returncode == 0: print(f"      {svc} enabled"); break
    print("[2/7] user, groups, files")
    sh("useradd", "-r", "-s", "/usr/sbin/nologin", CFG["user"])
    for g in ("adm", "clamav", "www-data"): sh("usermod", "-aG", g, CFG["user"])
    os.makedirs("/opt/clambot", exist_ok=True); shutil.copy(os.path.abspath(__file__), "/opt/clambot/clambot.py"); os.chown("/opt/clambot/clambot.py", 0, 0); os.chmod("/opt/clambot/clambot.py", 0o755)
    print(f"[3/7] config {CONFIG_PATH}; allowlisting your SSH IP(s): {', '.join(admin) or 'none detected - add one with --admin-ip or ufw allow from <ip>'}")
    CFG.update(write_config(admin, detect_clamd_socket()))
    print("[4/7] systemd units")
    for n, t in units().items(): open("/etc/systemd/system/" + n, "w").write(t)
    sh("systemctl", "daemon-reload")
    print("[5/7] permission checks")
    doctor(fix=True)
    if "--no-start" not in args:
        print("[6/7] starting services (dry-run mode: nothing is blocked yet)")
        sh("systemctl", "enable", *[s + ".service" for s in SERVICES]); sh("systemctl", "restart", *[s + ".service" for s in SERVICES]); time.sleep(3)
        for s in SERVICES: print(f"      {s}: {sh('systemctl', 'is-active', s).stdout.strip()}")
    print("[7/7] done.\n"
          "  watch decisions : tail -f /var/log/clambot/clambot.jsonl     (look for would_ban / would_throttle)\n"
          "  nginx snippet   : python3 /opt/clambot/clambot.py nginx\n"
          "  go live         : set \"dry_run\": false in /etc/clambot.json, then systemctl restart clambot-helper clambot\n"
          "  ufw             : run 'ufw allow from <your-ip>' if you use UFW (imported as allowlist automatically)")

def uninstall(args):
    if os.geteuid() != 0: sys.exit("uninstall must run as root")
    for s in SERVICES: sh("systemctl", "disable", "--now", s + ".service")
    for n in units(): 
        try: os.remove("/etc/systemd/system/" + n)
        except FileNotFoundError: pass
    sh("systemctl", "daemon-reload"); sh("nft", "delete", "table", "inet", "clambot")
    shutil.rmtree("/opt/clambot", ignore_errors=True)
    if "--purge" in args:
        for p in (CONFIG_PATH, "/var/lib/clambot", "/var/log/clambot", "/etc/clambot"):
            shutil.rmtree(p, ignore_errors=True) if os.path.isdir(p) else (os.path.exists(p) and os.remove(p))
        sh("userdel", CFG["user"])
    print("ClamBOT removed (nft table and services). Quarantined files in", CFG["quarantine"], "were kept.")
    if shutil.which("ufw"): print("Any permanent UFW bans remain; list them with: ufw status numbered | grep clambot")

def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "run"; args = sys.argv[2:]
    if cmd == "install": return install(args)
    if cmd == "uninstall": return uninstall(args)
    if cmd == "doctor": return doctor("--fix" in args)
    if cmd == "nginx": return print(nginx_snippet())
    if cmd == "helper": return run_helper()
    if cmd == "run": return run_brain()
    if cmd == "status": return print(helper("status").get("out", "helper unreachable"))
    if cmd == "checkmail": load_bad_domains(); return print(json.dumps(check_email(args[0]), indent=1))
    if cmd == "unban":
        try:
            tok = open(CFG["token_file"]).read().strip()
            urlopen(f"http://127.0.0.1:{CFG['api_port']}/unban?ip={args[0]}&token={tok}", timeout=5); return print("unbanned", args[0])
        except Exception as e: return print("failed:", e)
    sys.exit(__doc__)

if __name__ == "__main__": main()
