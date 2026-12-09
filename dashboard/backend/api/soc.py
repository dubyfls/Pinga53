# SPDX-License-Identifier: AGPL-3.0-only
"""Pinga53 SOC router — the data behind the restored console sections.

Every endpoint here reads live state and returns it unembellished:
  - DNS Intelligence / Query Log / Clients / Devices  -> pihole-FTL.db (read-only)
  - Blocklists                                        -> gravity.db (read-only)
  - Zones                                             -> /etc/unbound/rpz/*.zone
  - Firewall                                          -> nftables, via the
        sanctioned read-only `pinga53-helper fw-status` (never raw nft)
  - Services                                          -> `systemctl is-active`

Nothing is synthesized. Sections whose engine is not installed (IDS/IPS,
VPN) are reported as such by /api/net/services and the UI shows an honest
"not connected" state rather than inventing numbers.
"""
from __future__ import annotations
import asyncio
import glob
import os
import re
import sqlite3
import subprocess
import time

from fastapi import APIRouter, Depends, HTTPException, Query

from backend.modules.pihole.adapter import BLOCKED, CACHED, FORWARDED, TYPE_NAMES
from backend.modules.scamwall.helper import run_helper, HelperError

_INB = ",".join(map(str, BLOCKED))
_INC = ",".join(map(str, CACHED))
_INF = ",".join(map(str, FORWARDED))


def _ro(db_path: str) -> sqlite3.Connection:
    return sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)


def _status_label(code: int) -> str:
    if code in BLOCKED:
        return "blocked"
    if code in CACHED:
        return "cached"
    if code in FORWARDED:
        return "forwarded"
    return "other"


def build_soc_router(cfg, current_user) -> APIRouter:
    r = APIRouter(tags=["soc"])
    ftl_db = cfg.pihole_ftl_db
    gravity_db = os.path.join(os.path.dirname(ftl_db), "gravity.db")
    rpz_dir = os.path.dirname(getattr(cfg, "scamwall_zone", "/etc/unbound/rpz/scamwall.zone")) or "/etc/unbound/rpz"

    # ---- DNS: recent query log --------------------------------------------
    def _querylog(limit: int):
        c = _ro(ftl_db); cur = c.cursor()
        cur.execute(
            "SELECT q.timestamp, q.type, q.status, d.domain, cl.ip, q.reply_time, q.dnssec "
            "FROM query_storage q "
            "LEFT JOIN domain_by_id d ON d.id=q.domain "
            "LEFT JOIN client_by_id cl ON cl.id=q.client "
            "ORDER BY q.id DESC LIMIT ?", (limit,))
        rows = []
        for ts, typ, st, dom, ip, rt, dnssec in cur.fetchall():
            rows.append({
                "t": int((ts or 0) * 1000),
                "type": TYPE_NAMES.get(typ, TYPE_NAMES.get((typ or 0) - 100, f"T{typ}")),
                "status": _status_label(st or 0),
                "domain": dom or "?",
                "client": ip or "?",
                "reply_ms": round((rt or 0) * 1000, 1),
                "dnssec": int(dnssec or 0),
            })
        c.close()
        return {"rows": rows, "_source": "pihole-FTL"}

    @r.get("/api/dns/querylog")
    async def querylog(_: str = Depends(current_user), limit: int = Query(120, ge=1, le=500)):
        return await asyncio.to_thread(_querylog, limit)

    # ---- DNS: clients (24h) -----------------------------------------------
    def _clients():
        now = int(time.time()); since = now - 86400
        c = _ro(ftl_db); cur = c.cursor()
        names = {}
        try:
            cur.execute("SELECT na.ip, na.name FROM network_addresses na WHERE na.name IS NOT NULL AND na.name!=''")
            names = {ip: nm for ip, nm in cur.fetchall() if nm}
        except Exception:
            pass
        cur.execute(
            f"SELECT cl.ip, COUNT(*) tot, SUM(q.status IN ({_INB})) blk, MAX(q.timestamp) last "
            "FROM query_storage q JOIN client_by_id cl ON cl.id=q.client "
            "WHERE q.timestamp>=? GROUP BY q.client ORDER BY tot DESC LIMIT 50", (since,))
        out = []
        for ip, tot, blk, last in cur.fetchall():
            ip = ip or "?"
            out.append({"ip": ip, "name": names.get(ip, ip), "queries": tot,
                        "blocked": blk or 0, "last": int((last or 0) * 1000)})
        c.close()
        return {"clients": out, "window_h": 24, "_source": "pihole-FTL"}

    @r.get("/api/dns/clients")
    async def clients(_: str = Depends(current_user)):
        return await asyncio.to_thread(_clients)

    # ---- DNS: device inventory --------------------------------------------
    def _devices():
        c = _ro(ftl_db); cur = c.cursor()
        cur.execute("SELECT id, hwaddr, interface, macVendor, firstSeen, lastQuery, numQueries FROM network ORDER BY lastQuery DESC LIMIT 200")
        devs = []
        for nid, hw, iface, vendor, first, last, nq in cur.fetchall():
            addrs = []
            try:
                a = c.execute("SELECT ip, name FROM network_addresses WHERE network_id=? ORDER BY lastSeen DESC", (nid,)).fetchall()
                addrs = [{"ip": ip, "name": nm or ""} for ip, nm in a]
            except Exception:
                pass
            hw = hw or "?"
            devs.append({
                "id": nid, "hwaddr": hw, "interface": iface or "", "vendor": vendor or "",
                "first_seen": int((first or 0) * 1000), "last_query": int((last or 0) * 1000),
                "queries": nq or 0, "addresses": addrs,
                "name": next((x["name"] for x in addrs if x["name"]), addrs[0]["ip"] if addrs else hw),
            })
        c.close()
        return {"devices": devs, "count": len(devs), "_source": "pihole-FTL network"}

    @r.get("/api/dns/devices")
    async def devices(_: str = Depends(current_user)):
        return await asyncio.to_thread(_devices)

    # ---- DNS: blocklists (gravity) ----------------------------------------
    def _blocklists():
        out = {"available": False, "lists": [], "total_domains": 0, "enabled": 0}
        if not os.path.exists(gravity_db):
            return out
        try:
            c = _ro(gravity_db); cur = c.cursor()
            cur.execute("SELECT id, enabled, address, number, comment FROM adlist ORDER BY number DESC")
            lists = []
            total = 0; enabled = 0
            for aid, en, addr, num, comment in cur.fetchall():
                num = num or 0; total += num
                if en:
                    enabled += 1
                short = re.sub(r"^https?://", "", addr or "")
                lists.append({"id": aid, "enabled": bool(en), "address": addr or "",
                              "label": short[:60], "domains": num, "comment": comment or ""})
            c.close()
            out.update(available=True, lists=lists, total_domains=total, enabled=enabled, count=len(lists))
        except Exception as e:
            out["error"] = str(e)
        return out

    @r.get("/api/dns/blocklists")
    async def blocklists(_: str = Depends(current_user)):
        return await asyncio.to_thread(_blocklists)

    # ---- DNS: RPZ zones ----------------------------------------------------
    def _zones():
        zones = []
        for path in sorted(glob.glob(os.path.join(rpz_dir, "*.zone")) + glob.glob(os.path.join(rpz_dir, "*.local"))):
            try:
                stt = os.stat(path)
                serial = None; records = 0
                with open(path, "r", errors="replace") as fh:
                    for line in fh:
                        s = line.strip()
                        if not s or s.startswith(";"):
                            continue
                        if serial is None:
                            msn = re.search(r"\b(\d{8,10})\b", s)
                            if msn and ("SOA" in line or serial is None):
                                serial = msn.group(1)
                        if s.startswith("$") or s.startswith("@") or " SOA " in s or s.endswith(" NS") or " NS " in s:
                            continue
                        records += 1
                zones.append({"name": os.path.basename(path), "serial": serial or "?",
                              "records": max(records, 0), "bytes": stt.st_size,
                              "updated": int(stt.st_mtime * 1000)})
            except Exception:
                continue
        return {"zones": zones, "count": len(zones), "dir": rpz_dir}

    @r.get("/api/dns/zones")
    async def zones(_: str = Depends(current_user)):
        return await asyncio.to_thread(_zones)

    # ---- Net: services (engine presence) ----------------------------------
    _SERVICES = [
        ("resolver", "unbound"), ("dns_engine", "pihole-FTL"), ("firewall", "nftables"),
        ("ids", "suricata"), ("vpn", "wg-quick@wg0"), ("fail2ban", "fail2ban"),
        ("dashboard", "pinga53-dashboard"),
    ]

    def _services():
        out = {}
        for key, unit in _SERVICES:
            try:
                p = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True, timeout=5)
                state = (p.stdout or p.stderr).strip() or "unknown"
            except Exception:
                state = "unknown"
            out[key] = {"unit": unit, "state": state, "active": state == "active"}
        return {"services": out}

    @r.get("/api/net/services")
    async def services(_: str = Depends(current_user)):
        return await asyncio.to_thread(_services)

    # ---- Net: firewall (nftables snapshot) --------------------------------
    # The dashboard runs with NoNewPrivileges, so it never shells out to nft.
    # A root-owned systemd timer (pinga53-fw-dump) writes the live ruleset to
    # this file every 30s; we read it, so the firewall view is real data with
    # zero runtime privilege.
    fw_snapshot = getattr(cfg, "firewall_snapshot", "/run/pinga53/firewall.json")

    def _firewall():
        if not os.path.exists(fw_snapshot):
            return {"available": False, "error": "firewall snapshot not generated yet"}
        import json as _json
        try:
            with open(fw_snapshot, "r") as fh:
                data = _json.load(fh)["nftables"]
            updated = int(os.stat(fw_snapshot).st_mtime * 1000)
        except Exception as e:
            return {"available": False, "error": f"parse: {e}"}
        tables, chains, counters, sets_ = [], [], [], []
        rule_by_chain = {}
        for o in data:
            if "table" in o:
                t = o["table"]; tables.append({"family": t.get("family"), "name": t.get("name")})
            elif "chain" in o:
                ch = o["chain"]
                chains.append({"table": ch.get("table"), "name": ch.get("name"),
                               "family": ch.get("family"), "policy": ch.get("policy"),
                               "type": ch.get("type"), "hook": ch.get("hook")})
            elif "rule" in o:
                k = (o["rule"].get("table"), o["rule"].get("chain"))
                rule_by_chain[k] = rule_by_chain.get(k, 0) + 1
            elif "counter" in o:
                cc = o["counter"]
                counters.append({"name": cc.get("name"), "table": cc.get("table"),
                                 "packets": cc.get("packets", 0), "bytes": cc.get("bytes", 0)})
            elif "set" in o:
                st = o["set"]
                sets_.append({"name": st.get("name"), "table": st.get("table"),
                              "type": st.get("type"), "size": len(st.get("elem", []) or [])})
        for ch in chains:
            ch["rules"] = rule_by_chain.get((ch["table"], ch["name"]), 0)
        total_rules = sum(rule_by_chain.values())
        return {"available": True, "updated": updated, "tables": tables, "chains": chains,
                "counters": counters, "sets": sets_, "total_rules": total_rules}

    @r.get("/api/net/firewall")
    async def firewall(_: str = Depends(current_user)):
        return await asyncio.to_thread(_firewall)

    # ---- Net: IDS / IPS (Suricata eve.json) -------------------------------
    ids_eve = getattr(cfg, "ids_eve", "/var/log/suricata/eve.json")

    def _ids():
        import json as _json
        out = {"available": False, "mode": "alert", "engine_state": "unknown",
               "alerts": [], "counts": {"total": 0, "by_severity": {}, "by_category": {}}}
        try:
            p = subprocess.run(["systemctl", "is-active", "suricata"],
                               capture_output=True, text=True, timeout=5)
            out["engine_state"] = (p.stdout or p.stderr).strip()
        except Exception:
            pass
        if not os.path.exists(ids_eve):
            return out
        try:
            sz = os.path.getsize(ids_eve)
            with open(ids_eve, "rb") as f:
                if sz > 2_000_000:
                    f.seek(sz - 2_000_000)
                data = f.read().decode("utf-8", "replace")
            out["updated"] = int(os.stat(ids_eve).st_mtime * 1000)
        except Exception as e:
            out["error"] = str(e)
            return out
        alerts, sev, cat = [], {}, {}
        for line in data.splitlines():
            if '"alert"' not in line:
                continue
            line = line.strip()
            if not line:
                continue
            try:
                ev = _json.loads(line)
            except Exception:
                continue
            if ev.get("event_type") != "alert":
                continue
            a = ev.get("alert", {})
            s = a.get("severity")
            alerts.append({
                "t": ev.get("timestamp"), "src_ip": ev.get("src_ip"), "src_port": ev.get("src_port"),
                "dest_ip": ev.get("dest_ip"), "dest_port": ev.get("dest_port"), "proto": ev.get("proto"),
                "signature": a.get("signature"), "category": a.get("category"),
                "severity": s, "sid": a.get("signature_id"), "action": a.get("action"),
            })
            sev[str(s)] = sev.get(str(s), 0) + 1
            c = a.get("category") or "uncategorized"
            cat[c] = cat.get(c, 0) + 1
        alerts.reverse()
        out["available"] = out.get("engine_state") == "active"
        out["alerts"] = alerts[:120]
        out["counts"] = {"total": len(alerts), "by_severity": sev, "by_category": cat}
        return out

    @r.get("/api/net/ids")
    async def ids(_: str = Depends(current_user)):
        return await asyncio.to_thread(_ids)

    # ---- IDS cross-feed: Suricata -> ScamWall (ingest-produced files) ------
    ids_dir = getattr(cfg, "ids_dir", "/var/lib/pinga53/ids")

    def _read_ids_file(name):
        import json as _json
        p = os.path.join(ids_dir, name)
        try:
            with open(p) as f:
                d = _json.load(f)
            d.pop("_items", None)  # internal accumulator, not for the client
            return d
        except FileNotFoundError:
            return {"updated": None, "items": [], "total": 0, "waiting": True}
        except Exception as e:
            return {"error": str(e), "items": [], "total": 0}

    @r.get("/api/net/ids/activity")
    async def ids_activity(_: str = Depends(current_user)):
        """Blocked domains being queried on the network now, with client attribution."""
        return await asyncio.to_thread(_read_ids_file, "activity.json")

    def _merged_review():
        """Unified review queue: Suricata behavioural candidates (origin=ids) +
        ScamWall intelligence-model candidates (origin=intel), ranked by score."""
        rev = _read_ids_file("review.json"); intel = _read_ids_file("intel.json")
        items = []
        for it in rev.get("items", []):
            it.setdefault("origin", "ids"); items.append(it)
        for it in intel.get("items", []):
            it.setdefault("origin", "intel"); items.append(it)
        items.sort(key=lambda x: (x.get("score", 0), x.get("last_seen", 0)), reverse=True)
        return {"items": items, "total": len(items),
                "ids_total": rev.get("total", 0), "intel_total": intel.get("total", 0),
                "suppressed_parents": rev.get("suppressed_parents", 0),
                "monitor_min": rev.get("monitor_min"),
                "waiting": rev.get("waiting") and intel.get("waiting")}

    @r.get("/api/net/ids/review")
    async def ids_review(_: str = Depends(current_user)):
        """Scored candidates from both lanes (behavioural + intelligence model)."""
        return await asyncio.to_thread(_merged_review)

    @r.get("/api/net/ids/intel")
    async def ids_intel(_: str = Depends(current_user)):
        """Intelligence-model status: training metadata, threshold, auto-blocks."""
        d = _read_ids_file("intel.json")
        return {k: d.get(k) for k in ("updated", "model_threshold", "auto_block_prob",
                "trained_at", "n_pos", "n_neg", "oof_roc_auc", "auto_blocked", "total")}

    # ---- ClamBot host firewall ------------------------------------------
    import subprocess as _sp
    fw_snap = getattr(cfg, "firewall_snapshot", "/run/pinga53/firewall.json")

    def _clam_sets(names):
        out = {n: [] for n in names}
        try:
            d = json.load(open(fw_snap))
            for o in d.get("nftables", []):
                st = o.get("set")
                if not st or st.get("table") != "clambot":
                    continue
                if st.get("name") in out:
                    for e in (st.get("elem") or []):
                        if isinstance(e, dict) and "elem" in e:
                            out[st["name"]].append({"ip": e["elem"].get("val"),
                                                     "expires": e["elem"].get("expires")})
                        elif isinstance(e, str):
                            out[st["name"]].append({"ip": e, "expires": None})
        except Exception:
            pass
        return out

    def _clambot():
        o = {"available": False, "service": "inactive", "mode": "unknown",
             "counts": {"bans": 0, "throttles": 0, "allow": 0, "tracked": 0},
             "bans": [], "recent": []}
        try:
            o["service"] = _sp.run(["systemctl", "is-active", "clambot"],
                                   capture_output=True, text=True, timeout=5).stdout.strip()
        except Exception:
            pass
        try:
            o["mode"] = "dry-run" if json.load(open("/etc/clambot.json")).get("dry_run") else "enforcing"
        except Exception:
            pass
        try:
            st = json.load(open("/var/lib/clambot/state.json"))
            o["counts"]["tracked"] = len(st.get("strikes", {}))
        except Exception:
            pass
        sets = _clam_sets(["bans4", "bans6", "thr4", "thr6", "allow4", "allow6"])
        bans = sets["bans4"] + sets["bans6"]
        o["counts"]["bans"] = len(bans)
        o["counts"]["throttles"] = len(sets["thr4"]) + len(sets["thr6"])
        o["counts"]["allow"] = len(sets["allow4"]) + len(sets["allow6"])
        o["bans"] = bans[:200]
        try:
            fp = "/var/log/clambot/clambot.jsonl"
            with open(fp) as f:
                sz = os.path.getsize(fp)
                if sz > 200_000:
                    f.seek(sz - 200_000)
                lines = f.read().splitlines()
            rec = []
            for ln in lines:
                try:
                    e = json.loads(ln)
                except Exception:
                    continue
                if e.get("action") in ("ban", "throttle", "unban", "would_ban", "would_throttle"):
                    rec.append({"action": e.get("action"), "key": e.get("key"),
                                "why": e.get("why"), "seconds": e.get("seconds"), "ts": e.get("ts")})
            o["recent"] = rec[-80:][::-1]
        except Exception:
            pass
        o["available"] = o["service"] == "active"
        return o

    @r.get("/api/net/clambot")
    async def clambot(_: str = Depends(current_user)):
        return await asyncio.to_thread(_clambot)

    # ---- NTP (chrony) status --------------------------------------------
    def _chronyc(*a):
        try:
            return _sp.run(["chronyc", "-n", *a], capture_output=True, text=True, timeout=6).stdout
        except Exception:
            return ""

    def _ntp():
        o = {"available": False, "synced": False, "tracking": {}, "sources": []}
        t = _chronyc("tracking")
        if t:
            o["available"] = True
            for line in t.splitlines():
                if ":" not in line:
                    continue
                k, _, v = line.partition(":")
                o["tracking"][k.strip()] = v.strip()
            o["synced"] = "normal" in o["tracking"].get("Leap status", "").lower()
        for line in _chronyc("sources").splitlines():
            line = line.rstrip()
            if not line or line.startswith("210") or line[:2] in ("MS", "=="):
                continue
            p = line.split()
            if len(p) >= 7 and p[0] and p[0][0] in "^=#":
                o["sources"].append({"mode": p[0][0], "state": p[0][1:2], "name": p[1],
                                     "stratum": p[2], "poll": p[3], "reach": p[4],
                                     "last_rx": p[5], "offset": " ".join(p[6:])})
        return o

    @r.get("/api/net/ntp")
    async def ntp(_: str = Depends(current_user)):
        return await asyncio.to_thread(_ntp)

    return r
