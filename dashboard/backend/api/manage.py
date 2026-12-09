# SPDX-License-Identifier: AGPL-3.0-only
"""Pinga53 DNS management — the write surface that makes the resolver manageable.

Local DNS records (names), CNAMEs, allow/deny domains, blocklists (adlists) +
gravity, and the global blocking switch. All of it flows through the resolver
engine's authenticated API (app-password session). Reads need a signed-in user;
writes need an admin, and every write is audited.
"""
from __future__ import annotations
import asyncio
import ipaddress
import re

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from backend.api.admin import _is_admin
from backend.modules.scamwall.actions import submit_action

_HOST_RE = re.compile(
    r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$", re.I)


def _valid_host(h: str) -> bool:
    return bool(h) and len(h) <= 253 and bool(_HOST_RE.match(h))


class HostReq(BaseModel):
    ip: str
    name: str


class HostDelReq(BaseModel):
    raw: str  # exact "ip name1 name2" line to remove


class CnameReq(BaseModel):
    name: str
    target: str
    ttl: int | None = None


class RawReq(BaseModel):
    raw: str


class DomainReq(BaseModel):
    domain: str
    type: str   # allow | deny
    kind: str   # exact | regex
    comment: str | None = None


class ListReq(BaseModel):
    address: str
    comment: str | None = None


class ListDelReq(BaseModel):
    address: str


class BlockingReq(BaseModel):
    enabled: bool
    timer: int | None = None

class IdsPromoteReq(BaseModel):
    domain: str   # a single candidate to block locally

class IdsDismissReq(BaseModel):
    parent: str   # a benign parent domain to silence in the review queue


def build_manage_router(cfg, current_user, pi_client, audit) -> APIRouter:
    r = APIRouter(prefix="/api/manage", tags=["manage"])

    def _admin(who: str):
        if not _is_admin(who):
            raise HTTPException(status_code=403, detail="admin only")

    def _audit(action, who, data=None, ok=True):
        audit.record(f"manage.{action}" + ("" if ok else ".fail"), actor=who, data=data or {})

    async def _call(fn, *a):
        return await asyncio.to_thread(fn, *a)

    # ---------- local DNS records ----------
    @r.get("/records")
    async def records(_: str = Depends(current_user)):
        hosts = await _call(pi_client.list_hosts)
        cnames = await _call(pi_client.list_cnames)
        parsed = []
        for line in hosts:
            parts = str(line).split()
            if parts:
                parsed.append({"ip": parts[0], "names": parts[1:], "raw": line})
        cn = []
        for line in cnames:
            parts = str(line).split(",")
            cn.append({"name": parts[0] if parts else line,
                       "target": parts[1] if len(parts) > 1 else "",
                       "ttl": parts[2] if len(parts) > 2 else None, "raw": line})
        return {"hosts": parsed, "cnames": cn}

    @r.post("/records")
    async def add_record(body: HostReq, who: str = Depends(current_user)):
        _admin(who)
        try:
            ip = str(ipaddress.ip_address(body.ip.strip()))
        except ValueError:
            raise HTTPException(status_code=400, detail="invalid IP address")
        name = body.name.strip().lower()
        if not _valid_host(name):
            raise HTTPException(status_code=400, detail="invalid hostname")
        entry = f"{ip} {name}"
        try:
            await _call(pi_client.add_host, entry)
        except Exception as e:
            _audit("record.add", who, {"entry": entry, "error": str(e)}, ok=False)
            raise HTTPException(status_code=502, detail=str(e))
        _audit("record.add", who, {"entry": entry})
        return {"ok": True, "entry": entry}

    @r.post("/records/delete")
    async def del_record(body: HostDelReq, who: str = Depends(current_user)):
        _admin(who)
        try:
            await _call(pi_client.delete_host, body.raw)
        except Exception as e:
            _audit("record.del", who, {"entry": body.raw, "error": str(e)}, ok=False)
            raise HTTPException(status_code=502, detail=str(e))
        _audit("record.del", who, {"entry": body.raw})
        return {"ok": True}

    @r.post("/cname")
    async def add_cname(body: CnameReq, who: str = Depends(current_user)):
        _admin(who)
        name = body.name.strip().lower(); target = body.target.strip().lower()
        if not _valid_host(name) or not _valid_host(target):
            raise HTTPException(status_code=400, detail="invalid name or target")
        entry = f"{name},{target}" + (f",{int(body.ttl)}" if body.ttl else "")
        try:
            await _call(pi_client.add_cname, entry)
        except Exception as e:
            _audit("cname.add", who, {"entry": entry, "error": str(e)}, ok=False)
            raise HTTPException(status_code=502, detail=str(e))
        _audit("cname.add", who, {"entry": entry})
        return {"ok": True, "entry": entry}

    @r.post("/cname/delete")
    async def del_cname(body: RawReq, who: str = Depends(current_user)):
        _admin(who)
        try:
            await _call(pi_client.delete_cname, body.raw)
        except Exception as e:
            _audit("cname.del", who, {"entry": body.raw, "error": str(e)}, ok=False)
            raise HTTPException(status_code=502, detail=str(e))
        _audit("cname.del", who, {"entry": body.raw})
        return {"ok": True}

    # ---------- allow / deny domains ----------
    @r.get("/domains")
    async def domains(_: str = Depends(current_user)):
        rows = await _call(pi_client.list_domains)
        out = []
        for d in rows:
            out.append({"domain": d.get("domain"), "type": d.get("type"),
                        "kind": d.get("kind"), "enabled": d.get("enabled", True),
                        "comment": d.get("comment")})
        return {"domains": out}

    @r.post("/domains")
    async def add_domain(body: DomainReq, who: str = Depends(current_user)):
        _admin(who)
        if body.type not in ("allow", "deny") or body.kind not in ("exact", "regex"):
            raise HTTPException(status_code=400, detail="type must be allow|deny, kind exact|regex")
        dom = body.domain.strip().lower()
        if body.kind == "exact" and not _valid_host(dom):
            raise HTTPException(status_code=400, detail="invalid domain")
        if not dom:
            raise HTTPException(status_code=400, detail="empty domain")
        try:
            await _call(pi_client.add_domain, dom, body.type, body.kind, body.comment)
        except Exception as e:
            _audit("domain.add", who, {"domain": dom, "error": str(e)}, ok=False)
            raise HTTPException(status_code=502, detail=str(e))
        _audit("domain.add", who, {"domain": dom, "type": body.type, "kind": body.kind})
        return {"ok": True}

    @r.post("/domains/delete")
    async def del_domain(body: DomainReq, who: str = Depends(current_user)):
        _admin(who)
        try:
            await _call(pi_client.delete_domain, body.domain.strip().lower(), body.type, body.kind)
        except Exception as e:
            _audit("domain.del", who, {"domain": body.domain, "error": str(e)}, ok=False)
            raise HTTPException(status_code=502, detail=str(e))
        _audit("domain.del", who, {"domain": body.domain})
        return {"ok": True}

    # ---------- blocklists (adlists) ----------
    @r.get("/lists")
    async def lists(_: str = Depends(current_user)):
        rows = await _call(pi_client.list_lists)
        out = [{"address": l.get("address"), "enabled": l.get("enabled", True),
                "comment": l.get("comment"), "type": l.get("type", "block"),
                "count": l.get("number")} for l in rows]
        return {"lists": out}

    @r.post("/lists")
    async def add_list(body: ListReq, who: str = Depends(current_user)):
        _admin(who)
        addr = body.address.strip()
        if not re.match(r"^https?://", addr):
            raise HTTPException(status_code=400, detail="address must be an http(s) URL")
        try:
            await _call(pi_client.add_list, addr, "block", body.comment)
        except Exception as e:
            _audit("list.add", who, {"address": addr, "error": str(e)}, ok=False)
            raise HTTPException(status_code=502, detail=str(e))
        _audit("list.add", who, {"address": addr})
        return {"ok": True}

    @r.post("/lists/delete")
    async def del_list(body: ListDelReq, who: str = Depends(current_user)):
        _admin(who)
        try:
            await _call(pi_client.delete_list, body.address.strip(), "block")
        except Exception as e:
            _audit("list.del", who, {"address": body.address, "error": str(e)}, ok=False)
            raise HTTPException(status_code=502, detail=str(e))
        _audit("list.del", who, {"address": body.address})
        return {"ok": True}

    @r.post("/gravity")
    async def gravity(who: str = Depends(current_user)):
        _admin(who)
        try:
            await _call(pi_client.run_gravity)
            _audit("gravity", who)
            return {"ok": True, "output": "gravity update complete"}
        except Exception as e:
            # gravity can outlast the client timeout; it keeps running server-side.
            _audit("gravity", who, {"note": str(e)})
            return {"ok": True, "queued": True, "output": "gravity update started"}

    # ---------- global blocking ----------
    @r.get("/blocking")
    async def get_blocking(_: str = Depends(current_user)):
        try:
            return await _call(pi_client.get_blocking)
        except Exception as e:
            raise HTTPException(status_code=502, detail=str(e))

    @r.post("/blocking")
    async def set_blocking(body: BlockingReq, who: str = Depends(current_user)):
        _admin(who)
        try:
            out = await _call(pi_client.set_blocking, body.enabled, body.timer)
        except Exception as e:
            _audit("blocking", who, {"enabled": body.enabled, "error": str(e)}, ok=False)
            raise HTTPException(status_code=502, detail=str(e))
        _audit("blocking", who, {"enabled": body.enabled, "timer": body.timer})
        return {"ok": True, **(out or {})}

    # ---------- IDS / IPS controls (Suricata, via the root action runner) ----------
    _spool = getattr(cfg, "action_spool", "/var/lib/pinga53/actions")

    async def _ids_action(action: str, who: str):
        _admin(who)
        res = await _call(submit_action, _spool, action, None, 20.0)
        if not res.get("ok") and not res.get("queued"):
            _audit(action, who, {"error": res.get("error")}, ok=False)
            raise HTTPException(status_code=502, detail=res.get("error") or "action failed")
        _audit(action, who)
        return {"ok": True, "output": res.get("output", res.get("error", "triggered"))}

    @r.post("/ids/reload")
    async def ids_reload(who: str = Depends(current_user)):
        return await _ids_action("ids-reload", who)

    @r.post("/ids/dataset")
    async def ids_dataset(who: str = Depends(current_user)):
        return await _ids_action("ids-dataset", who)

    @r.post("/ids/restart")
    async def ids_restart(who: str = Depends(current_user)):
        return await _ids_action("ids-restart", who)

    # ---- IDS review queue: promote (block) / dismiss (silence) -------------
    # Promote adds the domain to the resolver's LOCAL deny list (exact). It is a
    # deliberate, audited, admin-only decision: a Suricata observation is
    # spoofable, so it never auto-blocks and never enters ScamWall's consensus
    # zone. Dismiss silences a benign parent so it stops reappearing.
    @r.post("/ids/review/promote")
    async def ids_promote(body: IdsPromoteReq, who: str = Depends(current_user)):
        _admin(who)
        dom = body.domain.strip().lower().strip(".")
        if not _valid_host(dom):
            raise HTTPException(status_code=400, detail="invalid domain")
        try:
            await _call(pi_client.add_domain, dom, "deny", "exact",
                        "Pinga53 IDS: promoted from Suricata review queue")
        except Exception as e:
            _audit("ids.promote", who, {"domain": dom, "error": str(e)}, ok=False)
            raise HTTPException(status_code=502, detail=str(e))
        res = await _call(submit_action, _spool, "ids-resolve", dom, 20.0)
        _audit("ids.promote", who,
               {"domain": dom, "runner": res.get("output", res.get("error"))})
        return {"ok": True, "domain": dom, "blocked": True}

    @r.post("/ids/review/dismiss")
    async def ids_dismiss(body: IdsDismissReq, who: str = Depends(current_user)):
        _admin(who)
        parent = body.parent.strip().lower().strip(".")
        if not _valid_host(parent):
            raise HTTPException(status_code=400, detail="invalid parent domain")
        res = await _call(submit_action, _spool, "ids-dismiss", parent, 20.0)
        if not res.get("ok") and not res.get("queued"):
            _audit("ids.dismiss", who, {"parent": parent, "error": res.get("error")}, ok=False)
            raise HTTPException(status_code=502, detail=res.get("error") or "dismiss failed")
        _audit("ids.dismiss", who, {"parent": parent})
        return {"ok": True, "parent": parent}

    # ---- Full DNS table: forward (A/AAAA) + reverse (PTR) ----------------
    import subprocess as _sp

    def _rev(ip):
        try:
            out = _sp.run(["dig", "+short", "-x", ip, "@127.0.0.1"],
                          capture_output=True, text=True, timeout=4).stdout.strip()
            return out.splitlines()[0].rstrip(".") if out else ""
        except Exception:
            return ""

    def _dnstable():
        try:
            hosts = pi_client.list_hosts()
        except Exception:
            hosts = []
        rows = []
        for line in hosts:
            parts = str(line).split()
            if not parts:
                continue
            ip = parts[0]
            for name in parts[1:]:
                rows.append({"name": name, "ip": ip,
                             "type": "AAAA" if ":" in ip else "A",
                             "reverse": _rev(ip), "raw": line})
        return {"records": rows}

    @r.get("/dnstable")
    async def dnstable(_: str = Depends(current_user)):
        return await _call(_dnstable)

    # ---- ClamBot firewall: release a ban (admin) ------------------------
    class ClamUnbanReq(BaseModel):
        ip: str

    @r.post("/clambot/unban")
    async def clambot_unban(body: ClamUnbanReq, who: str = Depends(current_user)):
        _admin(who)
        try:
            ip = str(ipaddress.ip_address(body.ip.strip()))
        except ValueError:
            raise HTTPException(status_code=400, detail="invalid IP")
        res = await _call(submit_action, _spool, "clambot-unban", ip, 20.0)
        if not res.get("ok") and not res.get("queued"):
            _audit("clambot.unban", who, {"ip": ip, "error": res.get("error")}, ok=False)
            raise HTTPException(status_code=502, detail=res.get("error") or "unban failed")
        _audit("clambot.unban", who, {"ip": ip})
        return {"ok": True, "ip": ip}

    return r
