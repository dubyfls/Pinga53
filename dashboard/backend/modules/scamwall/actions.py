# SPDX-License-Identifier: AGPL-3.0-only
"""Dashboard-side action submitter.

The dashboard service runs with NoNewPrivileges, so it cannot sudo to the
privileged helper. Instead it drops a validated request file into a spool
directory it is allowed to write; a root-owned systemd path-unit
(pinga53-action-runner) notices the file, runs pinga53-helper, and writes a
result file we read back. No privilege is ever acquired by the web process.

Request : <spool>/<id>.req  {"action","host","ts"}   (written atomically)
Result  : <spool>/<id>.res  {"ok","output","error","code","done_at"}
"""
from __future__ import annotations
import json
import os
import time
import uuid

DEFAULT_SPOOL = "/var/lib/pinga53/actions"


def submit_action(spool: str, action: str, host: str | None = None,
                  timeout: float = 30.0, poll: float = 0.15) -> dict:
    spool = spool or DEFAULT_SPOOL
    os.makedirs(spool, exist_ok=True)
    rid = uuid.uuid4().hex
    req = os.path.join(spool, rid + ".req")
    res = os.path.join(spool, rid + ".res")
    tmp = req + ".tmp"
    payload = {"action": action, "host": host, "ts": time.time()}
    with open(tmp, "w") as f:
        json.dump(payload, f)
    os.replace(tmp, req)  # atomic appearance; the .path unit globs *.req

    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(res):
            try:
                with open(res) as f:
                    out = json.load(f)
            except Exception:
                time.sleep(poll); continue
            try:
                os.unlink(res)
            except OSError:
                pass
            return out
        time.sleep(poll)
    return {"ok": False, "pending": True,
            "error": "action queued but not confirmed within timeout; "
                     "check status — it may still have applied"}
