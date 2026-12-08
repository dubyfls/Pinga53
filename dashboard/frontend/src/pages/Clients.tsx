// SPDX-License-Identifier: AGPL-3.0-only
// Clients — per-client DNS activity over the last 24h, from pihole-FTL.db.
import { useEffect, useState } from "react";
import { api } from "../security/api";
import { Users } from "lucide-react";

type C = { ip: string; name: string; queries: number; blocked: number; last: number };
const fmt = (n: number) => (n ?? 0).toLocaleString();
const ago = (t: number) => { const s = (Date.now() - t) / 1000; return s < 60 ? `${s | 0}s` : s < 3600 ? `${s / 60 | 0}m` : `${s / 3600 | 0}h`; };

export default function Clients() {
  const [cl, setCl] = useState<C[]>([]);
  const [err, setErr] = useState("");
  useEffect(() => {
    const load = () => api<{ clients: C[] }>("/api/dns/clients").then(d => { setCl(d.clients); setErr(""); }).catch(e => setErr(String(e?.message || e)));
    load(); const t = setInterval(load, 15000); return () => clearInterval(t);
  }, []);
  const max = Math.max(1, ...cl.map(c => c.queries));
  const totalQ = cl.reduce((a, c) => a + c.queries, 0);
  const totalB = cl.reduce((a, c) => a + c.blocked, 0);

  return (
    <div className="ov">
      {err && <div className="panel ov-warn">{err}</div>}
      <div className="grid cols-3 ov-stats">
        <div className="stat"><span className="accent-bar" style={{ background: "var(--info)" }} /><div className="stat-label">Active clients · 24h</div><div className="stat-val">{fmt(cl.length)}</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--accent)" }} /><div className="stat-label">Total queries</div><div className="stat-val">{fmt(totalQ)}</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--danger)" }} /><div className="stat-label">Total blocked</div><div className="stat-val">{fmt(totalB)}</div></div>
      </div>
      <div className="panel">
        <div className="panel-title"><span className="ic"><Users size={13} /></span> Clients · last 24h</div>
        <table className="ov-tbl">
          <thead><tr><th>Client</th><th className="ov-num">Queries</th><th className="ov-num">Blocked</th><th className="ov-barcell"></th><th className="ov-num">Last</th></tr></thead>
          <tbody>
            {cl.map((c, i) => (
              <tr key={i}>
                <td className="ov-name wide" title={c.ip}>{c.name}{c.name !== c.ip && <span className="dim mono"> · {c.ip}</span>}</td>
                <td className="ov-num">{fmt(c.queries)}</td>
                <td className="ov-num" style={{ color: c.blocked ? "var(--danger)" : "var(--text-mute)" }}>{fmt(c.blocked)}</td>
                <td className="ov-barcell"><i style={{ width: `${(c.queries / max) * 100}%`, background: "var(--info)" }} /></td>
                <td className="ov-num dim">{ago(c.last)}</td>
              </tr>
            ))}
            {!cl.length && <tr><td colSpan={5} className="ov-empty">No client activity.</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}
