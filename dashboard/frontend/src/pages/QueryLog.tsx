// SPDX-License-Identifier: AGPL-3.0-only
// Query Log — the most recent DNS queries straight from pihole-FTL.db.
import { useEffect, useRef, useState } from "react";
import { api } from "../security/api";
import { ListTree, Pause, Play } from "lucide-react";

type Row = { t: number; type: string; status: string; domain: string; client: string; reply_ms: number; dnssec: number };

const cls: Record<string, string> = { blocked: "red", cached: "info", forwarded: "green", other: "warn" };
const hhmmss = (t: number) => new Date(t).toISOString().slice(11, 19);

export default function QueryLog() {
  const [rows, setRows] = useState<Row[]>([]);
  const [err, setErr] = useState("");
  const [live, setLive] = useState(true);
  const [filter, setFilter] = useState("");
  const liveRef = useRef(live); liveRef.current = live;

  async function load() {
    try { const d = await api<{ rows: Row[] }>("/api/dns/querylog?limit=200"); setRows(d.rows); setErr(""); }
    catch (e: any) { setErr(String(e?.message || e)); }
  }
  useEffect(() => {
    load();
    const t = setInterval(() => { if (liveRef.current) load(); }, 4000);
    return () => clearInterval(t);
  }, []);

  const f = filter.trim().toLowerCase();
  const shown = f ? rows.filter(r => r.domain.toLowerCase().includes(f) || r.client.includes(f) || r.status.includes(f) || r.type.toLowerCase() === f) : rows;
  const counts = rows.reduce((a, r) => { a[r.status] = (a[r.status] || 0) + 1; return a; }, {} as Record<string, number>);

  return (
    <div className="ov">
      {err && <div className="panel ov-warn">{err}</div>}
      <div className="panel">
        <div className="panel-title"><span className="ic"><ListTree size={13} /></span> Query Log · live from resolver
          <div style={{ marginLeft: "auto", display: "flex", gap: 8, alignItems: "center" }}>
            {["forwarded", "cached", "blocked"].map(k => <span key={k} className={"tag " + cls[k]}>{k} {counts[k] || 0}</span>)}
            <button className="link-btn" onClick={() => setLive(v => !v)} title={live ? "Pause" : "Resume"}>
              {live ? <Pause size={13} /> : <Play size={13} />}
            </button>
          </div>
        </div>
        <input className="ql-filter" placeholder="filter domain / client / status / type…" value={filter} onChange={e => setFilter(e.target.value)} />
        <table className="ov-tbl ql">
          <thead><tr><th>Time</th><th>Type</th><th>Status</th><th>Domain</th><th>Client</th><th className="ov-num">Reply</th></tr></thead>
          <tbody>
            {shown.map((r, i) => (
              <tr key={i}>
                <td className="mono dim">{hhmmss(r.t)}</td>
                <td className="mono">{r.type}</td>
                <td><span className={"tag " + (cls[r.status] || "warn")}>{r.status}</span></td>
                <td className="ov-name wide" title={r.domain}>{r.domain}{r.dnssec ? <span className="ql-dnssec" title="DNSSEC validated">✓</span> : null}</td>
                <td className="mono dim">{r.client}</td>
                <td className="ov-num">{r.reply_ms ? r.reply_ms.toFixed(1) + "ms" : "—"}</td>
              </tr>
            ))}
            {!shown.length && <tr><td colSpan={6} className="ov-empty">No matching queries.</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}
