// SPDX-License-Identifier: AGPL-3.0-only
// DNS Intelligence — resolver analytics from pihole-FTL: answer composition,
// query-type mix, cache efficiency, latency, and the busiest domains.
import { useEffect, useState } from "react";
import { api } from "../security/api";
import { Globe, Gauge, Layers, PieChart } from "lucide-react";

type Pt = { t: number; v: number };
type Metrics = {
  queries: number; blocked: number; blockedPct: number; clients: number;
  cacheHitPct: number; avgLatencyMs: number; upstreamLatencyMs: number;
  qps: Pt[]; upstreamMs: Pt[];
  topDomains: { name: string; hits: number; blocked: boolean }[];
  queryTypes: { type: string; count: number }[];
};
const fmt = (n?: number) => (n ?? 0).toLocaleString();
const fmt1 = (n?: number) => (n ?? 0).toLocaleString(undefined, { minimumFractionDigits: 1, maximumFractionDigits: 1 });

export default function DnsIntel() {
  const [m, setM] = useState<Metrics | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    const load = () => api<Metrics>("/api/pihole/metrics").then(d => { setM(d); setErr(""); }).catch(e => setErr(String(e?.message || e)));
    load(); const t = setInterval(load, 15000); return () => clearInterval(t);
  }, []);
  if (!m && !err) return <div className="ov-empty" style={{ margin: 24 }}>Loading resolver analytics…</div>;

  const types = (m?.queryTypes ?? []).slice(0, 8);
  const maxT = Math.max(1, ...types.map(t => t.count));
  const maxD = Math.max(1, ...(m?.topDomains ?? []).map(d => d.hits));
  const fwd = Math.max(0, 100 - (m?.cacheHitPct ?? 0)); // approx answered-upstream share

  return (
    <div className="ov">
      {err && <div className="panel ov-warn">{err}</div>}
      <div className="grid cols-4 ov-stats">
        <div className="stat"><span className="accent-bar" style={{ background: "var(--accent)" }} /><div className="stat-label">Queries · 24h</div><div className="stat-val">{fmt(m?.queries)}</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--cyan)" }} /><div className="stat-label">Cache hit</div><div className="stat-val">{fmt1(m?.cacheHitPct)}<span className="ov-unit">%</span></div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--purple)" }} /><div className="stat-label">Avg latency</div><div className="stat-val">{fmt1(m?.avgLatencyMs)}<span className="ov-unit">ms</span></div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--info)" }} /><div className="stat-label">Upstream latency</div><div className="stat-val">{fmt1(m?.upstreamLatencyMs)}<span className="ov-unit">ms</span></div></div>
      </div>

      <div className="grid ov-row4">
        <div className="panel">
          <div className="panel-title"><span className="ic"><PieChart size={13} /></span> Query types · 24h</div>
          <table className="ov-tbl">
            <tbody>
              {types.map((t, i) => (
                <tr key={i}><td className="ov-name mono">{t.type}</td><td className="ov-num">{fmt(t.count)}</td>
                  <td className="ov-barcell"><i style={{ width: `${(t.count / maxT) * 100}%`, background: "var(--cyan)" }} /></td></tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="panel">
          <div className="panel-title"><span className="ic"><Layers size={13} /></span> Answer composition · 24h</div>
          <div className="di-comp">
            <div className="di-row"><span>Cache hits</span><b>{fmt1(m?.cacheHitPct)}%</b></div>
            <div className="di-bar"><i style={{ width: `${m?.cacheHitPct ?? 0}%`, background: "var(--cyan)" }} /></div>
            <div className="di-row"><span>Answered upstream (approx)</span><b>{fmt1(fwd)}%</b></div>
            <div className="di-bar"><i style={{ width: `${fwd}%`, background: "var(--info)" }} /></div>
            <div className="di-row"><span>Blocked</span><b>{fmt1(m?.blockedPct)}%</b></div>
            <div className="di-bar"><i style={{ width: `${m?.blockedPct ?? 0}%`, background: "var(--danger)" }} /></div>
            <div className="di-note"><Gauge size={12} /> {fmt(m?.clients)} active clients · {fmt(m?.blocked)} blocked of {fmt(m?.queries)} queries</div>
          </div>
        </div>
      </div>

      <div className="panel">
        <div className="panel-title"><span className="ic"><Globe size={13} /></span> Busiest domains · 1h</div>
        <table className="ov-tbl">
          <tbody>
            {(m?.topDomains ?? []).map((d, i) => (
              <tr key={i}>
                <td className="ov-name wide" title={d.name}>{d.name}</td>
                <td className="ov-num">{fmt(d.hits)}</td>
                <td className="ov-barcell"><i style={{ width: `${(d.hits / maxD) * 100}%`, background: d.blocked ? "var(--danger)" : "var(--accent-dim)" }} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
