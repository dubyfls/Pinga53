// SPDX-License-Identifier: AGPL-3.0-only
// Overview — the Pinga53 operations console. Everything here is read live from
// pihole-FTL.db (via /api/pihole/metrics) and the ScamWall state files
// (/api/scamwall/overview + /health). No value on this page is synthesized.
//
// Layout: headline stat row -> 24h query-volume chart + latency -> top
// domains / clients / query-type mix -> ScamWall status + feed-health rail.
import { useEffect, useRef, useState } from "react";
import { api } from "../security/api";
import {
  Activity, Shield, ExternalLink, ArrowUpRight, ArrowDownRight, Minus,
  Globe, Server, PieChart, Radio, TriangleAlert,
} from "lucide-react";

type Pt = { t: number; v: number };
type Metrics = {
  admin_url: string; connected: boolean; ftl_available: boolean; status: string;
  queries: number; blocked: number; blockedPct: number; clients: number;
  cacheHitPct: number; avgLatencyMs: number; upstreamLatencyMs: number;
  qps: Pt[]; blockedRate: Pt[]; upstreamMs: Pt[];
  topDomains: { name: string; hits: number; blocked: boolean }[];
  topClients: { ip: string; name: string; q: number; risk: number }[];
  queryTypes: { type: string; count: number }[];
  deltas: { queries: number; blocked: number; blockedPct: number; clients: number };
  ftl_error?: string;
};
type ScamWall = {
  mode: string; stop_automatic: boolean;
  hosts: { count: number };
  hits_today: { total: number; generated_at?: string };
  last_decision: { available: boolean; generated_at?: string | null; added?: number; removed?: number; total?: number };
  last_install: { available: boolean; last?: string; tail?: string[] };
};
type Health = { sources: { source_id: string; written_at: string; record_count: number; cadence_hours: number; last_success?: string | null }[] };

const fmt = (n?: number) => (n ?? 0).toLocaleString();
const fmt1 = (n?: number) => (n ?? 0).toLocaleString(undefined, { minimumFractionDigits: 1, maximumFractionDigits: 1 });

/** Delta chip: coloured by sign, tabular, with a direction glyph. */
function Delta({ v, invert }: { v: number; invert?: boolean }) {
  const up = v > 0, flat = Math.abs(v) < 0.05;
  // For "blocked" an increase is not inherently good/bad, so we keep it neutral
  // colour-wise unless `invert` is set (more blocks = attention, amber).
  const good = invert ? !up : up;
  const color = flat ? "var(--text-mute)" : good ? "var(--accent)" : "var(--danger)";
  const Icon = flat ? Minus : up ? ArrowUpRight : ArrowDownRight;
  return (
    <div className="stat-delta" style={{ color }}>
      <Icon size={12} /> {flat ? "0.0" : fmt1(Math.abs(v))}% <span style={{ color: "var(--text-mute)" }}>vs 1h</span>
    </div>
  );
}

/** Tiny inline sparkline for stat tiles. */
function Spark({ data, w = 64, h = 22, color = "var(--accent-dim)" }: { data: Pt[]; w?: number; h?: number; color?: string }) {
  if (!data.length) return null;
  const vs = data.map(d => d.v);
  const max = Math.max(1, ...vs);
  const step = w / Math.max(1, data.length - 1);
  const pts = vs.map((v, i) => `${(i * step).toFixed(1)},${(h - (v / max) * (h - 2) - 1).toFixed(1)}`).join(" ");
  return (
    <svg className="spark" width={w} height={h} viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" aria-hidden="true">
      <polyline points={pts} fill="none" stroke={color} strokeWidth="1.25" strokeLinejoin="round" />
    </svg>
  );
}

/** 24h query-volume area chart with a blocked overlay. Pure SVG, no library. */
function VolumeChart({ qps, blocked, h = 150 }: { qps: Pt[]; blocked: Pt[]; h?: number }) {
  const W = 1000; // viewBox width; scales to container
  if (!qps.length) return <div className="ov-empty">No query data in the last 24h.</div>;
  const max = Math.max(1, ...qps.map(d => d.v));
  const n = qps.length;
  const x = (i: number) => (i / (n - 1)) * W;
  const y = (v: number) => h - (v / max) * (h - 6) - 2;
  const line = qps.map((d, i) => `${x(i).toFixed(1)},${y(d.v).toFixed(1)}`).join(" ");
  const area = `0,${h} ${line} ${W},${h}`;
  const bline = blocked.map((d, i) => `${x(i).toFixed(1)},${y(d.v).toFixed(1)}`).join(" ");
  // gridlines at 25/50/75/100%
  const grid = [0.25, 0.5, 0.75, 1].map(f => h - f * (h - 6) - 2);
  return (
    <div>
      <svg className="ov-chart" viewBox={`0 0 ${W} ${h}`} preserveAspectRatio="none" role="img" aria-label="Query volume over the last 24 hours">
        <defs>
          <linearGradient id="qfill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.22" />
            <stop offset="100%" stopColor="var(--accent)" stopOpacity="0" />
          </linearGradient>
        </defs>
        {grid.map((gy, i) => <line key={i} x1="0" y1={gy} x2={W} y2={gy} stroke="var(--border)" strokeWidth="1" vectorEffect="non-scaling-stroke" />)}
        <polygon points={area} fill="url(#qfill)" />
        <polyline points={line} fill="none" stroke="var(--accent)" strokeWidth="1.5" vectorEffect="non-scaling-stroke" strokeLinejoin="round" />
        <polyline points={bline} fill="none" stroke="var(--danger)" strokeWidth="1.25" vectorEffect="non-scaling-stroke" strokeLinejoin="round" opacity="0.9" />
      </svg>
      <div className="ov-axis">
        <span>−24h</span><span>−18h</span><span>−12h</span><span>−6h</span><span>now</span>
      </div>
      <div className="ov-legend">
        <span><i style={{ background: "var(--accent)" }} /> Queries · peak {fmt(max)}/30m</span>
        <span><i style={{ background: "var(--danger)" }} /> Blocked</span>
      </div>
    </div>
  );
}

/** Feed freshness classification vs each source's own cadence. */
function feedState(writtenAt: string, cadenceH: number): { cls: "green" | "warn" | "red"; ageH: number } {
  const ageH = (Date.now() - new Date(writtenAt).getTime()) / 3.6e6;
  const cad = cadenceH > 0 ? cadenceH : 1;
  if (ageH <= cad * 1.5) return { cls: "green", ageH };
  if (ageH <= cad * 3) return { cls: "warn", ageH };
  return { cls: "red", ageH };
}
const ageLabel = (h: number) => h < 1 ? `${Math.round(h * 60)}m` : h < 48 ? `${h.toFixed(1)}h` : `${Math.round(h / 24)}d`;

export default function Overview() {
  const [m, setM] = useState<Metrics | null>(null);
  const [sw, setSw] = useState<ScamWall | null>(null);
  const [hz, setHz] = useState<Health | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const first = useRef(true);

  async function load() {
    try {
      const [pm, ps, ph] = await Promise.all([
        api<Metrics>("/api/pihole/metrics"),
        api<ScamWall>("/api/scamwall/overview"),
        api<Health>("/api/scamwall/health"),
      ]);
      setM(pm); setSw(ps); setHz(ph); setErr(null); first.current = false;
    } catch (e: any) { setErr(String(e?.message || e)); }
  }
  useEffect(() => { load(); const t = setInterval(load, 15000); return () => clearInterval(t); }, []);

  if (!m && !err) return <div className="ov-empty" style={{ margin: 24 }}>Loading live metrics…</div>;

  const dq = m?.deltas?.queries ?? 0, db = m?.deltas?.blocked ?? 0, dc = m?.deltas?.clients ?? 0;
  const maxType = Math.max(1, ...(m?.queryTypes ?? []).map(t => t.count));
  const maxDom = Math.max(1, ...(m?.topDomains ?? []).map(d => d.hits));
  const maxCli = Math.max(1, ...(m?.topClients ?? []).map(c => c.q));

  return (
    <div className="ov">
      {err && <div className="panel ov-warn"><TriangleAlert size={14} /> {err}</div>}

      {/* headline stat row */}
      <div className="grid cols-6 ov-stats">
        <div className="stat">
          <span className="accent-bar" style={{ background: "var(--accent)" }} />
          <div className="stat-label">Queries · 24h</div>
          <div className="stat-val">{fmt(m?.queries)}</div>
          <Delta v={dq} />
          <Spark data={m?.qps ?? []} color="var(--accent-dim)" />
        </div>
        <div className="stat">
          <span className="accent-bar" style={{ background: "var(--danger)" }} />
          <div className="stat-label">Blocked · 24h</div>
          <div className="stat-val">{fmt(m?.blocked)}</div>
          <Delta v={db} invert />
          <Spark data={m?.blockedRate ?? []} color="var(--danger)" />
        </div>
        <div className="stat">
          <span className="accent-bar" style={{ background: "var(--warn)" }} />
          <div className="stat-label">Block rate</div>
          <div className="stat-val">{fmt1(m?.blockedPct)}<span className="ov-unit">%</span></div>
          <div className="stat-delta" style={{ color: "var(--text-mute)" }}>of all queries</div>
        </div>
        <div className="stat">
          <span className="accent-bar" style={{ background: "var(--info)" }} />
          <div className="stat-label">Clients · 24h</div>
          <div className="stat-val">{fmt(m?.clients)}</div>
          <Delta v={dc} />
        </div>
        <div className="stat">
          <span className="accent-bar" style={{ background: "var(--cyan)" }} />
          <div className="stat-label">Cache hit</div>
          <div className="stat-val">{fmt1(m?.cacheHitPct)}<span className="ov-unit">%</span></div>
          <div className="stat-delta" style={{ color: "var(--text-mute)" }}>served from cache</div>
        </div>
        <div className="stat">
          <span className="accent-bar" style={{ background: "var(--purple)" }} />
          <div className="stat-label">Avg latency</div>
          <div className="stat-val">{fmt1(m?.avgLatencyMs)}<span className="ov-unit">ms</span></div>
          <div className="stat-delta" style={{ color: "var(--text-mute)" }}>upstream {fmt1(m?.upstreamLatencyMs)}ms</div>
        </div>
      </div>

      {/* volume chart + latency */}
      <div className="grid ov-row2">
        <div className="panel">
          <div className="panel-title"><span className="ic"><Activity size={13} /></span> Query volume · 24h
            <span className={"tag " + (m?.status === "ok" ? "green" : "red")} style={{ marginLeft: "auto" }}>
              {m?.ftl_available ? "RESOLVER LIVE" : "RESOLVER OFFLINE"}
            </span>
          </div>
          <VolumeChart qps={m?.qps ?? []} blocked={m?.blockedRate ?? []} />
        </div>
        <div className="panel">
          <div className="panel-title"><span className="ic"><Server size={13} /></span> Resolver</div>
          <div className="ov-kv"><span>Status</span><b style={{ color: m?.status === "ok" ? "var(--accent)" : "var(--danger)" }}>{m?.status?.toUpperCase() ?? "—"}</b></div>
          <div className="ov-kv"><span>Engine API</span><b style={{ color: m?.connected ? "var(--accent)" : "var(--warn)" }}>{m?.connected ? "REACHABLE" : "NO API"}</b></div>
          <div className="ov-kv"><span>Avg latency</span><b>{fmt1(m?.avgLatencyMs)} ms</b></div>
          <div className="ov-kv"><span>Upstream</span><b>{fmt1(m?.upstreamLatencyMs)} ms</b></div>
          <div className="ov-kv"><span>Cache hit</span><b>{fmt1(m?.cacheHitPct)} %</b></div>
          <Spark data={m?.upstreamMs ?? []} w={240} h={34} color="var(--purple)" />
          <a className="btn ov-admin" href={m?.admin_url ?? "/admin"} target="_blank" rel="noopener noreferrer">
            Open resolver admin <ExternalLink size={12} style={{ marginLeft: 6 }} />
          </a>
        </div>
      </div>

      {/* top domains / clients / query types */}
      <div className="grid cols-3 ov-row3">
        <div className="panel">
          <div className="panel-title"><span className="ic"><Globe size={13} /></span> Top domains · 1h</div>
          <table className="ov-tbl">
            <tbody>
              {(m?.topDomains ?? []).map((d, i) => (
                <tr key={i}>
                  <td className="ov-name" title={d.name}>{d.name}</td>
                  <td className="ov-num">{fmt(d.hits)}</td>
                  <td className="ov-barcell"><i style={{ width: `${(d.hits / maxDom) * 100}%`, background: d.blocked ? "var(--danger)" : "var(--accent-dim)" }} /></td>
                </tr>
              ))}
              {!(m?.topDomains ?? []).length && <tr><td className="ov-empty">No recent domains.</td></tr>}
            </tbody>
          </table>
        </div>
        <div className="panel">
          <div className="panel-title"><span className="ic"><Server size={13} /></span> Top clients · 1h</div>
          <table className="ov-tbl">
            <tbody>
              {(m?.topClients ?? []).map((c, i) => (
                <tr key={i}>
                  <td className="ov-name" title={c.ip}>{c.name}</td>
                  <td className="ov-num">{fmt(c.q)}</td>
                  <td className="ov-barcell"><i style={{ width: `${(c.q / maxCli) * 100}%`, background: "var(--info)" }} /></td>
                </tr>
              ))}
              {!(m?.topClients ?? []).length && <tr><td className="ov-empty">No recent clients.</td></tr>}
            </tbody>
          </table>
        </div>
        <div className="panel">
          <div className="panel-title"><span className="ic"><PieChart size={13} /></span> Query types · 24h</div>
          <table className="ov-tbl">
            <tbody>
              {(m?.queryTypes ?? []).slice(0, 7).map((t, i) => (
                <tr key={i}>
                  <td className="ov-name">{t.type}</td>
                  <td className="ov-num">{fmt(t.count)}</td>
                  <td className="ov-barcell"><i style={{ width: `${(t.count / maxType) * 100}%`, background: "var(--cyan)" }} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* ScamWall status + feed health rail */}
      <div className="grid ov-row4">
        <div className="panel">
          <div className="panel-title"><span className="ic"><Shield size={13} /></span> ScamWall
            <span className={"tag " + (sw?.mode === "enforce" ? "green" : "warn")} style={{ marginLeft: "auto" }}>{sw?.mode?.toUpperCase() ?? "—"}</span>
          </div>
          <div className="ov-sw">
            <div><div className="ov-k">Automatic blocking</div><div className="ov-v" style={{ color: sw?.stop_automatic ? "var(--danger)" : "var(--accent)" }}>{sw?.stop_automatic ? "STOPPED" : "ON"}</div></div>
            <div><div className="ov-k">Standing hosts</div><div className="ov-v">{fmt(sw?.hosts?.count)}</div></div>
            <div><div className="ov-k">Hits today</div><div className="ov-v">{fmt(sw?.hits_today?.total)}</div></div>
            <div><div className="ov-k">Last decision</div><div className="ov-v" style={{ fontSize: 12 }}>
              {sw?.last_decision?.available ? `+${fmt(sw.last_decision.added)} / −${fmt(sw.last_decision.removed)}` : "none yet"}</div></div>
          </div>
          {sw?.last_install?.last && <div className="ov-install" title={sw.last_install.last}>{sw.last_install.last}</div>}
        </div>
        <div className="panel">
          <div className="panel-title"><span className="ic"><Radio size={13} /></span> Threat feeds
            <span className="tag info" style={{ marginLeft: "auto" }}>{(hz?.sources ?? []).length} sources</span>
          </div>
          <div className="ov-feeds">
            {(hz?.sources ?? []).map((s, i) => {
              const st = feedState(s.last_success || s.written_at, s.cadence_hours);
              return (
                <div className="ov-feed" key={i}>
                  <span className={"dot " + st.cls} />
                  <span className="ov-feed-name" title={s.source_id}>{s.source_id}</span>
                  <span className="ov-feed-cnt">{fmt(s.record_count)}</span>
                  <span className={"ov-feed-age " + st.cls}>{ageLabel(st.ageH)}</span>
                </div>
              );
            })}
            {!(hz?.sources ?? []).length && <div className="ov-empty">No feed data.</div>}
          </div>
        </div>
      </div>
    </div>
  );
}
