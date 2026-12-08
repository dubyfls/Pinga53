// SPDX-License-Identifier: AGPL-3.0-only
// Threats — the threat-intelligence picture: ScamWall posture, feed freshness,
// the RPZ threat zones enforced, and what's actually being blocked.
import { useEffect, useState } from "react";
import { api } from "../security/api";
import { Radar, ShieldAlert, Rss } from "lucide-react";

type SW = { mode: string; stop_automatic: boolean; hosts: { count: number }; hits_today: { total: number } };
type Health = { sources: { source_id: string; written_at: string; record_count: number; cadence_hours: number; last_success?: string | null }[] };
type Zone = { name: string; records: number; serial: string; updated: number };
type Metrics = { topDomains: { name: string; hits: number; blocked: boolean }[] };
const fmt = (n?: number) => (n ?? 0).toLocaleString();

function feedState(w: string, cad: number) {
  const ageH = (Date.now() - new Date(w).getTime()) / 3.6e6;
  const c = cad > 0 ? cad : 1;
  return { cls: ageH <= c * 1.5 ? "green" : ageH <= c * 3 ? "warn" : "red", ageH } as const;
}
const ageL = (h: number) => h < 1 ? `${Math.round(h * 60)}m` : h < 48 ? `${h.toFixed(1)}h` : `${Math.round(h / 24)}d`;

export default function Threats() {
  const [sw, setSw] = useState<SW | null>(null);
  const [hz, setHz] = useState<Health | null>(null);
  const [zones, setZones] = useState<Zone[]>([]);
  const [m, setM] = useState<Metrics | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    const load = () => Promise.all([
      api<SW>("/api/scamwall/overview"), api<Health>("/api/scamwall/health"),
      api<{ zones: Zone[] }>("/api/dns/zones"), api<Metrics>("/api/pihole/metrics"),
    ]).then(([a, b, c, d]) => { setSw(a); setHz(b); setZones(c.zones); setM(d); setErr(""); }).catch(e => setErr(String(e?.message || e)));
    load(); const t = setInterval(load, 15000); return () => clearInterval(t);
  }, []);

  const feedTotal = (hz?.sources ?? []).reduce((a, s) => a + s.record_count, 0);
  const threatZones = zones.filter(z => /scamwall|urlhaus|nrd|phish|malware/i.test(z.name));
  const blockedDomains = (m?.topDomains ?? []).filter(d => d.blocked);

  return (
    <div className="ov">
      {err && <div className="panel ov-warn">{err}</div>}
      <div className="grid cols-4 ov-stats">
        <div className="stat"><span className="accent-bar" style={{ background: sw?.mode === "enforce" ? "var(--accent)" : "var(--warn)" }} />
          <div className="stat-label">ScamWall mode</div><div className="stat-val" style={{ fontSize: 18 }}>{sw?.mode?.toUpperCase() ?? "—"}</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--danger)" }} /><div className="stat-label">Standing hosts</div><div className="stat-val">{fmt(sw?.hosts?.count)}</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--info)" }} /><div className="stat-label">Feed intel records</div><div className="stat-val">{fmt(feedTotal)}</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--cyan)" }} /><div className="stat-label">Hits today</div><div className="stat-val">{fmt(sw?.hits_today?.total)}</div></div>
      </div>

      <div className="grid ov-row4">
        <div className="panel">
          <div className="panel-title"><span className="ic"><Rss size={13} /></span> Threat feeds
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
                  <span className={"ov-feed-age " + st.cls}>{ageL(st.ageH)}</span>
                </div>
              );
            })}
          </div>
        </div>
        <div className="panel">
          <div className="panel-title"><span className="ic"><Radar size={13} /></span> Enforced threat zones (RPZ)</div>
          <table className="ov-tbl">
            <tbody>
              {threatZones.map((z, i) => (
                <tr key={i}><td className="ov-name mono">{z.name}</td><td className="ov-num">{fmt(z.records)}</td><td className="ov-num dim">serial {z.serial}</td></tr>
              ))}
              {!threatZones.length && <tr><td className="ov-empty">No threat zones.</td></tr>}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel">
        <div className="panel-title"><span className="ic"><ShieldAlert size={13} /></span> Blocked domains · recent</div>
        {blockedDomains.length ? (
          <table className="ov-tbl"><tbody>
            {blockedDomains.map((d, i) => <tr key={i}><td className="ov-name wide" title={d.name}>{d.name}</td><td className="ov-num">{fmt(d.hits)}</td><td><span className="tag red">blocked</span></td></tr>)}
          </tbody></table>
        ) : <div className="ov-empty">No blocked domains in the recent window — clean traffic, or ScamWall is in shadow mode (logging without NXDOMAIN).</div>}
      </div>
    </div>
  );
}
