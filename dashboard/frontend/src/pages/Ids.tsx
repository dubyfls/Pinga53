// SPDX-License-Identifier: AGPL-3.0-only
// IDS / IPS — live Suricata alerts from eve.json: severity mix, categories,
// and the recent-alert stream (src -> dest, signature, category).
import { useEffect, useState } from "react";
import { api } from "../security/api";
import { Radar, TriangleAlert, CircleSlash, RefreshCw, Database, RotateCw, Check } from "lucide-react";

type Alert = {
  t: string; src_ip: string; src_port?: number; dest_ip: string; dest_port?: number;
  proto: string; signature: string; category: string; severity: number; sid: number; action?: string;
};
type IDS = {
  available: boolean; mode: string; engine_state: string; updated?: number;
  alerts: Alert[]; counts: { total: number; by_severity: Record<string, number>; by_category: Record<string, number> };
  error?: string;
};
const fmt = (n: number) => (n ?? 0).toLocaleString();
const hhmmss = (t?: string) => t ? new Date(t).toISOString().slice(11, 19) : "—";
// Suricata: 1 = high, 2 = medium, 3+ = low
const sevCls = (s: number) => s <= 1 ? "red" : s === 2 ? "warn" : "info";
const sevName = (s: number) => s <= 1 ? "HIGH" : s === 2 ? "MED" : "LOW";

export default function Ids() {
  const [d, setD] = useState<IDS | null>(null);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState("");
  useEffect(() => {
    const load = () => api<IDS>("/api/net/ids").then(x => { setD(x); setErr(""); }).catch(e => setErr(String(e?.message || e)));
    load(); const t = setInterval(load, 10000); return () => clearInterval(t);
  }, []);

  async function ctl(path: string, label: string) {
    setBusy(path); setErr(""); setMsg("");
    try { const r = await api<{ output?: string }>("/api/manage/ids/" + path, { method: "POST", body: "{}" }); setMsg(r.output || (label + " triggered")); }
    catch (e: any) { setErr(String(e?.message || e)); } finally { setBusy(""); }
  }

  if (!d && !err) return <div className="ov-empty" style={{ margin: 24 }}>Loading IDS…</div>;

  if (d && !d.available) {
    return (
      <div className="nc">
        <div className="panel nc-card">
          <div className="nc-icon"><CircleSlash size={34} color="var(--text-mute)" /></div>
          <div className="nc-title">IDS / IPS</div>
          <div className="nc-state off"><CircleSlash size={13} /> engine <b>suricata</b>: {d.engine_state}</div>
          <p className="nc-blurb">Suricata is installed but not currently running. Start it to see live intrusion alerts here.</p>
          {d.error && <div className="nc-foot">{d.error}</div>}
        </div>
      </div>
    );
  }

  const high = Number(d?.counts.by_severity["1"] || 0);
  const med = Number(d?.counts.by_severity["2"] || 0);
  const cats = Object.entries(d?.counts.by_category || {}).sort((a, b) => b[1] - a[1]).slice(0, 8);
  const maxCat = Math.max(1, ...cats.map(c => c[1]));

  return (
    <div className="ov">
      {err && <div className="panel ov-warn">{err}</div>}
      <div className="grid cols-4 ov-stats">
        <div className="stat"><span className="accent-bar" style={{ background: "var(--accent)" }} />
          <div className="stat-label">Engine</div><div className="stat-val" style={{ fontSize: 18 }}>Suricata</div>
          <div className="stat-delta" style={{ color: "var(--accent)" }}>{d?.engine_state} · {d?.mode} mode</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--info)" }} /><div className="stat-label">Alerts (window)</div><div className="stat-val">{fmt(d?.counts.total || 0)}</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--danger)" }} /><div className="stat-label">High severity</div><div className="stat-val">{fmt(high)}</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--warn)" }} /><div className="stat-label">Medium severity</div><div className="stat-val">{fmt(med)}</div></div>
      </div>

      <div className="panel ids-ctl">
        <div className="panel-title"><span className="ic"><Radar size={13} /></span> Engine controls
          {msg && <span className="ids-msg"><Check size={12} /> {msg}</span>}
        </div>
        <div className="ids-ctl-row">
          <button className="mg-btn ghost" disabled={!!busy} onClick={() => ctl("dataset", "ScamWall dataset rebuild")}>
            <Database size={13} /> Rebuild ScamWall dataset
          </button>
          <button className="mg-btn ghost" disabled={!!busy} onClick={() => ctl("reload", "Rule reload")}>
            <RefreshCw size={13} /> Reload rules
          </button>
          <button className="mg-btn ghost" disabled={!!busy} onClick={() => ctl("restart", "Engine restart")}>
            <RotateCw size={13} /> Restart engine
          </button>
          <span className="ids-ctl-note">Rebuilds run in the background (~minutes on modest hardware); the engine keeps inspecting throughout.</span>
        </div>
      </div>

      <div className="grid ov-row2">
        <div className="panel">
          <div className="panel-title"><span className="ic"><TriangleAlert size={13} /></span> Recent alerts
            <span className="tag info" style={{ marginLeft: "auto" }}>{d?.alerts.length || 0} shown</span>
          </div>
          <table className="ov-tbl">
            <thead><tr><th>Time</th><th>Sev</th><th>Signature</th><th>Source → Dest</th><th>Proto</th></tr></thead>
            <tbody>
              {(d?.alerts || []).map((a, i) => (
                <tr key={i}>
                  <td className="mono dim">{hhmmss(a.t)}</td>
                  <td><span className={"tag " + sevCls(a.severity)}>{sevName(a.severity)}</span></td>
                  <td className="ov-name" style={{ maxWidth: 360 }} title={a.signature + "  · " + a.category}>{a.signature}</td>
                  <td className="mono dim" style={{ fontSize: 11 }}>{a.src_ip}{a.src_port ? ":" + a.src_port : ""} → {a.dest_ip}{a.dest_port ? ":" + a.dest_port : ""}</td>
                  <td className="mono dim">{a.proto}</td>
                </tr>
              ))}
              {!(d?.alerts || []).length && <tr><td colSpan={5} className="ov-empty">No alerts yet — Suricata is watching.</td></tr>}
            </tbody>
          </table>
        </div>
        <div className="panel">
          <div className="panel-title"><span className="ic"><Radar size={13} /></span> Categories</div>
          <table className="ov-tbl">
            <tbody>
              {cats.map(([name, n], i) => (
                <tr key={i}>
                  <td className="ov-name" title={name}>{name}</td>
                  <td className="ov-num">{fmt(n)}</td>
                  <td className="ov-barcell"><i style={{ width: `${(n / maxCat) * 100}%`, background: "var(--danger)" }} /></td>
                </tr>
              ))}
              {!cats.length && <tr><td className="ov-empty">No categories yet.</td></tr>}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
