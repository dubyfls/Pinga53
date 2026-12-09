// SPDX-License-Identifier: AGPL-3.0-only
// IDS / IPS — Suricata, wired to ScamWall through Pinga53.
//
// ScamWall's block list drives Suricata detection (the domain dataset); this
// page closes the loop the other way:
//   • Threat activity — domains ScamWall already blocks that are being queried
//     on the network right now, attributed to the client that asked. Proof the
//     block list is working, and a pointer at possibly-infected hosts.
//   • Review queue — domains a behavioural rule flagged that no feed knows.
//     A local IDS signal is spoofable, so these are NEVER auto-blocked: an
//     admin promotes one to the local deny list, or dismisses a benign parent.
import { useEffect, useState } from "react";
import { api } from "../security/api";
import {
  Radar, TriangleAlert, CircleSlash, RefreshCw, Database, RotateCw, Check,
  Activity, ListChecks, ShieldBan, EyeOff,
} from "lucide-react";

type Alert = {
  t: string; src_ip: string; src_port?: number; dest_ip: string; dest_port?: number;
  proto: string; signature: string; category: string; severity: number; sid: number; action?: string;
};
type IDS = {
  available: boolean; mode: string; engine_state: string; updated?: number;
  alerts: Alert[]; counts: { total: number; by_severity: Record<string, number>; by_category: Record<string, number> };
  error?: string;
};
type Client = { ip: string; count: number };
type ActItem = { domain: string; count: number; clients: Client[]; client_count: number; last_seen: number; msg?: string };
type RevItem = { domain: string; parent: string; count: number; clients: Client[]; client_count: number; msg?: string; entropy?: number; len?: number; score?: number; verdict?: string; origin?: string; prob?: number; reasons?: string[] };
type Activity = { items: ActItem[]; total: number; window_h?: number; waiting?: boolean; error?: string };
type Review = { items: RevItem[]; parents: any[]; total: number; retain_d?: number; suppressed_parents?: number; monitor_min?: number; ids_total?: number; intel_total?: number; waiting?: boolean; error?: string };
type Intel = { oof_roc_auc?: number; auto_blocked?: { domain: string; prob: number }[]; trained_at?: number; model_threshold?: number; total?: number; n_pos?: number; n_neg?: number };

const fmt = (n: number) => (n ?? 0).toLocaleString();
const hhmmss = (t?: string) => t ? new Date(t).toISOString().slice(11, 19) : "—";
const sevCls = (s: number) => s <= 1 ? "red" : s === 2 ? "warn" : "info";
const sevName = (s: number) => s <= 1 ? "HIGH" : s === 2 ? "MED" : "LOW";
const mid = (s: string, n = 54) => s.length <= n ? s : s.slice(0, n - 12) + "…" + s.slice(-10);
const verdCls = (v?: string) => v === "likely tunneling" ? "red" : v === "suspicious" ? "warn" : "info";

export default function Ids() {
  const [d, setD] = useState<IDS | null>(null);
  const [act, setAct] = useState<Activity | null>(null);
  const [rev, setRev] = useState<Review | null>(null);
  const [intel, setIntel] = useState<Intel | null>(null);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState("");
  const [armed, setArmed] = useState("");  // domain awaiting a confirm click

  function loadFeeds() {
    api<Activity>("/api/net/ids/activity").then(setAct).catch(() => {});
    api<Review>("/api/net/ids/review").then(setRev).catch(() => {});
    api<Intel>("/api/net/ids/intel").then(setIntel).catch(() => {});
  }
  useEffect(() => {
    const load = () => {
      api<IDS>("/api/net/ids").then(x => { setD(x); setErr(""); }).catch(e => setErr(String(e?.message || e)));
      loadFeeds();
    };
    load(); const t = setInterval(load, 10000); return () => clearInterval(t);
  }, []);

  async function ctl(path: string, label: string) {
    setBusy(path); setErr(""); setMsg("");
    try { const r = await api<{ output?: string }>("/api/manage/ids/" + path, { method: "POST", body: "{}" }); setMsg(r.output || (label + " triggered")); }
    catch (e: any) { setErr(String(e?.message || e)); } finally { setBusy(""); }
  }

  async function promote(domain: string) {
    if (armed !== domain) {  // first click arms; a second within a few seconds commits
      setArmed(domain);
      setTimeout(() => setArmed(a => (a === domain ? "" : a)), 3500);
      return;
    }
    setArmed(""); setBusy("pro:" + domain); setErr(""); setMsg("");
    try {
      await api("/api/manage/ids/review/promote", { method: "POST", body: JSON.stringify({ domain }) });
      setMsg(`Blocked ${domain} (local deny list).`);
      loadFeeds();
    } catch (e: any) { setErr(String(e?.message || e)); } finally { setBusy(""); }
  }
  async function dismiss(parent: string) {
    setBusy("dis:" + parent); setErr(""); setMsg("");
    try {
      await api("/api/manage/ids/review/dismiss", { method: "POST", body: JSON.stringify({ parent }) });
      setMsg(`Dismissed ${parent} — it won't return to the queue.`);
      loadFeeds();
    } catch (e: any) { setErr(String(e?.message || e)); } finally { setBusy(""); }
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
  const actItems = act?.items || [];
  const revItems = rev?.items || [];

  return (
    <div className="ov">
      {err && <div className="panel ov-warn">{err}</div>}
      <div className="grid cols-4 ov-stats">
        <div className="stat"><span className="accent-bar" style={{ background: "var(--accent)" }} />
          <div className="stat-label">Engine</div><div className="stat-val" style={{ fontSize: 18 }}>Suricata</div>
          <div className="stat-delta" style={{ color: "var(--accent)" }}>{d?.engine_state} · {d?.mode} mode</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--danger)" }} /><div className="stat-label">Threats queried live</div><div className="stat-val">{fmt(act?.total || 0)}</div><div className="stat-delta dim">blocked domains hit · {act?.window_h || 24}h</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--warn)" }} /><div className="stat-label">Awaiting review</div><div className="stat-val">{fmt(rev?.total || 0)}</div><div className="stat-delta dim">scored candidates</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--info)" }} /><div className="stat-label">Alerts (window)</div><div className="stat-val">{fmt(d?.counts.total || 0)}</div><div className="stat-delta dim">{fmt(high)} high · {fmt(med)} med</div></div>
      </div>

      {(msg) && <div className="panel" style={{ padding: "8px 12px", color: "var(--ok)", display: "flex", alignItems: "center", gap: 6 }}><Check size={13} /> {msg}</div>}

      {/* Threat activity — the ScamWall <-> Suricata loop, live */}
      <div className="panel">
        <div className="panel-title"><span className="ic"><Activity size={13} /></span> Threat activity — blocked domains queried on the network
          <span className="tag red" style={{ marginLeft: "auto" }}>{actItems.length} active</span>
        </div>
        <table className="ov-tbl">
          <thead><tr><th>Domain</th><th className="ov-num">Lookups</th><th>Clients</th><th>Last</th></tr></thead>
          <tbody>
            {actItems.map((a, i) => (
              <tr key={i}>
                <td className="ov-name mono" title={a.domain} style={{ maxWidth: 340 }}>{a.domain}</td>
                <td className="ov-num">{fmt(a.count)}</td>
                <td>{a.clients.slice(0, 4).map((c, j) => (
                  <span key={j} className="tag info" style={{ marginRight: 4, fontSize: 11 }} title={`${c.count} lookups`}>{c.ip}</span>
                ))}{a.client_count > 4 && <span className="dim" style={{ fontSize: 11 }}>+{a.client_count - 4}</span>}</td>
                <td className="mono dim" style={{ fontSize: 11 }}>{hhmmss(new Date(a.last_seen * 1000).toISOString())}</td>
              </tr>
            ))}
            {!actItems.length && <tr><td colSpan={4} className="ov-empty">{act?.waiting ? "Ingest warming up…" : "No blocked-domain lookups in the window — the network is clean."}</td></tr>}
          </tbody>
        </table>
        <div className="ids-ctl-note" style={{ padding: "6px 12px" }}>These domains are on the ScamWall block list and were still queried — the client is likely compromised or running something that keeps trying.</div>
      </div>

      {/* Review queue — behavioural candidates, human-promoted only */}
      <div className="panel">
        <div className="panel-title"><span className="ic"><ListChecks size={13} /></span> Review queue — scored candidates (behavioural + intelligence)
          {!!(rev?.suppressed_parents) && <span className="dim" style={{ marginLeft: "auto", fontSize: 11 }}>{rev.suppressed_parents} benign parent(s) suppressed · score ≥ {rev.monitor_min ?? 25} shown</span>}
          <span className="tag warn" style={{ marginLeft: rev?.suppressed_parents ? 10 : "auto" }}>{revItems.length} to review</span>
        </div>
        <table className="ov-tbl">
          <thead><tr><th>Risk</th><th>Domain</th><th>Signal</th><th className="ov-num">Entropy</th><th className="ov-num">Len</th><th>Clients</th><th style={{ textAlign: "right" }}>Decision</th></tr></thead>
          <tbody>
            {revItems.map((v, i) => (
              <tr key={i}>
                <td style={{ whiteSpace: "nowrap" }}><span className={"tag " + verdCls(v.verdict)} title={v.verdict}>{v.score ?? "—"}</span> <span className={"tag " + (v.origin === "intel" ? "accent" : "info")} style={{ fontSize: 9, marginLeft: 4 }} title={v.origin === "intel" ? "ScamWall intelligence model" : "Suricata behavioural"}>{v.origin === "intel" ? "INTEL" : "IDS"}</span> <span className="dim" style={{ fontSize: 10 }}>{v.verdict}</span></td>
                <td className="ov-name mono" title={v.domain} style={{ maxWidth: 260 }}>{mid(v.domain, 46)}</td>
                <td className="dim" style={{ fontSize: 11, maxWidth: 260 }} title={v.reasons && v.reasons.length ? v.reasons.join("; ") : v.msg}>{v.reasons && v.reasons.length ? v.reasons.join(" · ") : v.msg}</td>
                <td className="ov-num mono">{v.entropy?.toFixed(2) ?? "—"}</td>
                <td className="ov-num mono">{v.len ?? "—"}</td>
                <td>{v.clients.slice(0, 3).map((c, j) => (<span key={j} className="tag info" style={{ marginRight: 4, fontSize: 11 }}>{c.ip}</span>))}{v.client_count > 3 && <span className="dim" style={{ fontSize: 11 }}>+{v.client_count - 3}</span>}</td>
                <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                  <button className="mg-btn danger" disabled={!!busy} onClick={() => promote(v.domain)}
                    title="Add to the local deny list" style={{ marginRight: 6, fontWeight: armed === v.domain ? 600 : undefined }}>
                    <ShieldBan size={12} /> {armed === v.domain ? "Confirm block" : "Block"}
                  </button>
                  <button className="mg-btn ghost" disabled={!!busy} onClick={() => dismiss(v.parent)} title={`Silence everything under ${v.parent}`}>
                    <EyeOff size={12} /> Dismiss {v.parent}
                  </button>
                </td>
              </tr>
            ))}
            {!revItems.length && <tr><td colSpan={7} className="ov-empty">{rev?.waiting ? "Ingest warming up…" : "Nothing awaiting review — no high-score tunneling candidates."}</td></tr>}
          </tbody>
        </table>
        <div className="ids-ctl-note" style={{ padding: "6px 12px" }}>Blocking adds the exact domain to the resolver's local deny list — reversible, and separate from ScamWall's feed consensus. Candidates come from Suricata behaviour (IDS) and the ScamWall intelligence model (INTEL){intel?.oof_roc_auc ? ` · model ROC-AUC ${intel.oof_roc_auc.toFixed(3)}` : ""}{intel?.auto_blocked?.length ? ` · ${intel.auto_blocked.length} auto-blocked (≥${Math.round((1)*100)/100})` : ""}. The model auto-blocks only near-certain, narrowly-queried domains; everything else is a human decision.</div>
      </div>

      <div className="panel ids-ctl">
        <div className="panel-title"><span className="ic"><Radar size={13} /></span> Engine controls</div>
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
