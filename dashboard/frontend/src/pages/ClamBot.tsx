// SPDX-License-Identifier: AGPL-3.0-only
// ClamBot — the host firewall: live bans/throttles, allowlist size, and the
// recent decision stream (nftables ban/throttle ladder + SSH/bot detection).
import { useEffect, useState } from "react";
import { api } from "../security/api";
import { ShieldBan, CircleSlash, Flame, Check, Ban, Gauge, ListChecks, ShieldCheck } from "lucide-react";

type Ban = { ip: string; expires: number | null };
type Rec = { action: string; key: string; why?: string[]; seconds?: number; ts: number };
type Clam = {
  available: boolean; service: string; mode: string;
  counts: { bans: number; throttles: number; allow: number; tracked: number };
  bans: Ban[]; recent: Rec[];
};
const fmt = (n: number) => (n ?? 0).toLocaleString();
const hhmmss = (ts?: number) => ts ? new Date(ts * 1000).toISOString().slice(11, 19) : "—";
const actCls = (a: string) => a === "ban" ? "red" : a === "throttle" ? "warn" : a === "unban" ? "info" : a.startsWith("would") ? "warn" : "info";

export default function ClamBot() {
  const [d, setD] = useState<Clam | null>(null);
  const [err, setErr] = useState(""); const [msg, setMsg] = useState(""); const [busy, setBusy] = useState("");
  function load() { api<Clam>("/api/net/clambot").then(x => { setD(x); setErr(""); }).catch(e => setErr(String(e?.message || e))); }
  useEffect(() => { load(); const t = setInterval(load, 10000); return () => clearInterval(t); }, []);

  async function unban(ip: string) {
    setBusy(ip); setErr(""); setMsg("");
    try { await api("/api/manage/clambot/unban", { method: "POST", body: JSON.stringify({ ip }) }); setMsg(`Unbanned ${ip}.`); load(); }
    catch (e: any) { setErr(String(e?.message || e)); } finally { setBusy(""); }
  }

  if (!d && !err) return <div className="ov-empty" style={{ margin: 24 }}>Loading ClamBot…</div>;
  if (d && !d.available) return (
    <div className="nc"><div className="panel nc-card">
      <div className="nc-icon"><CircleSlash size={34} color="var(--text-mute)" /></div>
      <div className="nc-title">ClamBot firewall</div>
      <div className="nc-state off"><CircleSlash size={13} /> service <b>clambot</b>: {d.service}</div>
      <p className="nc-blurb">The ClamBot host firewall is installed but not running. Start it with <code>systemctl start clambot clambot-helper</code>.</p>
    </div></div>);

  const live = d?.mode === "enforcing";
  return (
    <div className="ov">
      {err && <div className="panel ov-warn">{err}</div>}
      {msg && <div className="panel" style={{ padding: "8px 12px", color: "var(--ok)", display: "flex", gap: 6, alignItems: "center" }}><Check size={13} /> {msg}</div>}
      <div className="grid cols-4 ov-stats">
        <div className="stat"><span className="accent-bar" style={{ background: live ? "var(--danger)" : "var(--warn)" }} />
          <div className="stat-label">Mode</div><div className="stat-val" style={{ fontSize: 18 }}>{live ? "Enforcing" : "Dry-run"}</div>
          <div className="stat-delta dim">service {d?.service}</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--danger)" }} /><div className="stat-label">Active bans</div><div className="stat-val">{fmt(d?.counts.bans || 0)}</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--warn)" }} /><div className="stat-label">Throttled</div><div className="stat-val">{fmt(d?.counts.throttles || 0)}</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--accent)" }} /><div className="stat-label">Allowlist</div><div className="stat-val">{fmt(d?.counts.allow || 0)}</div><div className="stat-delta dim">{fmt(d?.counts.tracked || 0)} tracked</div></div>
      </div>

      {!live && <div className="panel ids-ctl-note" style={{ padding: "8px 12px" }}>ClamBot is in dry-run: it logs <b>would-ban</b>/<b>would-throttle</b> decisions but blocks nothing. Set <code>"dry_run": false</code> in <code>/etc/clambot.json</code> and restart to enforce.</div>}

      <div className="grid ov-row2">
        <div className="panel">
          <div className="panel-title"><span className="ic"><Ban size={13} /></span> Active bans
            <span className="tag red" style={{ marginLeft: "auto" }}>{d?.bans.length || 0}</span>
          </div>
          <table className="ov-tbl mg-tbl">
            <thead><tr><th>IP / network</th><th className="ov-num">Expires in</th><th style={{ textAlign: "right" }}>Action</th></tr></thead>
            <tbody>
              {(d?.bans || []).map((b, i) => (
                <tr key={i}>
                  <td className="mono">{b.ip}</td>
                  <td className="ov-num mono dim">{b.expires != null ? b.expires + "s" : "—"}</td>
                  <td style={{ textAlign: "right" }}><button className="mg-btn ghost" disabled={!!busy} onClick={() => unban(b.ip)}><ShieldCheck size={12} /> Unban</button></td>
                </tr>
              ))}
              {!(d?.bans || []).length && <tr><td colSpan={3} className="ov-empty">No active bans.</td></tr>}
            </tbody>
          </table>
        </div>
        <div className="panel">
          <div className="panel-title"><span className="ic"><Gauge size={13} /></span> Firewall posture</div>
          <table className="ov-tbl">
            <tbody>
              <tr><td className="ov-name">Engine</td><td className="ov-num mono">ClamBot · nftables</td></tr>
              <tr><td className="ov-name">Mode</td><td className="ov-num"><span className={"tag " + (live ? "red" : "warn")}>{live ? "enforcing" : "dry-run"}</span></td></tr>
              <tr><td className="ov-name">Active bans</td><td className="ov-num mono">{fmt(d?.counts.bans || 0)}</td></tr>
              <tr><td className="ov-name">Throttled sources</td><td className="ov-num mono">{fmt(d?.counts.throttles || 0)}</td></tr>
              <tr><td className="ov-name">Allowlist entries</td><td className="ov-num mono">{fmt(d?.counts.allow || 0)}</td></tr>
              <tr><td className="ov-name">Tracked (with strikes)</td><td className="ov-num mono">{fmt(d?.counts.tracked || 0)}</td></tr>
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel">
        <div className="panel-title"><span className="ic"><ListChecks size={13} /></span> Recent decisions
          <span className="tag info" style={{ marginLeft: "auto" }}>{d?.recent.length || 0}</span>
        </div>
        <table className="ov-tbl">
          <thead><tr><th>Time</th><th>Action</th><th>Source</th><th>Why</th></tr></thead>
          <tbody>
            {(d?.recent || []).map((rc, i) => (
              <tr key={i}>
                <td className="mono dim">{hhmmss(rc.ts)}</td>
                <td><span className={"tag " + actCls(rc.action)}>{rc.action}{rc.seconds ? " " + rc.seconds + "s" : ""}</span></td>
                <td className="mono">{rc.key}</td>
                <td className="dim" style={{ fontSize: 11 }}>{(rc.why || []).join(" · ")}</td>
              </tr>
            ))}
            {!(d?.recent || []).length && <tr><td colSpan={4} className="ov-empty">No decisions logged yet.</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}
