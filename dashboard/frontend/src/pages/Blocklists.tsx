// SPDX-License-Identifier: AGPL-3.0-only
// Blocklists & Domains — manage the resolver's blocking: adlists (add/remove +
// gravity), per-domain allow/deny rules, and the global blocking switch.
import { useEffect, useState } from "react";
import { api } from "../security/api";
import { ShieldBan, Plus, Trash2, RefreshCw, Power, ExternalLink, Check, X } from "lucide-react";

type L = { address: string; enabled: boolean; comment: string | null; type: string; count: number | null };
type Dom = { domain: string; type: string; kind: string; enabled: boolean; comment: string | null };
const fmt = (n: number | null) => (n ?? 0).toLocaleString();

export default function Blocklists() {
  const [lists, setLists] = useState<L[]>([]);
  const [domains, setDomains] = useState<Dom[]>([]);
  const [blocking, setBlocking] = useState<boolean | null>(null);
  const [err, setErr] = useState(""); const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);
  const [addr, setAddr] = useState("");
  const [dom, setDom] = useState(""); const [dtype, setDtype] = useState<"deny" | "allow">("deny"); const [dkind, setDkind] = useState<"exact" | "regex">("exact");

  async function load() {
    try {
      const [l, d, b] = await Promise.all([
        api<{ lists: L[] }>("/api/manage/lists"),
        api<{ domains: Dom[] }>("/api/manage/domains"),
        api<{ blocking: string }>("/api/manage/blocking"),
      ]);
      setLists(l.lists); setDomains(d.domains); setBlocking(b.blocking === "enabled"); setErr("");
    } catch (e: any) { setErr(String(e?.message || e)); }
  }
  useEffect(() => { load(); }, []);
  const run = async (fn: () => Promise<any>, note?: string) => {
    setBusy(true); setErr(""); setMsg("");
    try { await fn(); if (note) setMsg(note); await load(); }
    catch (e: any) { setErr(String(e?.message || e)); } finally { setBusy(false); }
  };

  const totalDomains = lists.reduce((a, l) => a + (l.count || 0), 0);

  return (
    <div className="ov">
      {err && <div className="panel ov-warn">{err}</div>}
      {msg && <div className="panel" style={{ padding: 10, color: "var(--accent)", fontSize: 12 }}><Check size={13} /> {msg}</div>}

      <div className="grid cols-4 ov-stats">
        <div className="stat"><span className="accent-bar" style={{ background: "var(--accent)" }} /><div className="stat-label">Blocked domains</div><div className="stat-val">{fmt(totalDomains)}</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--info)" }} /><div className="stat-label">Adlists</div><div className="stat-val">{lists.length}</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--warn)" }} /><div className="stat-label">Allow / deny rules</div><div className="stat-val">{domains.length}</div></div>
        <div className="stat">
          <span className="accent-bar" style={{ background: blocking ? "var(--accent)" : "var(--danger)" }} />
          <div className="stat-label">Blocking</div>
          <div className="stat-val" style={{ fontSize: 18 }}>{blocking == null ? "…" : blocking ? "ENABLED" : "DISABLED"}</div>
          <button className="mg-toggle" disabled={busy || blocking == null}
            onClick={() => run(() => api("/api/manage/blocking", { method: "POST", body: JSON.stringify({ enabled: !blocking }) }), !blocking ? "Blocking enabled" : "Blocking disabled")}>
            <Power size={12} /> {blocking ? "Disable" : "Enable"}
          </button>
        </div>
      </div>

      <div className="panel">
        <div className="panel-title"><span className="ic"><ShieldBan size={13} /></span> Adlists
          <button className="mg-btn ghost" style={{ marginLeft: "auto" }} disabled={busy}
            onClick={() => run(() => api("/api/manage/gravity", { method: "POST", body: "{}" }), "Gravity update started")}>
            <RefreshCw size={12} /> Update gravity
          </button>
        </div>
        <form className="mg-form" onSubmit={e => { e.preventDefault(); run(() => api("/api/manage/lists", { method: "POST", body: JSON.stringify({ address: addr.trim() }) }).then(() => setAddr(""))); }}>
          <input className="mg-in grow" placeholder="https://… adlist URL" value={addr} onChange={e => setAddr(e.target.value)} />
          <button className="mg-btn" disabled={busy || !/^https?:\/\//.test(addr.trim())}><Plus size={13} /> Add list</button>
        </form>
        <table className="ov-tbl mg-tbl">
          <thead><tr><th></th><th>Address</th><th className="ov-num">Domains</th><th></th></tr></thead>
          <tbody>
            {lists.map((l, i) => (
              <tr key={i}>
                <td>{l.enabled ? <Check size={13} color="var(--accent)" /> : <X size={13} color="var(--danger)" />}</td>
                <td className="ov-name wide"><a className="ql-link" href={l.address} target="_blank" rel="noopener noreferrer" title={l.address}>{l.address.replace(/^https?:\/\//, "")} <ExternalLink size={10} /></a></td>
                <td className="ov-num">{fmt(l.count)}</td>
                <td className="mg-act"><button className="mg-del" disabled={busy} title="Remove" onClick={() => run(() => api("/api/manage/lists/delete", { method: "POST", body: JSON.stringify({ address: l.address }) }))}><Trash2 size={13} /></button></td>
              </tr>
            ))}
            {!lists.length && <tr><td colSpan={4} className="ov-empty">No adlists.</td></tr>}
          </tbody>
        </table>
      </div>

      <div className="panel">
        <div className="panel-title"><span className="ic"><ShieldBan size={13} /></span> Allow / deny domains</div>
        <form className="mg-form" onSubmit={e => { e.preventDefault(); run(() => api("/api/manage/domains", { method: "POST", body: JSON.stringify({ domain: dom.trim(), type: dtype, kind: dkind }) }).then(() => setDom(""))); }}>
          <input className="mg-in grow" placeholder={dkind === "regex" ? "regex pattern" : "domain (e.g. ads.example.com)"} value={dom} onChange={e => setDom(e.target.value)} />
          <select className="mg-sel" value={dtype} onChange={e => setDtype(e.target.value as any)}><option value="deny">deny</option><option value="allow">allow</option></select>
          <select className="mg-sel" value={dkind} onChange={e => setDkind(e.target.value as any)}><option value="exact">exact</option><option value="regex">regex</option></select>
          <button className="mg-btn" disabled={busy || !dom.trim()}><Plus size={13} /> Add</button>
        </form>
        <table className="ov-tbl mg-tbl">
          <thead><tr><th>Domain / pattern</th><th>Type</th><th>Kind</th><th></th></tr></thead>
          <tbody>
            {domains.map((d, i) => (
              <tr key={i}>
                <td className="ov-name wide mono">{d.domain}</td>
                <td><span className={"tag " + (d.type === "allow" ? "green" : "red")}>{d.type}</span></td>
                <td className="dim mono">{d.kind}</td>
                <td className="mg-act"><button className="mg-del" disabled={busy} title="Remove" onClick={() => run(() => api("/api/manage/domains/delete", { method: "POST", body: JSON.stringify({ domain: d.domain, type: d.type, kind: d.kind }) }))}><Trash2 size={13} /></button></td>
              </tr>
            ))}
            {!domains.length && <tr><td colSpan={4} className="ov-empty">No allow/deny rules.</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}
