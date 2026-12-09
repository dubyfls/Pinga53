// SPDX-License-Identifier: AGPL-3.0-only
// Network Resolution — two sides of the resolver's naming + timing plane:
//   NTP   authenticated time (chrony): tracking + sources (server config is
//         operator-managed).
//   DNS   a full local DNS table with forward (A/AAAA) and reverse (PTR)
//         lookup, plus CNAME aliases.
import { useEffect, useState } from "react";
import { api } from "../security/api";
import { Network, Plus, Trash2, Link2, Clock, Globe, ArrowLeftRight } from "lucide-react";

type Row = { name: string; ip: string; type: string; reverse: string; raw: string };
type Cname = { name: string; target: string; ttl: string | null; raw: string };
type Src = { mode: string; state: string; name: string; stratum: string; poll: string; reach: string; last_rx: string; offset: string };
type Ntp = { available: boolean; synced: boolean; tracking: Record<string, string>; sources: Src[] };

export default function NetworkResolution() {
  const [tab, setTab] = useState<"dns" | "ntp">("dns");
  return (
    <div className="ov">
      <div className="panel" style={{ display: "flex", gap: 8, padding: 8 }}>
        <button className={"mg-btn " + (tab === "dns" ? "" : "ghost")} onClick={() => setTab("dns")}><Globe size={13} /> DNS table</button>
        <button className={"mg-btn " + (tab === "ntp" ? "" : "ghost")} onClick={() => setTab("ntp")}><Clock size={13} /> NTP / time</button>
      </div>
      {tab === "dns" ? <DnsTable /> : <NtpPanel />}
    </div>
  );
}

function NtpPanel() {
  const [d, setD] = useState<Ntp | null>(null); const [err, setErr] = useState("");
  useEffect(() => {
    const load = () => api<Ntp>("/api/net/ntp").then(x => { setD(x); setErr(""); }).catch(e => setErr(String(e?.message || e)));
    load(); const t = setInterval(load, 10000); return () => clearInterval(t);
  }, []);
  const tr = d?.tracking || {};
  const rows: [string, string][] = [
    ["Reference ID", tr["Reference ID"] || "—"], ["Stratum", tr["Stratum"] || "—"],
    ["Leap status", tr["Leap status"] || "—"], ["System time", tr["System time"] || "—"],
    ["Last offset", tr["Last offset"] || "—"], ["RMS offset", tr["RMS offset"] || "—"],
    ["Root delay", tr["Root delay"] || "—"], ["Root dispersion", tr["Root dispersion"] || "—"],
  ];
  return (
    <>
      {err && <div className="panel ov-warn">{err}</div>}
      <div className="grid cols-4 ov-stats">
        <div className="stat"><span className="accent-bar" style={{ background: d?.synced ? "var(--accent)" : "var(--warn)" }} />
          <div className="stat-label">Time sync</div><div className="stat-val" style={{ fontSize: 18 }}>{d?.synced ? "Synced" : "Unsynced"}</div>
          <div className="stat-delta dim">{tr["Leap status"] || ""}</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--info)" }} /><div className="stat-label">Stratum</div><div className="stat-val">{tr["Stratum"] || "—"}</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--accent)" }} /><div className="stat-label">Sources</div><div className="stat-val">{d?.sources.length || 0}</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--info)" }} /><div className="stat-label">Last offset</div><div className="stat-val" style={{ fontSize: 15 }}>{tr["Last offset"] || "—"}</div></div>
      </div>
      <div className="grid ov-row2">
        <div className="panel">
          <div className="panel-title"><span className="ic"><Clock size={13} /></span> Tracking (chrony)</div>
          <table className="ov-tbl"><tbody>
            {rows.map(([k, v], i) => (<tr key={i}><td className="ov-name">{k}</td><td className="ov-num mono" style={{ textAlign: "left" }}>{v}</td></tr>))}
          </tbody></table>
        </div>
        <div className="panel">
          <div className="panel-title"><span className="ic"><Globe size={13} /></span> Sources
            <span className="tag info" style={{ marginLeft: "auto" }}>{d?.sources.length || 0}</span>
          </div>
          <table className="ov-tbl">
            <thead><tr><th>S</th><th>Source</th><th className="ov-num">Str</th><th className="ov-num">Reach</th><th className="ov-num">Last</th><th>Offset</th></tr></thead>
            <tbody>
              {(d?.sources || []).map((s, i) => (
                <tr key={i}>
                  <td className="mono" title={"mode " + s.mode + " state " + s.state}>{s.state}</td>
                  <td className="mono">{s.name}</td><td className="ov-num mono">{s.stratum}</td>
                  <td className="ov-num mono">{s.reach}</td><td className="ov-num mono dim">{s.last_rx}</td>
                  <td className="mono">{s.offset}</td>
                </tr>
              ))}
              {!(d?.sources || []).length && <tr><td colSpan={6} className="ov-empty">No sources reported.</td></tr>}
            </tbody>
          </table>
        </div>
      </div>
      <div className="panel ids-ctl-note" style={{ padding: "8px 12px" }}>Authenticated time underpins every certificate, token, and signature check. Server-side NTP configuration (serving time to the network, NTS keys, reference clocks) is operator-managed on this host.</div>
    </>
  );
}

function DnsTable() {
  const [rows, setRows] = useState<Row[]>([]);
  const [cnames, setCnames] = useState<Cname[]>([]);
  const [err, setErr] = useState(""); const [busy, setBusy] = useState(false);
  const [ip, setIp] = useState(""); const [name, setName] = useState("");
  const [cn, setCn] = useState(""); const [tgt, setTgt] = useState("");

  async function load() {
    try {
      const d = await api<{ records: Row[] }>("/api/net/dnstable");
      const c = await api<{ cnames: Cname[] }>("/api/manage/records");
      setRows(d.records); setCnames(c.cnames); setErr("");
    } catch (e: any) { setErr(String(e?.message || e)); }
  }
  useEffect(() => { load(); }, []);

  async function addHost(e: React.FormEvent) {
    e.preventDefault(); setBusy(true); setErr("");
    try { await api("/api/manage/records", { method: "POST", body: JSON.stringify({ ip: ip.trim(), name: name.trim() }) }); setIp(""); setName(""); await load(); }
    catch (e: any) { setErr(String(e?.message || e)); } finally { setBusy(false); }
  }
  async function delHost(raw: string) {
    setBusy(true); setErr("");
    try { await api("/api/manage/records/delete", { method: "POST", body: JSON.stringify({ raw }) }); await load(); }
    catch (e: any) { setErr(String(e?.message || e)); } finally { setBusy(false); }
  }
  async function addCname(e: React.FormEvent) {
    e.preventDefault(); setBusy(true); setErr("");
    try { await api("/api/manage/cname", { method: "POST", body: JSON.stringify({ name: cn.trim(), target: tgt.trim() }) }); setCn(""); setTgt(""); await load(); }
    catch (e: any) { setErr(String(e?.message || e)); } finally { setBusy(false); }
  }
  async function delCname(raw: string) {
    setBusy(true); setErr("");
    try { await api("/api/manage/cname/delete", { method: "POST", body: JSON.stringify({ raw }) }); await load(); }
    catch (e: any) { setErr(String(e?.message || e)); } finally { setBusy(false); }
  }

  return (
    <>
      {err && <div className="panel ov-warn">{err}</div>}
      <div className="panel">
        <div className="panel-title"><span className="ic"><Network size={13} /></span> Forward &amp; reverse DNS table
          <span className="tag info" style={{ marginLeft: "auto" }}>{rows.length} names</span>
        </div>
        <form className="mg-form" onSubmit={addHost}>
          <input className="mg-in" placeholder="hostname (e.g. nas.home.arpa)" value={name} onChange={e => setName(e.target.value)} />
          <input className="mg-in" placeholder="IP address (e.g. 10.1.10.50)" value={ip} onChange={e => setIp(e.target.value)} />
          <button className="mg-btn" disabled={busy || !ip.trim() || !name.trim()}><Plus size={13} /> Add host (forward + reverse)</button>
        </form>
        <table className="ov-tbl mg-tbl">
          <thead><tr><th>Hostname</th><th>Type</th><th>Forward →</th><th><ArrowLeftRight size={11} /> Reverse (PTR)</th><th></th></tr></thead>
          <tbody>
            {rows.map((h, i) => (
              <tr key={i}>
                <td className="ov-name mono">{h.name}</td>
                <td><span className="tag info">{h.type}</span></td>
                <td className="mono">{h.ip}</td>
                <td className="mono dim">{h.reverse || <span style={{ color: "var(--warn)" }}>no PTR</span>}</td>
                <td className="mg-act"><button className="mg-del" title="Delete" disabled={busy} onClick={() => delHost(h.raw)}><Trash2 size={13} /></button></td>
              </tr>
            ))}
            {!rows.length && <tr><td colSpan={5} className="ov-empty">No local host records yet. Add one — it resolves forward and reverse immediately.</td></tr>}
          </tbody>
        </table>
        <div className="ids-ctl-note" style={{ padding: "6px 12px" }}>Adding a host creates its forward record; the resolver answers the matching reverse (PTR) lookup for local names automatically.</div>
      </div>

      <div className="panel">
        <div className="panel-title"><span className="ic"><Link2 size={13} /></span> CNAME aliases
          <span className="tag info" style={{ marginLeft: "auto" }}>{cnames.length}</span>
        </div>
        <form className="mg-form" onSubmit={addCname}>
          <input className="mg-in" placeholder="alias (e.g. www.home.arpa)" value={cn} onChange={e => setCn(e.target.value)} />
          <input className="mg-in" placeholder="target (e.g. nas.home.arpa)" value={tgt} onChange={e => setTgt(e.target.value)} />
          <button className="mg-btn" disabled={busy || !cn.trim() || !tgt.trim()}><Plus size={13} /> Add alias</button>
        </form>
        <table className="ov-tbl mg-tbl">
          <thead><tr><th>Alias</th><th>Target</th><th></th></tr></thead>
          <tbody>
            {cnames.map((c, i) => (
              <tr key={i}>
                <td className="mono">{c.name}</td>
                <td className="ov-name wide mono">{c.target}</td>
                <td className="mg-act"><button className="mg-del" title="Delete" disabled={busy} onClick={() => delCname(c.raw)}><Trash2 size={13} /></button></td>
              </tr>
            ))}
            {!cnames.length && <tr><td colSpan={3} className="ov-empty">No CNAME aliases.</td></tr>}
          </tbody>
        </table>
      </div>
    </>
  );
}
