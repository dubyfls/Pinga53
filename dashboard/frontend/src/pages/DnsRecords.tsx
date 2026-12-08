// SPDX-License-Identifier: AGPL-3.0-only
// DNS Records — manage the resolver's local names: A/AAAA host records and
// CNAME aliases. Adds/removes go straight to the engine and resolve live.
import { useEffect, useState } from "react";
import { api } from "../security/api";
import { Network, Plus, Trash2, Link2 } from "lucide-react";

type Host = { ip: string; names: string[]; raw: string };
type Cname = { name: string; target: string; ttl: string | null; raw: string };

export default function DnsRecords() {
  const [hosts, setHosts] = useState<Host[]>([]);
  const [cnames, setCnames] = useState<Cname[]>([]);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [ip, setIp] = useState(""); const [name, setName] = useState("");
  const [cn, setCn] = useState(""); const [tgt, setTgt] = useState("");

  async function load() {
    try { const d = await api<{ hosts: Host[]; cnames: Cname[] }>("/api/manage/records"); setHosts(d.hosts); setCnames(d.cnames); setErr(""); }
    catch (e: any) { setErr(String(e?.message || e)); }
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
    <div className="ov">
      {err && <div className="panel ov-warn">{err}</div>}

      <div className="panel">
        <div className="panel-title"><span className="ic"><Network size={13} /></span> Local DNS records (A / AAAA)
          <span className="tag info" style={{ marginLeft: "auto" }}>{hosts.length} names</span>
        </div>
        <form className="mg-form" onSubmit={addHost}>
          <input className="mg-in" placeholder="IP address (e.g. 10.1.10.50)" value={ip} onChange={e => setIp(e.target.value)} />
          <input className="mg-in" placeholder="hostname (e.g. nas.home.arpa)" value={name} onChange={e => setName(e.target.value)} />
          <button className="mg-btn" disabled={busy || !ip.trim() || !name.trim()}><Plus size={13} /> Add record</button>
        </form>
        <table className="ov-tbl mg-tbl">
          <thead><tr><th>IP</th><th>Name(s)</th><th></th></tr></thead>
          <tbody>
            {hosts.map((h, i) => (
              <tr key={i}>
                <td className="mono">{h.ip}</td>
                <td className="ov-name wide mono">{h.names.join("  ·  ")}</td>
                <td className="mg-act"><button className="mg-del" title="Delete" disabled={busy} onClick={() => delHost(h.raw)}><Trash2 size={13} /></button></td>
              </tr>
            ))}
            {!hosts.length && <tr><td colSpan={3} className="ov-empty">No local records yet.</td></tr>}
          </tbody>
        </table>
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
    </div>
  );
}
