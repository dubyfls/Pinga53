// SPDX-License-Identifier: AGPL-3.0-only
// Firewall — live nftables ruleset snapshot (the "fortress" table): chains and
// their drop/accept policy, rule counts, and named zone/drop counters.
import { useEffect, useState } from "react";
import { api } from "../security/api";
import { Flame, ShieldX } from "lucide-react";

type Chain = { table: string; name: string; family: string; policy: string | null; type?: string; hook?: string; rules: number };
type Counter = { name: string; table: string; packets: number; bytes: number };
type FW = { available: boolean; updated?: number; tables?: { family: string; name: string }[]; chains?: Chain[]; counters?: Counter[]; sets?: any[]; total_rules?: number; error?: string };
type Services = { services: Record<string, { unit: string; state: string; active: boolean }> };
const fmt = (n: number) => (n ?? 0).toLocaleString();
const bytes = (b: number) => b > 1e9 ? (b / 1e9).toFixed(1) + " GB" : b > 1e6 ? (b / 1e6).toFixed(1) + " MB" : (b / 1e3).toFixed(0) + " KB";
const ago = (t?: number) => { if (!t) return "—"; const s = (Date.now() - t) / 1000; return s < 60 ? `${s | 0}s ago` : `${s / 60 | 0}m ago`; };

export default function Firewall() {
  const [fw, setFw] = useState<FW | null>(null);
  const [svc, setSvc] = useState<Services | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    const load = () => Promise.all([api<FW>("/api/net/firewall"), api<Services>("/api/net/services")])
      .then(([f, s]) => { setFw(f); setSvc(s); setErr(""); }).catch(e => setErr(String(e?.message || e)));
    load(); const t = setInterval(load, 15000); return () => clearInterval(t);
  }, []);

  const engine = svc?.services?.firewall;
  const fail2ban = svc?.services?.fail2ban;
  const counters = (fw?.counters ?? []).slice().sort((a, b) => b.packets - a.packets);
  const maxC = Math.max(1, ...counters.map(c => c.packets));
  const drops = counters.find(c => /drop/i.test(c.name));

  return (
    <div className="ov">
      {err && <div className="panel ov-warn">{err}</div>}
      {fw && !fw.available && <div className="panel ov-empty">Firewall snapshot unavailable: {fw.error}</div>}

      <div className="grid cols-4 ov-stats">
        <div className="stat"><span className="accent-bar" style={{ background: engine?.active ? "var(--accent)" : "var(--danger)" }} />
          <div className="stat-label">Engine</div><div className="stat-val" style={{ fontSize: 18 }}>nftables</div>
          <div className="stat-delta" style={{ color: engine?.active ? "var(--accent)" : "var(--danger)" }}>{engine?.state ?? "—"}</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--info)" }} /><div className="stat-label">Rules</div><div className="stat-val">{fmt(fw?.total_rules || 0)}</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--danger)" }} /><div className="stat-label">Dropped packets</div><div className="stat-val">{fmt(drops?.packets || 0)}</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--warn)" }} /><div className="stat-label">fail2ban</div><div className="stat-val" style={{ fontSize: 18 }}>{fail2ban?.active ? "ACTIVE" : (fail2ban?.state ?? "—")}</div></div>
      </div>

      <div className="grid ov-row4">
        <div className="panel">
          <div className="panel-title"><span className="ic"><Flame size={13} /></span> Chains
            <span className="tag info" style={{ marginLeft: "auto" }}>snapshot {ago(fw?.updated)}</span>
          </div>
          <table className="ov-tbl">
            <thead><tr><th>Table</th><th>Chain</th><th>Policy</th><th className="ov-num">Rules</th></tr></thead>
            <tbody>
              {(fw?.chains ?? []).map((c, i) => (
                <tr key={i}>
                  <td className="mono dim">{c.table}</td>
                  <td className="ov-name mono">{c.name}{c.hook ? <span className="dim"> · {c.hook}</span> : null}</td>
                  <td><span className={"tag " + (c.policy === "drop" ? "red" : c.policy === "accept" ? "green" : "warn")}>{c.policy ?? "—"}</span></td>
                  <td className="ov-num">{c.rules}</td>
                </tr>
              ))}
              {!(fw?.chains ?? []).length && <tr><td colSpan={4} className="ov-empty">No chains.</td></tr>}
            </tbody>
          </table>
        </div>
        <div className="panel">
          <div className="panel-title"><span className="ic"><ShieldX size={13} /></span> Zone & drop counters</div>
          <table className="ov-tbl">
            <tbody>
              {counters.map((c, i) => (
                <tr key={i}>
                  <td className="ov-name mono" title={c.table}>{c.name}</td>
                  <td className="ov-num">{fmt(c.packets)}</td>
                  <td className="ov-num dim">{bytes(c.bytes)}</td>
                  <td className="ov-barcell"><i style={{ width: `${(c.packets / maxC) * 100}%`, background: /drop|red/i.test(c.name) ? "var(--danger)" : "var(--accent-dim)" }} /></td>
                </tr>
              ))}
              {!counters.length && <tr><td colSpan={4} className="ov-empty">No counters defined.</td></tr>}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
