// SPDX-License-Identifier: AGPL-3.0-only
// Zones — the Unbound RPZ response-policy zones enforced by the resolver.
import { useEffect, useState } from "react";
import { api } from "../security/api";
import { Network } from "lucide-react";

type Z = { name: string; serial: string; records: number; bytes: number; updated: number };
const fmt = (n: number) => (n ?? 0).toLocaleString();
const kb = (b: number) => b > 1e6 ? (b / 1e6).toFixed(1) + " MB" : (b / 1e3).toFixed(0) + " KB";
const ago = (t: number) => { if (!t) return "—"; const s = (Date.now() - t) / 1000; return s < 3600 ? `${s / 60 | 0}m` : s < 86400 ? `${s / 3600 | 0}h` : `${s / 86400 | 0}d`; };

export default function Zones() {
  const [z, setZ] = useState<Z[]>([]);
  const [err, setErr] = useState("");
  useEffect(() => {
    const load = () => api<{ zones: Z[] }>("/api/dns/zones").then(d => { setZ(d.zones); setErr(""); }).catch(e => setErr(String(e?.message || e)));
    load(); const t = setInterval(load, 30000); return () => clearInterval(t);
  }, []);
  const total = z.reduce((a, x) => a + x.records, 0);

  return (
    <div className="ov">
      {err && <div className="panel ov-warn">{err}</div>}
      <div className="grid cols-3 ov-stats">
        <div className="stat"><span className="accent-bar" style={{ background: "var(--accent)" }} /><div className="stat-label">RPZ zones</div><div className="stat-val">{fmt(z.length)}</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--danger)" }} /><div className="stat-label">Total policy records</div><div className="stat-val">{fmt(total)}</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--cyan)" }} /><div className="stat-label">Engine</div><div className="stat-val" style={{ fontSize: 18 }}>Unbound RPZ</div></div>
      </div>
      <div className="panel">
        <div className="panel-title"><span className="ic"><Network size={13} /></span> Response-policy zones</div>
        <table className="ov-tbl">
          <thead><tr><th>Zone</th><th className="ov-num">Records</th><th className="ov-num">Serial</th><th className="ov-num">Size</th><th className="ov-num">Updated</th></tr></thead>
          <tbody>
            {z.map((x, i) => (
              <tr key={i}>
                <td className="ov-name mono">{x.name}</td>
                <td className="ov-num">{fmt(x.records)}</td>
                <td className="ov-num mono dim">{x.serial}</td>
                <td className="ov-num dim">{kb(x.bytes)}</td>
                <td className="ov-num dim">{ago(x.updated)}</td>
              </tr>
            ))}
            {!z.length && <tr><td colSpan={5} className="ov-empty">No RPZ zones found.</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}
