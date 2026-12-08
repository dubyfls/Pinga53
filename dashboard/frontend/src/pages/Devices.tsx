// SPDX-License-Identifier: AGPL-3.0-only
// Devices — network inventory from pihole-FTL's network tables (real hardware
// seen on the LAN: MAC, vendor, addresses, query counts).
import { useEffect, useState } from "react";
import { api } from "../security/api";
import { MonitorSmartphone } from "lucide-react";

type Addr = { ip: string; name: string };
type Dev = { id: number; hwaddr: string; interface: string; vendor: string; first_seen: number; last_query: number; queries: number; addresses: Addr[]; name: string };
const fmt = (n: number) => (n ?? 0).toLocaleString();
const ago = (t: number) => { if (!t) return "—"; const s = (Date.now() - t) / 1000; return s < 60 ? `${s | 0}s` : s < 3600 ? `${s / 60 | 0}m` : s < 86400 ? `${s / 3600 | 0}h` : `${s / 86400 | 0}d`; };

export default function Devices() {
  const [dv, setDv] = useState<Dev[]>([]);
  const [err, setErr] = useState("");
  useEffect(() => {
    const load = () => api<{ devices: Dev[] }>("/api/dns/devices").then(d => { setDv(d.devices); setErr(""); }).catch(e => setErr(String(e?.message || e)));
    load(); const t = setInterval(load, 30000); return () => clearInterval(t);
  }, []);
  const active = dv.filter(d => d.last_query && Date.now() - d.last_query < 3600e3).length;

  return (
    <div className="ov">
      {err && <div className="panel ov-warn">{err}</div>}
      <div className="grid cols-3 ov-stats">
        <div className="stat"><span className="accent-bar" style={{ background: "var(--accent)" }} /><div className="stat-label">Devices seen</div><div className="stat-val">{fmt(dv.length)}</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--info)" }} /><div className="stat-label">Active · 1h</div><div className="stat-val">{fmt(active)}</div></div>
        <div className="stat"><span className="accent-bar" style={{ background: "var(--cyan)" }} /><div className="stat-label">Total queries</div><div className="stat-val">{fmt(dv.reduce((a, d) => a + d.queries, 0))}</div></div>
      </div>
      <div className="panel">
        <div className="panel-title"><span className="ic"><MonitorSmartphone size={13} /></span> Network devices</div>
        <table className="ov-tbl">
          <thead><tr><th>Device</th><th>Vendor</th><th>MAC</th><th>IF</th><th className="ov-num">Queries</th><th className="ov-num">Last</th></tr></thead>
          <tbody>
            {dv.map(d => (
              <tr key={d.id}>
                <td className="ov-name wide" title={d.addresses.map(a => a.ip).join(", ")}>{d.name}</td>
                <td className="dim" style={{ fontSize: 12, maxWidth: 160, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{d.vendor || "—"}</td>
                <td className="mono dim" style={{ fontSize: 11 }}>{d.hwaddr}</td>
                <td className="mono dim">{d.interface}</td>
                <td className="ov-num">{fmt(d.queries)}</td>
                <td className="ov-num dim">{ago(d.last_query)}</td>
              </tr>
            ))}
            {!dv.length && <tr><td colSpan={6} className="ov-empty">No devices recorded.</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  );
}
