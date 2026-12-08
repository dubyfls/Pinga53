// SPDX-License-Identifier: AGPL-3.0-only
// Settings — node & service status. Read-only health of the engines this node
// runs; account/security changes live under Account.
import { useEffect, useState } from "react";
import { api } from "../security/api";
import { Settings as Cog, Server } from "lucide-react";

type Services = { services: Record<string, { unit: string; state: string; active: boolean }> };
const LABEL: Record<string, string> = {
  resolver: "Resolver (Unbound)", dns_engine: "DNS engine", firewall: "Firewall (nftables)",
  ids: "IDS / IPS (Suricata)", vpn: "VPN (WireGuard)", fail2ban: "fail2ban", dashboard: "Dashboard",
};

export default function Settings() {
  const [svc, setSvc] = useState<Services | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    const load = () => api<Services>("/api/net/services").then(d => { setSvc(d); setErr(""); }).catch(e => setErr(String(e?.message || e)));
    load(); const t = setInterval(load, 15000); return () => clearInterval(t);
  }, []);
  const entries = Object.entries(svc?.services ?? {});

  return (
    <div className="ov">
      {err && <div className="panel ov-warn">{err}</div>}
      <div className="panel">
        <div className="panel-title"><span className="ic"><Server size={13} /></span> Node services</div>
        <div className="set-grid">
          {entries.map(([k, v]) => (
            <div className="set-svc" key={k}>
              <span className={"dot " + (v.active ? "green" : v.state === "inactive" ? "off" : "red")} />
              <span className="set-name">{LABEL[k] ?? k}</span>
              <span className={"set-state " + (v.active ? "on" : "off")}>{v.state}</span>
            </div>
          ))}
          {!entries.length && <div className="ov-empty">Loading services…</div>}
        </div>
      </div>
      <div className="panel">
        <div className="panel-title"><span className="ic"><Cog size={13} /></span> About this node</div>
        <div className="ov-kv"><span>Platform</span><b>Pinga53 · local-first protective DNS</b></div>
        <div className="ov-kv"><span>Enforcement</span><b>Unbound RPZ + nftables</b></div>
        <div className="ov-kv"><span>Data</span><b>on this machine only</b></div>
        <div className="ov-kv"><span>Attribution</span><b className="dim">Built on Pi-hole FTL + Unbound</b></div>
        <div className="set-note">Account password and two-factor settings are managed under <b>Account</b>.</div>
      </div>
    </div>
  );
}
