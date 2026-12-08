// SPDX-License-Identifier: AGPL-3.0-only
// Honest "engine not connected" page for sections whose backend engine is not
// installed on this box (IDS/IPS, VPN). It reports the real systemd state and
// lists what will appear once the engine is present — it never shows fake data.
import { useEffect, useState } from "react";
import { api } from "../security/api";
import { PlugZap, CheckCircle2, CircleSlash } from "lucide-react";

type Services = { services: Record<string, { unit: string; state: string; active: boolean }> };

export default function NotConnected({ unit, title, blurb, capabilities }:
  { unit: string; title: string; blurb: string; capabilities: string[] }) {
  const [state, setState] = useState<string>("…");
  const [active, setActive] = useState(false);
  useEffect(() => {
    api<Services>("/api/net/services").then(d => {
      const svc = Object.values(d.services).find(s => s.unit === unit);
      if (svc) { setState(svc.state); setActive(svc.active); }
      else setState("absent");
    }).catch(() => setState("unknown"));
  }, [unit]);

  return (
    <div className="nc">
      <div className="panel nc-card">
        <div className="nc-icon">{active ? <CheckCircle2 size={34} color="var(--accent)" /> : <PlugZap size={34} color="var(--accent-dim)" />}</div>
        <div className="nc-title">{title}</div>
        <div className={"nc-state " + (active ? "on" : "off")}>
          {active ? <>engine <b>{unit}</b> active — wiring pending</> : <><CircleSlash size={13} /> engine <b>{unit}</b>: {state}</>}
        </div>
        <p className="nc-blurb">{blurb}</p>
        <div className="nc-cap-h">Planned signals</div>
        <ul className="nc-cap">
          {capabilities.map((c, i) => <li key={i}>{c}</li>)}
        </ul>
        <div className="nc-foot">Not installed on this node. No data is shown rather than placeholder values.</div>
      </div>
    </div>
  );
}
