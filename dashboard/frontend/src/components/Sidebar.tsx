// SPDX-License-Identifier: AGPL-3.0-only
// Pinga53 — left side navigation (full SOC console). Neutral terms only
// ("Resolver", "DNS Intelligence"); a single Pi-hole attribution sits in foot.
import { BRAND } from "../brand";
import { BrandMark } from "./AuthShell";
import {
  LayoutDashboard, Globe, ListTree, ShieldBan, Users, ShieldAlert,
  Flame, Radar, Lock, Network, MonitorSmartphone, ScrollText,
  Settings as Cog, UserRound,
} from "lucide-react";

export type View =
  | "overview" | "dns" | "records" | "querylog" | "blocklists" | "clients"
  | "scamwall" | "firewall" | "clambot" | "threats" | "ids" | "vpn" | "zones" | "devices"
  | "audit" | "settings" | "account";

const NAV: { sec: string; items: { id: View; label: string; icon: any }[] }[] = [
  { sec: "Operations", items: [
    { id: "overview",   label: "Overview",         icon: LayoutDashboard },
  ]},
  { sec: "DNS", items: [
    { id: "dns",        label: "DNS Intelligence", icon: Globe },
    { id: "records",    label: "Network Resolution", icon: Network },
    { id: "querylog",   label: "Query Log",        icon: ListTree },
    { id: "blocklists", label: "Blocklists",       icon: ShieldBan },
    { id: "clients",    label: "Clients",          icon: Users },
  ]},
  { sec: "Security", items: [
    { id: "scamwall",   label: "ScamWall",         icon: ShieldAlert },
    { id: "firewall",   label: "Firewall",         icon: Flame },
    { id: "clambot",    label: "ClamBot",          icon: ShieldBan },
    { id: "threats",    label: "Threats",          icon: Radar },
    { id: "ids",        label: "IDS / IPS",        icon: Radar },
    { id: "vpn",        label: "VPN",              icon: Lock },
    { id: "zones",      label: "Zones",            icon: Network },
    { id: "devices",    label: "Devices",          icon: MonitorSmartphone },
  ]},
  { sec: "System", items: [
    { id: "audit",      label: "Audit Log",        icon: ScrollText },
    { id: "settings",   label: "Settings",         icon: Cog },
    { id: "account",    label: "Account",          icon: UserRound },
  ]},
];

export default function Sidebar({ view, setView }: { view: View; setView: (v: View) => void }) {
  return (
    <aside className="side">
      <div className="brand">
        <BrandMark />
        <div>
          <div className="brand-name">PINGA<b>53</b></div>
          <div className="brand-sub">DNS · Firewall · Threats</div>
        </div>
      </div>
      <nav className="nav">
        {NAV.map(group => (
          <div key={group.sec}>
            <div className="nav-sec">{group.sec}</div>
            {group.items.map(it => {
              const Icon = it.icon;
              return (
                <div key={it.id}
                     className={"nav-item" + (view === it.id ? " active" : "")}
                     onClick={() => setView(it.id)}>
                  <Icon size={16} strokeWidth={1.75} />
                  <span>{it.label}</span>
                </div>
              );
            })}
          </div>
        ))}
      </nav>
      <div className="side-foot">
        {BRAND}<br />
        <span style={{ color: "var(--accent-dim)" }}>local-only</span>
        <span className="attrib">Built on Pi-hole FTL + Unbound</span>
      </div>
    </aside>
  );
}
