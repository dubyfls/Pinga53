// SPDX-License-Identifier: AGPL-3.0-only
// Pinga53 — one shell for the whole sign-in journey (sign in, set password,
// enrol 2FA, recovery codes, loading, error). It is the dashboard shell in a
// locked state: the same sidebar + header chrome the operator lands in, a calm
// ops backdrop (dark field + faint signal-green field + the globe-in-hands
// motif), and a panel-material card at the centre. Signing in unlocks straight
// into the live console — no visual break.
import { useEffect, useState, type ReactNode } from "react";
import { BRAND } from "../brand";
import NegMawonBg from "./NegMawonBg";
import RuinBg from "./RuinBg";
import { LayoutDashboard, ShieldAlert, ScrollText, UserRound, Lock } from "lucide-react";

export function BrandMark({ size = 30 }: { size?: number }) {
  return (
    <svg className="brand-mark" width={size} height={size} viewBox="0 0 48 48" fill="none" aria-hidden="true" focusable="false">
      <circle cx="24" cy="22" r="13" stroke="var(--accent)" strokeWidth="1.6" />
      <ellipse cx="24" cy="22" rx="6.5" ry="13" stroke="rgba(165,205,235,0.5)" strokeWidth="1" />
      <line x1="11" y1="22" x2="37" y2="22" stroke="rgba(165,205,235,0.5)" strokeWidth="1" />
      <path d="M12 40 C14 30 20 30 24 34 C28 30 34 30 36 40" stroke="rgba(205,225,252,0.75)" strokeWidth="1.4" />
    </svg>
  );
}

const NAV = [
  { sec: "Operations", items: [{ label: "Overview", icon: LayoutDashboard }] },
  { sec: "Security", items: [{ label: "ScamWall", icon: ShieldAlert }] },
  { sec: "System", items: [{ label: "Audit Log", icon: ScrollText }, { label: "Account", icon: UserRound }] },
];

export type RailStep = { n: number; label: string };

export default function AuthShell({
  crumb, title, steps, active, wide, foot = true, bare = false, children,
}: {
  crumb: string;
  title: string;
  steps?: RailStep[];
  active?: number;
  wide?: boolean;
  foot?: boolean;
  bare?: boolean;
  children: ReactNode;
}) {
  const [now, setNow] = useState(new Date());
  useEffect(() => { const i = setInterval(() => setNow(new Date()), 1000); return () => clearInterval(i); }, []);

  return (
    <div className="app auth-app">
      <aside className="side">
        <div className="brand">
          <BrandMark />
          <div>
            <div className="brand-name" role="img" aria-label="Pinga53">PINGA<b>53</b></div>
            <div className="brand-sub">Resolver · ScamWall · Audit</div>
          </div>
        </div>
        <nav className="nav auth-nav" aria-hidden="true">
          {NAV.map(g => (
            <div key={g.sec}>
              <div className="nav-sec">{g.sec}</div>
              {g.items.map(it => {
                const Icon = it.icon;
                return (
                  <div key={it.label} className="nav-item">
                    <Icon size={16} strokeWidth={1.75} /><span>{it.label}</span>
                  </div>
                );
              })}
            </div>
          ))}
          <div className="nav-locked"><Lock size={12} /> sign in to continue</div>
        </nav>
        <div className="side-foot">
          {BRAND}<br />
          <span style={{ color: "var(--accent-dim)" }}>local-only</span>
          <span className="attrib">Built on Pi-hole FTL + Unbound</span>
        </div>
      </aside>

      <div className="main">
        <header className="hdr">
          <div>
            <div className="crumb">{crumb}</div>
            <h1>{title}</h1>
          </div>
          <div className="hdr-right">
            <div className="lock-pill"><span className="pulse" /> LOCKED</div>
            <div className="clock">{now.toISOString().slice(11, 19)} UTC</div>
          </div>
        </header>

        <div className={"auth-stage" + (bare ? " bare" : "")}>
          <div className="auth-field" aria-hidden="true" />
          <div className="auth-ruin" aria-hidden="true"><RuinBg /></div>
          <div className="auth-art" aria-hidden="true"><NegMawonBg /></div>

          {bare ? (
            <div className="auth-embed">{children}</div>
          ) : (
            <section className={"auth-card" + (wide ? " wide" : "")}>
              {steps && (
                <div className="auth-rail" aria-label="Setup progress">
                  {steps.map((s, i) => (
                    <span key={s.n} className={"st" + (active === i ? " active" : active !== undefined && active > i ? " done" : "")}>
                      <span className="n">{active !== undefined && active > i ? "✓" : s.n}</span>
                      <span className="lbl">{s.label}</span>
                    </span>
                  ))}
                </div>
              )}
              {children}
            </section>
          )}

          {foot && (
            <footer className="auth-foot">
              <div className="auth-def">
                <span><b>PINGA53</b> — local-first protective-DNS control plane.</span>
                <span><b>SCAMWALL</b> — scam-domain detection: RPZ firewall + anomaly scoring.</span>
                <span className="mission"><b>MISSION</b> — block the scam before the click, on hardware you own, with data you keep.</span>
              </div>
              <div className="auth-by">A solo project by<br /><b>Duplan DeCelestin Fils-Aime</b></div>
            </footer>
          )}
        </div>
      </div>
    </div>
  );
}
