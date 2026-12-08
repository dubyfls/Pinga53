// SPDX-License-Identifier: AGPL-3.0-only
// Pinga53 — app shell. Gated: no token => Login; else the dashboard.
import { useEffect, useState } from "react";
import Sidebar, { View } from "./components/Sidebar";
import Header from "./components/Header";
import Overview from "./pages/Overview";
import ScamWall from "./pages/ScamWall";
import Audit from "./pages/Audit";
import Login from "./pages/Login";
import ForcePassword from "./pages/ForcePassword";
import MfaSetup from "./pages/MfaSetup";
import AccountPage from "./pages/Account";
import DnsIntel from "./pages/DnsIntel";
import DnsRecords from "./pages/DnsRecords";
import QueryLog from "./pages/QueryLog";
import Blocklists from "./pages/Blocklists";
import Clients from "./pages/Clients";
import Firewall from "./pages/Firewall";
import Threats from "./pages/Threats";
import Zones from "./pages/Zones";
import Devices from "./pages/Devices";
import Settings from "./pages/Settings";
import NotConnected from "./pages/NotConnected";
import AuthShell from "./components/AuthShell";
import { flowState } from "./security/api";
import { authStore } from "./security/authStore";
import { TriangleAlert } from "lucide-react";

export default function App() {
  const [authed, setAuthed] = useState(authStore.isAuthed());
  const [view, setView] = useState<View>("overview");
  const [step, setStep] = useState<"checking" | "password" | "mfa" | "ok">("checking");
  const [flowErr, setFlowErr] = useState("");

  async function recheck() {
    setFlowErr("");
    try { setStep((await flowState()).step); }
    catch (e: any) { setFlowErr(String(e.message || e)); }
  }
  useEffect(() => { if (authed) recheck(); }, [authed]);

  if (!authed) return <Login onAuthed={() => { setStep("checking"); setAuthed(true); }} />;
  if (flowErr) return (
    <AuthShell crumb="PINGA53 / SIGN IN" title="Sign In">
      <div className="auth-head">
        <div className="auth-eyebrow">▸ Session</div>
        <p className="auth-note">Couldn't load your session state.</p>
      </div>
      <div className="login-err"><TriangleAlert size={14} /> <span>{flowErr}</span></div>
      <button className="login-btn" onClick={recheck}>RETRY</button>
      <button type="button" className="link-btn" onClick={() => { authStore.logout(); setAuthed(false); }}>Sign out</button>
    </AuthShell>);
  if (step === "checking") return (
    <AuthShell crumb="PINGA53 / SIGN IN" title="Signing In">
      <div className="auth-head"><div className="auth-eyebrow">▸ Operator sign-in</div></div>
      <div className="auth-wait"><span className="pulse" /> Checking session…</div>
    </AuthShell>);
  if (step === "password") return <ForcePassword onDone={recheck} />;
  if (step === "mfa") return <MfaSetup onDone={recheck} />;

  return (
    <div className="app">
      <Sidebar view={view} setView={setView} />
      <div className="main">
        <Header view={view} connected={true}
                user={authStore.user() || undefined}
                onLogout={() => { authStore.logout(); setAuthed(false); }} />
        {view === "overview"   ? <Overview />
          : view === "dns"        ? <DnsIntel />
          : view === "records"    ? <DnsRecords />
          : view === "querylog"   ? <QueryLog />
          : view === "blocklists" ? <Blocklists />
          : view === "clients"    ? <Clients />
          : view === "scamwall"   ? <ScamWall />
          : view === "firewall"   ? <Firewall />
          : view === "threats"    ? <Threats />
          : view === "zones"      ? <Zones />
          : view === "devices"    ? <Devices />
          : view === "ids"        ? <NotConnected unit="suricata" title="IDS / IPS"
                                       blurb="Intrusion detection and prevention. When a Suricata (or equivalent) sensor is installed and pointed at this console, live alerts, signatures, and flow records appear here."
                                       capabilities={["Signature + anomaly alerts", "Flow / session records", "Per-rule hit counts", "Drop vs. alert mode"]} />
          : view === "vpn"        ? <NotConnected unit="wg-quick@wg0" title="VPN"
                                       blurb="WireGuard tunnel overview. Once a WireGuard interface is configured, peers, handshakes, and transfer counters surface here."
                                       capabilities={["Peer list + last handshake", "Rx / Tx per peer", "Allowed IPs / routes", "Endpoint reachability"]} />
          : view === "audit"      ? <Audit />
          : view === "settings"   ? <Settings />
          : view === "account"    ? <AccountPage />
          : <Overview />}
      </div>
    </div>
  );
}
