// SPDX-License-Identifier: AGPL-3.0-only
// Pinga53 — operator sign-in, rendered embedded in the locked dashboard shell.
// Two steps: credentials first; if the account has 2FA the server replies
// "Authenticator code required" and we move to a code-only step (authenticator
// or a recovery code). The password is never re-shown on the code step.
import { useState } from "react";
import { authStore } from "../security/authStore";
import AuthShell from "../components/AuthShell";
import { TriangleAlert } from "lucide-react";

export default function Login({ onAuthed }: { onAuthed: () => void }) {
  const [stage, setStage] = useState<"creds" | "code">("creds");
  const [username, setU] = useState("");
  const [password, setP] = useState("");
  const [code, setCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  async function submitCreds(e: React.FormEvent) {
    e.preventDefault(); setErr(""); setBusy(true);
    try {
      await authStore.login(username, password);
      onAuthed();
    } catch (e: any) {
      const msg = String(e.message || e);
      // Server signals the second step with this exact detail (no failure recorded).
      if (/code required/i.test(msg) || /authenticator code required/i.test(msg)) {
        setStage("code"); setErr("");
      } else {
        setErr(msg);
      }
    } finally { setBusy(false); }
  }

  async function submitCode(e: React.FormEvent) {
    e.preventDefault(); setErr(""); setBusy(true);
    try {
      await authStore.login(username, password, useRecovery ? { recovery_code: code.trim() } : { totp: code });
      onAuthed();
    } catch (e: any) {
      setErr(String(e.message || e));
    } finally { setBusy(false); }
  }

  function back() { setStage("creds"); setCode(""); setErr(""); setUseRecovery(false); }

  return (
    <AuthShell crumb="PINGA53 / SIGN IN" title="Sign In" bare>
      {stage === "creds" ? (
        <form onSubmit={submitCreds}>
          <div className="auth-head">
            <div className="auth-eyebrow">▸ Operator sign-in</div>
            <p className="auth-note">Sign in to the local control plane.</p>
          </div>
          <label className="lf">
            <span>Operator</span>
            <input value={username} onChange={e => setU(e.target.value)} autoFocus autoComplete="username" />
          </label>
          <label className="lf">
            <span>Passphrase</span>
            <input type="password" value={password} onChange={e => setP(e.target.value)} autoComplete="current-password" />
          </label>
          {err && <div className="login-err"><TriangleAlert size={14} /> <span>{err}</span></div>}
          <button className="login-btn" disabled={busy || !username || !password}>{busy ? "CHECKING…" : "CONTINUE"}</button>
          <div className="auth-sub">Session is local-only — nothing leaves this machine.</div>
        </form>
      ) : (
        <form onSubmit={submitCode}>
          <div className="auth-head">
            <div className="auth-eyebrow">▸ Two-factor</div>
            <p className="auth-note">
              Signed in as <b>{username}</b>. {useRecovery ? "Enter one of your recovery codes." : "Enter the 6-digit code from your authenticator app."}
            </p>
          </div>
          <label className="lf">
            <span>{useRecovery ? "Recovery code" : "Authenticator code"}</span>
            <input
              value={code}
              onChange={e => setCode(useRecovery ? e.target.value : e.target.value.replace(/\D/g, ""))}
              inputMode={useRecovery ? "text" : "numeric"}
              autoComplete="one-time-code"
              placeholder={useRecovery ? "xxxxxxxx" : "000000"}
              maxLength={useRecovery ? 32 : 8}
              autoFocus
            />
          </label>
          {err && <div className="login-err"><TriangleAlert size={14} /> <span>{err}</span></div>}
          <button className="login-btn" disabled={busy || code.length < 6}>{busy ? "VERIFYING…" : "VERIFY"}</button>
          <div className="auth-actions">
            <button type="button" className="link-btn" onClick={back}>← Back</button>
            <button type="button" className="link-btn" onClick={() => { setUseRecovery(v => !v); setCode(""); setErr(""); }}>
              {useRecovery ? "Use authenticator code" : "Use a recovery code"}
            </button>
          </div>
        </form>
      )}
    </AuthShell>
  );
}
