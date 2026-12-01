import { CheckCircle2, Lock, LogIn, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { api, newLoginSession, oidcLoginEnabled, saveSession, type Session } from "../lib/session";
import { errorText } from "../lib/data";
import { absTime, label, relTime } from "../lib/format";
import { useAsync } from "../lib/hooks";
import { passwordError, required } from "../lib/validation";
import type { RouteState } from "../routes";
import { Callout, CopyText, DetailList, Loading } from "../ui/core";
import { QRCodeImage, TextField } from "../ui/fields";
import type { Navigate } from "../ui/context";

export type LoginNotice = { message: string; tone: "ok" | "error" };

function AuthLayout(props: { children?: unknown }) {
  return (
    <div className="auth">
      <aside className="auth-side">
        <div className="brand">
          <span className="brand-mark"><ShieldCheck size={18} aria-hidden="true" /></span>
          <span className="brand-name">Certhub</span>
        </div>
        <div>
          <h2>Certificates for every application, renewed before they expire.</h2>
          <ul>
            <li><CheckCircle2 size={16} aria-hidden="true" />ACME and Vault PKI issuers</li>
            <li><CheckCircle2 size={16} aria-hidden="true" />DNS-01 validation with Cloudflare and ArvanCloud</li>
            <li><CheckCircle2 size={16} aria-hidden="true" />Every private-key read is in the audit log</li>
          </ul>
        </div>
        <span />
      </aside>
      <main className="auth-main">
        <div className="auth-card">{props.children}</div>
      </main>
    </div>
  );
}

function loginErrorText(result: any) {
  const code = result.error?.code;
  if (code === "invalid_credentials") return "The email or the password is not correct.";
  if (code === "password_2fa_required") return "Your account uses two-factor sign-in. Enter the 6-digit code from your authenticator app.";
  if (code === "invalid_2fa_code") return "The two-factor code is not correct or it expired. Enter the new code.";
  if (code === "user_not_provisioned") return "Your account is not set up in Certhub. Contact an admin.";
  if (code === "user_disabled") return "Your account is disabled. Contact an admin.";
  if (code === "rate_limited") return `Too many attempts. Wait${result.retryAfter ? ` ${result.retryAfter} seconds` : " a moment"} and try again.`;
  if (code === "password_auth_disabled") return "Password sign-in is turned off on this server.";
  return errorText(result);
}

export function LoginPage(props: { onLogin: (session: Session) => void; notice?: LoginNotice }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [error, setError] = useState(props.notice?.tone === "error" ? props.notice.message : "");
  const [info, setInfo] = useState(props.notice?.tone === "ok" ? props.notice.message : "");
  const [needCode, setNeedCode] = useState(false);
  const [passwordDisabled, setPasswordDisabled] = useState(false);
  const [pending, setPending] = useState(false);
  const [forcedSetup, setForcedSetup] = useState<any>(undefined);
  const showOIDC = oidcLoginEnabled();
  useEffect(() => {
    setError(props.notice?.tone === "error" ? props.notice.message : "");
    setInfo(props.notice?.tone === "ok" ? props.notice.message : "");
  }, [props.notice?.message]);
  const store = (result: any) => {
    const session = newLoginSession(result.data, result);
    saveSession(session);
    props.onLogin(session);
  };
  const submit = async (e: Event) => {
    e.preventDefault();
    setPending(true);
    setInfo("");
    const result = await api<any>("/v1/auth/login", undefined, { method: "POST", body: JSON.stringify({ email, password, totp_code: totp || undefined }) });
    setPending(false);
    if (result.data) {
      if (result.data.status === "password_2fa_setup_required") {
        setForcedSetup(result.data);
        setTotp("");
        setError("");
        return;
      }
      return store(result);
    }
    const code = result.error?.code;
    if (code === "password_2fa_required") setNeedCode(true);
    if (code === "invalid_2fa_code") {
      setTotp("");
      setNeedCode(true);
    }
    if (code === "password_auth_disabled") setPasswordDisabled(true);
    setError(loginErrorText(result));
  };
  const confirmSetup = async (e: Event) => {
    e.preventDefault();
    setPending(true);
    const result = await api<any>("/v1/auth/password-2fa/login-setup/confirm", undefined, { method: "POST", body: JSON.stringify({ setup_token: forcedSetup?.password_2fa_setup_token, totp_code: totp }) });
    setPending(false);
    if (result.data) store(result);
    else setError(loginErrorText(result));
  };
  if (forcedSetup) {
    return (
      <AuthLayout>
        <form className="auth-card" onSubmit={confirmSetup}>
          <h1>Set up two-factor sign-in</h1>
          <p className="page-sub">This server requires a second factor. Scan the QR code with an authenticator app, then enter the 6-digit code.</p>
          {forcedSetup.password_2fa?.provisioning_uri ? <QRCodeImage value={forcedSetup.password_2fa.provisioning_uri} /> : null}
          {forcedSetup.password_2fa?.secret ? <div className="field"><span className="help">Or enter this secret by hand</span><CopyText value={forcedSetup.password_2fa.secret} label="secret" /></div> : null}
          <TextField label="Two-factor code" value={totp} onChange={(v) => setTotp(v.replace(/\D/g, ""))} mono inputMode="numeric" autoComplete="one-time-code" maxLength={6} autoFocus />
          {error ? <Callout tone="bad" title={error} /> : null}
          <button type="submit" className="btn primary block" disabled={!totp || pending}><Lock size={15} aria-hidden="true" />Confirm and sign in</button>
          <button type="button" className="btn ghost block" onClick={() => { setForcedSetup(undefined); setTotp(""); setError(""); }}>Back</button>
        </form>
      </AuthLayout>
    );
  }
  return (
    <AuthLayout>
      <form className="auth-card" onSubmit={submit}>
        <div className="brand">
          <span className="brand-mark"><ShieldCheck size={18} aria-hidden="true" /></span>
          <span className="brand-name">Certhub</span>
        </div>
        <h1>Sign in</h1>
        <p className="page-sub">{showOIDC ? "Use your company SSO or your Certhub password." : "Use your Certhub email and password."}</p>
        {info ? <Callout tone="ok" title={info} /> : null}
        {showOIDC ? (
          <>
            <button type="button" className="btn block" onClick={() => (window.location.href = "/v1/auth/oidc/login")}><LogIn size={16} aria-hidden="true" />Continue with SSO</button>
            {passwordDisabled ? null : <div className="divider">or with a password</div>}
          </>
        ) : null}
        {passwordDisabled ? null : (
          <>
            <TextField label="Email" type="email" value={email} onChange={setEmail} autoComplete="username" autoFocus />
            <TextField label="Password" type="password" value={password} onChange={setPassword} autoComplete="current-password" />
            <TextField
              key={needCode ? "code-needed" : "code"}
              label="Two-factor code"
              optional={!needCode}
              value={totp}
              onChange={(v) => setTotp(v.replace(/\D/g, ""))}
              mono
              inputMode="numeric"
              autoComplete="one-time-code"
              maxLength={6}
              autoFocus={needCode}
              help="Enter it only if two-factor sign-in is on for your account."
            />
          </>
        )}
        {error ? <Callout tone="bad" title={error} /> : null}
        {passwordDisabled ? null : <button type="submit" className="btn primary block" disabled={pending || !email || !password}><Lock size={15} aria-hidden="true" />{pending ? "Signing in…" : "Sign in"}</button>}
        {passwordDisabled ? null : <p className="help" style={{ textAlign: "center" }}>Forgot the password? Ask an admin for a reset link.</p>}
      </form>
    </AuthLayout>
  );
}

export function SignupPage(props: { route: RouteState; navigate: Navigate; onDone: (message: string) => void }) {
  const token = props.route.query.get("invite") || "";
  const preview = useAsync<{ invite: any }>(undefined, token ? `/v1/auth/user-invites/${encodeURIComponent(token)}` : "", [token]);
  const invite = preview.data?.invite;
  const [step, setStep] = useState<"profile" | "password" | "totp">("profile");
  const [displayName, setDisplayName] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [provisioning, setProvisioning] = useState<any>(undefined);
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  const profileError = required(displayName, "display_name");
  const pwError = passwordError(password, confirmPassword);
  const submitPassword = async (e: Event) => {
    e.preventDefault();
    if (pwError) return setError(pwError);
    setPending(true);
    const result = await api<any>(`/v1/auth/user-invites/${encodeURIComponent(token)}/signup`, undefined, { method: "POST", body: JSON.stringify({ display_name: displayName, password }) });
    setPending(false);
    if (result.error) return setError(errorText(result));
    if (result.data?.status === "password_2fa_required") {
      setProvisioning(result.data.password_2fa);
      setStep("totp");
      setError("");
      return;
    }
    props.onDone("Signup is complete. Sign in with your new password.");
    props.navigate("/", true);
  };
  const confirm2FA = async (e: Event) => {
    e.preventDefault();
    if (!totp) return setError("totp_code is required");
    setPending(true);
    const result = await api<any>(`/v1/auth/user-invites/${encodeURIComponent(token)}/signup/confirm-2fa`, undefined, { method: "POST", body: JSON.stringify({ totp_code: totp }) });
    setPending(false);
    if (result.error) return setError(errorText(result));
    props.onDone("Signup is complete. Sign in with your new password.");
    props.navigate("/", true);
  };
  if (!token) return <AuthLayout><h1>Invite link</h1><Callout tone="bad" title="The invite token is missing">Open the full link from the invite message.</Callout></AuthLayout>;
  return (
    <AuthLayout>
      <h1>Join Certhub</h1>
      {preview.loading ? <Loading /> : preview.error ? <Callout tone="bad" title="This invite is not valid">{errorText(preview)}</Callout> : (
        <form className="auth-card" onSubmit={step === "totp" ? confirm2FA : step === "password" ? submitPassword : (e: Event) => { e.preventDefault(); if (!profileError) setStep("password"); }}>
          <div className="stepper" aria-label="Signup steps">
            <span className={step === "profile" ? "on" : ""}>1. Profile</span>
            <span className={step === "password" ? "on" : ""}>2. Password</span>
            {invite?.password_2fa_required ? <span className={step === "totp" ? "on" : ""}>3. Two-factor</span> : null}
          </div>
          <DetailList compact rows={[["Email", invite?.email], ["Role", label(invite?.global_role)], ["Expires", invite?.expires_at ? `${relTime(invite.expires_at)} (${absTime(invite.expires_at)})` : null]]} />
          {step === "profile" ? (
            <>
              <TextField label="Display name" value={displayName} onChange={setDisplayName} autoFocus />
              <button type="submit" className="btn primary block" disabled={Boolean(profileError)}>Next</button>
            </>
          ) : null}
          {step === "password" ? (
            <>
              <TextField label="Password" type="password" value={password} onChange={setPassword} autoComplete="new-password" help="At least 12 characters." autoFocus />
              <TextField label="Confirm password" type="password" value={confirmPassword} onChange={setConfirmPassword} autoComplete="new-password" error={confirmPassword && password !== confirmPassword ? "The passwords are not the same" : ""} />
              <div className="row">
                <button type="button" className="btn" onClick={() => setStep("profile")}>Back</button>
                <button type="submit" className="btn primary" disabled={Boolean(pwError) || pending}>{invite?.password_2fa_required ? "Set up two-factor" : "Complete signup"}</button>
              </div>
            </>
          ) : null}
          {step === "totp" ? (
            <>
              <p className="page-sub">Scan the QR code with an authenticator app, then enter the 6-digit code.</p>
              {provisioning?.provisioning_uri ? <QRCodeImage value={provisioning.provisioning_uri} /> : null}
              {provisioning?.secret ? <div className="field"><span className="help">Or enter this secret by hand</span><CopyText value={provisioning.secret} label="secret" /></div> : null}
              <TextField label="Two-factor code" value={totp} onChange={(v) => setTotp(v.replace(/\D/g, ""))} mono inputMode="numeric" autoComplete="one-time-code" maxLength={6} autoFocus />
              <div className="row">
                <button type="button" className="btn" onClick={() => setStep("password")}>Back</button>
                <button type="submit" className="btn primary" disabled={!totp || pending}>Confirm</button>
              </div>
            </>
          ) : null}
          {error ? <Callout tone="bad" title={error} /> : null}
        </form>
      )}
    </AuthLayout>
  );
}

export function ResetPasswordPage(props: { route: RouteState; navigate: Navigate; onDone: (message: string) => void }) {
  const token = props.route.query.get("token") || "";
  const preview = useAsync<{ password_reset: any }>(undefined, token ? `/v1/auth/password-resets/${encodeURIComponent(token)}` : "", [token]);
  const reset = preview.data?.password_reset;
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  const pwError = passwordError(password, confirmPassword);
  const submit = async (e: Event) => {
    e.preventDefault();
    if (pwError) return setError(pwError);
    setPending(true);
    const result = await api<any>(`/v1/auth/password-resets/${encodeURIComponent(token)}`, undefined, { method: "POST", body: JSON.stringify({ password }) });
    setPending(false);
    if (result.error) return setError(errorText(result));
    props.onDone("The password is reset. Sign in with your new password.");
    props.navigate("/", true);
  };
  return (
    <AuthLayout>
      <h1>Set a new password</h1>
      {!token ? <Callout tone="bad" title="The reset token is missing">Open the full link that the admin sent.</Callout> :
        preview.loading ? <Loading /> :
          preview.error ? <Callout tone="bad" title="This reset link is not valid">{errorText(preview)}</Callout> : (
            <form className="auth-card" onSubmit={submit}>
              <DetailList compact rows={[["Email", reset?.email], ["Expires", reset?.expires_at ? `${relTime(reset.expires_at)} (${absTime(reset.expires_at)})` : null]]} />
              <TextField label="New password" type="password" value={password} onChange={setPassword} autoComplete="new-password" help="At least 12 characters." autoFocus />
              <TextField label="Confirm password" type="password" value={confirmPassword} onChange={setConfirmPassword} autoComplete="new-password" error={confirmPassword && password !== confirmPassword ? "The passwords are not the same" : ""} />
              {error ? <Callout tone="bad" title={error} /> : null}
              <div className="row">
                <button type="button" className="btn" onClick={() => props.navigate("/")}>Back</button>
                <button type="submit" className="btn primary" disabled={Boolean(pwError) || pending}>Reset password</button>
              </div>
            </form>
          )}
    </AuthLayout>
  );
}

