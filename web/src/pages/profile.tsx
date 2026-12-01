import { ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "../lib/session";
import { emptyToUndefined, errorText } from "../lib/data";
import { identityText, label } from "../lib/format";
import type { PageProps } from "../routes";
import { Badge, Callout, Card, CopyText, DetailList, PageHeader, RoleBadge, StatusBadge, Tabs } from "../ui/core";
import { QRCodeImage, TextField } from "../ui/fields";

type ProfileTab = "overview" | "security";

function profileTabPath(tab: ProfileTab) {
  return tab === "overview" ? "/profile" : `/profile?tab=${tab}`;
}

export function ProfilePage(props: PageProps) {
  const identity = props.session.identity as any;
  const identityKnown = Boolean(identity?.id);
  const isUser = Boolean(identity?.email);
  const passwordCapabilityKnown = identityKnown && (!isUser || Object.prototype.hasOwnProperty.call(identity || {}, "password_login_enabled"));
  const hasPasswordLogin = isUser && identity?.password_login_enabled === true;
  const rawTab = props.route.query.get("tab") || "overview";
  const requestedTab: ProfileTab = rawTab === "security" ? "security" : "overview";
  const activeTab: ProfileTab = requestedTab === "security" && passwordCapabilityKnown && !hasPasswordLogin ? "overview" : requestedTab;
  const showSecurity = hasPasswordLogin || !identityKnown || (isUser && !passwordCapabilityKnown);
  useEffect(() => {
    if (rawTab === activeTab) return;
    props.navigate(profileTabPath(activeTab), true);
  }, [rawTab, activeTab]);
  return (
    <>
      <PageHeader
        title={identity?.display_name || identityText(identity) || "Profile"}
        badges={identity?.global_role ? <RoleBadge role={identity.global_role} /> : null}
        sub={identity?.email}
      />
      <Tabs
        ariaLabel="Profile sections"
        value={activeTab}
        onChange={(tab) => props.navigate(profileTabPath(tab))}
        tabs={[{ id: "overview", label: "Overview" }, ...(showSecurity ? [{ id: "security" as ProfileTab, label: "Security" }] : [])]}
      />
      {activeTab === "security" && isUser ? <Password2FASection {...props} /> : (
        <Card title="Account" flush>
          <DetailList rows={[
            ["Identity type", isUser ? "User" : identity?.name ? "Application" : "Unknown"],
            identity?.email ? ["Email", identity.email] : null,
            identity?.name ? ["Name", <span className="mono">{identity.name}</span>] : null,
            ["Display name", identity?.display_name || ""],
            identity?.global_role ? ["Global role", label(identity.global_role)] : null,
            identity?.status ? ["Status", <StatusBadge status={identity.status} />] : null,
            isUser ? ["Password 2FA", identity?.password_2fa_enabled ? <Badge tone="ok">Enabled</Badge> : "Not set up"] : null
          ]} />
        </Card>
      )}
    </>
  );
}

function Password2FASection(props: PageProps) {
  const identity = props.session.identity as any;
  const enabled = identity?.password_2fa_enabled === true;
  const disableAllowed = identity?.password_2fa_disable_allowed === true;
  const [provisioning, setProvisioning] = useState<any>(undefined);
  const [totp, setTotp] = useState("");
  const [password, setPassword] = useState("");
  const [pending, setPending] = useState(false);
  const start = async () => {
    setPending(true);
    const result = await api<any>("/v1/auth/password-2fa/setup", props.session, { method: "POST" });
    setPending(false);
    if (result.data) {
      setProvisioning(result.data);
      props.notify("Scan the QR code or save the secret now. The UI does not keep it.", "info");
    } else props.notify(errorText(result), "error");
  };
  const confirm = async (e: Event) => {
    e.preventDefault();
    setPending(true);
    const result = await api("/v1/auth/password-2fa/confirm", props.session, { method: "POST", body: JSON.stringify({ totp_code: totp }) });
    setPending(false);
    if (result.error) return props.notify(errorText(result), "error");
    props.notify("Two-factor sign-in is on", "ok");
    setProvisioning(undefined);
    setTotp("");
    await props.refreshIdentity();
  };
  const disable = async (e: Event) => {
    e.preventDefault();
    setPending(true);
    const result = await api("/v1/auth/password-2fa", props.session, { method: "DELETE", body: JSON.stringify(emptyToUndefined({ password, totp_code: totp })) });
    setPending(false);
    if (result.error) return props.notify(errorText(result), "error");
    props.notify("Two-factor sign-in is off", "ok");
    setTotp("");
    setPassword("");
    await props.refreshIdentity();
  };
  return (
    <div className="grid halves">
      <Card title="Two-factor sign-in" sub="A code from an authenticator app, in addition to the password." action={enabled ? <Badge tone="ok">Enabled</Badge> : <Badge>Not set up</Badge>}>
        {!enabled && !provisioning ? (
          <div className="stack" style={{ gap: 12 }}>
            <p className="subtle">Set up an authenticator app, for example on your phone. After that, you enter a 6-digit code at each password sign-in.</p>
            <div><button type="button" className="btn primary" disabled={pending} onClick={() => void start()}><ShieldCheck size={15} aria-hidden="true" />Set up</button></div>
          </div>
        ) : null}
        {!enabled && provisioning ? (
          <form className="stack" style={{ gap: 12 }} onSubmit={confirm}>
            <p className="subtle">Scan the QR code with the authenticator app. Then enter the 6-digit code that the app shows.</p>
            {provisioning.provisioning_uri ? <QRCodeImage value={provisioning.provisioning_uri} /> : null}
            <DetailList compact rows={[
              ["Issuer", provisioning.issuer],
              ["Account", provisioning.account_label],
              ["Secret", provisioning.secret ? <CopyText value={provisioning.secret} label="secret" /> : null]
            ]} />
            <TextField label="Two-factor code" value={totp} onChange={(v) => setTotp(v.replace(/\D/g, ""))} mono inputMode="numeric" autoComplete="one-time-code" maxLength={6} autoFocus />
            <div className="row">
              <button type="button" className="btn" onClick={() => { setProvisioning(undefined); setTotp(""); }}>Cancel</button>
              <button type="submit" className="btn primary" disabled={!totp || pending}>Confirm</button>
            </div>
          </form>
        ) : null}
        {enabled && disableAllowed ? (
          <form className="stack" style={{ gap: 12 }} onSubmit={disable}>
            <p className="subtle">To turn off two-factor sign-in, enter your password and a current code.</p>
            <TextField label="Password" type="password" value={password} onChange={setPassword} autoComplete="current-password" />
            <TextField label="Two-factor code" value={totp} onChange={(v) => setTotp(v.replace(/\D/g, ""))} mono inputMode="numeric" autoComplete="one-time-code" maxLength={6} />
            <div><button type="submit" className="btn danger-outline" disabled={pending || !password || !totp}>Turn off</button></div>
          </form>
        ) : null}
        {enabled && !disableAllowed ? <Callout title="Required by the server policy">The server requires two-factor sign-in for passwords. You cannot turn it off from your profile.</Callout> : null}
      </Card>
    </div>
  );
}
