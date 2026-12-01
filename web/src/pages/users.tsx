import { Check, Copy, KeyRound, Pencil, ShieldCheck, UserPlus } from "lucide-react";
import { useEffect, useState } from "react";
import { api, isAdmin } from "../lib/session";
import { blockingError, copyText, errorText, initialLoading, mutate } from "../lib/data";
import { absDate, absTime, initials, label, relTime } from "../lib/format";
import { useAsync, usePagedList } from "../lib/hooks";
import { required, validateField } from "../lib/validation";
import type { PageProps } from "../routes";
import { Avatar, Badge, Callout, Card, DetailList, ErrorBox, Link, Loading, PageHeader, RefreshButton, RoleBadge, StatusBadge } from "../ui/core";
import { FormSection, RadioCards, SelectField, TextField } from "../ui/fields";
import { Modal } from "../ui/overlay";
import { DataTable, type Column } from "../ui/table";
import { ForbiddenPage } from "./common";
import { grantColumns } from "./applications";

// The server can return a relative invite or reset link when it has no public
// URL. Show and copy a full link that the admin can send.
function absoluteLink(link: string) {
  try {
    return new URL(link, window.location.origin).toString();
  } catch {
    return link;
  }
}

function signInMethods(user: any) {
  const methods: string[] = [];
  if (user.password_login_enabled) methods.push(user.password_2fa_enabled ? "Password + 2FA" : "Password");
  if (user.oidc_linked) methods.push("SSO");
  return methods.join(" · ") || "None";
}

export function UsersPage(props: PageProps) {
  const [refresh, setRefresh] = useState(0);
  const list = usePagedList<{ users: any[] }>(props.session, isAdmin(props.session) ? "/v1/users?limit=100" : "", [refresh]);
  if (!isAdmin(props.session)) return <ForbiddenPage title="Users" />;
  const columns: Column[] = [
    {
      key: "user",
      header: "User",
      render: (user) => (
        <div className="row" style={{ gap: 10, flexWrap: "nowrap" }}>
          <Avatar text={initials(user.display_name || user.email || "?")} />
          <div style={{ minWidth: 0 }}>
            <Link to={`/users/${user.id}`} className="cell-primary">{user.display_name || user.email}</Link>
            <div className="cell-secondary">{user.email}</div>
          </div>
        </div>
      )
    },
    { key: "role", header: "Global role", render: (user) => <RoleBadge role={user.global_role} /> },
    { key: "status", header: "Status", render: (user) => <StatusBadge status={user.status} /> },
    { key: "signin", header: "Sign-in", className: "hide-sm subtle", render: signInMethods },
    { key: "grants", header: "Grants", className: "num hide-xs", render: (user) => user.application_grant_count ?? 0 },
    { key: "last", header: "Last sign-in", className: "hide-sm nowrap", render: (user) => <span title={absTime(user.last_login_at)}>{relTime(user.last_login_at)}</span> }
  ];
  return (
    <>
      <PageHeader
        title="Users"
        sub="People who sign in to Certhub. A user sees an application only after a grant."
        actions={
          <>
            <RefreshButton loading={list.loading} onRefresh={() => setRefresh((v) => v + 1)} />
            <button type="button" className="btn primary" onClick={() => props.navigate("/users/new")}><UserPlus size={15} aria-hidden="true" />Invite user</button>
          </>
        }
      />
      <DataTable result={list} caption="Users" columns={columns} onRowClick={(user) => props.navigate(`/users/${user.id}`)} empty={{ title: "No users" }} />
    </>
  );
}

export function UserDetailPage(props: PageProps) {
  const id = props.route.id || "";
  const [refresh, setRefresh] = useState(0);
  const reload = () => setRefresh((v) => v + 1);
  const detail = useAsync<{ user: any }>(props.session, id && isAdmin(props.session) ? `/v1/users/${id}` : "", [id, refresh]);
  const user = detail.data?.user || {};
  const [editing, setEditing] = useState(false);
  const [resetLink, setResetLink] = useState<any>(undefined);
  const [confirm2FA, setConfirm2FA] = useState(false);
  const [body, setBody] = useState({ display_name: "", global_role: "user", status: "active" });
  useEffect(() => {
    setEditing(false);
    setResetLink(undefined);
  }, [id]);
  const crumbs = [{ label: "Users", to: "/users" }, { label: user.email || "User" }];
  if (!isAdmin(props.session)) return <ForbiddenPage title="Users" />;
  if (initialLoading(detail)) return <><PageHeader title="User" crumbs={crumbs} /><Loading /></>;
  if (blockingError(detail)) return <><PageHeader title="User" crumbs={crumbs} /><ErrorBox error={detail.error} /></>;
  const begin = () => {
    setBody({ display_name: user.display_name || "", global_role: user.global_role || "user", status: user.status || "active" });
    setEditing(true);
  };
  const save = (e: Event) => {
    e.preventDefault();
    const error = required(body.display_name, "display_name") || validateField("global_role", body.global_role) || validateField("status", body.status);
    if (error) return props.notify(error, "error");
    void mutate(props.session, props.notify, "PATCH", `/v1/users/${id}`, body, "User saved", () => {
      setEditing(false);
      reload();
    });
  };
  const getResetLink = async () => {
    const result = await api<any>(`/v1/users/${id}/password-reset-link`, props.session, { method: "POST" });
    if (result.data?.password_reset) {
      setResetLink(result.data.password_reset);
      props.notify("Password reset link created", "ok");
    } else props.notify(errorText(result), "error");
  };
  return (
    <>
      <PageHeader
        crumbs={crumbs}
        title={user.display_name || user.email}
        badges={<><StatusBadge status={user.status} /><RoleBadge role={user.global_role} /></>}
        meta={<><span>{user.email}</span><span>Created {absDate(user.created_at)}</span><span title={absTime(user.last_login_at)}>Last sign-in {relTime(user.last_login_at)}</span></>}
        actions={<RefreshButton loading={detail.loading} onRefresh={reload} />}
      />
      {resetLink ? (
        <div style={{ marginBottom: 16 }}>
          <Callout tone="warn" title="Password reset link" actions={<button type="button" className="btn sm" onClick={() => setResetLink(undefined)}>Done</button>}>
            Send this link to {resetLink.email}. It expires {relTime(resetLink.expires_at)} ({absTime(resetLink.expires_at)}).
            <div className="secret"><code>{absoluteLink(resetLink.reset_url)}</code><button type="button" className="btn sm" onClick={() => void copyText(absoluteLink(resetLink.reset_url), props.notify)}><Copy size={13} aria-hidden="true" />Copy</button></div>
          </Callout>
        </div>
      ) : null}
      <div className="grid detail">
        <form className="card" onSubmit={save}>
          <div className="card-head">
            <div className="card-head-text"><h2>Details</h2></div>
            <div className="card-head-action">
              {editing ? (
                <>
                  <button type="button" className="btn sm" onClick={() => setEditing(false)}>Cancel</button>
                  <button type="submit" className="btn sm primary"><Check size={14} aria-hidden="true" />Save</button>
                </>
              ) : <button type="button" className="btn sm" onClick={begin}><Pencil size={13} aria-hidden="true" />Edit</button>}
            </div>
          </div>
          <DetailList rows={[
            ["Email", user.email],
            ["Display name", editing ? <TextField label="Display name" value={body.display_name} onChange={(v) => setBody({ ...body, display_name: v })} /> : user.display_name],
            ["Global role", editing ? <SelectField label="Global role" value={body.global_role} onChange={(v) => setBody({ ...body, global_role: v })} options={[["user", "User"], ["admin", "Admin"]]} help="An admin can see and change everything." /> : <RoleBadge role={user.global_role} />],
            ["Status", editing ? <SelectField label="Status" value={body.status} onChange={(v) => setBody({ ...body, status: v })} options={[["active", "Active"], ["disabled", "Disabled"]]} /> : <StatusBadge status={user.status} />],
            ["Password login", user.password_login_enabled ? "Enabled" : "Disabled"],
            ["Password 2FA", user.password_2fa_enabled ? <Badge tone="ok">Enabled</Badge> : "Not set up"],
            ["SSO (OIDC)", user.oidc_linked ? "Linked" : "Not linked"],
            ["Last sign-in", user.last_login_at ? absTime(user.last_login_at) : "Never"],
            ["Updated", absTime(user.updated_at)]
          ]} />
        </form>
        <div className="stack side">
          <Card title="Security actions" flush>
            <div className="check-row">
              <KeyRound size={16} className="muted" aria-hidden="true" />
              <div className="grow">Password reset link<small>Create a one-time link that sets a new password.</small></div>
              <button type="button" className="btn sm" onClick={() => void getResetLink()}>Create</button>
            </div>
            <div className="check-row">
              <ShieldCheck size={16} className="muted" aria-hidden="true" />
              <div className="grow">Reset password 2FA<small>{user.password_2fa_enabled ? "The user must set up 2FA again." : "2FA is not set up."}</small></div>
              <button type="button" className="btn sm danger-outline" disabled={!user.password_2fa_enabled} onClick={() => setConfirm2FA(true)}>Reset</button>
            </div>
          </Card>
        </div>
      </div>
      <div style={{ marginTop: 16 }}>
        <DataTable
          result={{ data: { grants: user.application_grants || [] } }}
          caption="Application grants"
          columns={grantColumns()}
          hideCount
          toolbar={<span className="toolbar-title">Application grants</span>}
          empty={{ title: "No application grants", text: user.global_role === "admin" ? "Admins can see every application." : "Grant access on the Access tab of an application." }}
        />
      </div>
      {confirm2FA ? (
        <Modal
          title="Reset the password 2FA of this user?"
          icon={<ShieldCheck size={18} aria-hidden="true" />}
          tone="danger"
          size="sm"
          description={`${user.email} must set up an authenticator app again at the next password sign-in.`}
          onClose={() => setConfirm2FA(false)}
          footer={
            <>
              <button type="button" className="btn" onClick={() => setConfirm2FA(false)}>Cancel</button>
              <button type="button" className="btn danger" onClick={() => {
                setConfirm2FA(false);
                void mutate(props.session, props.notify, "DELETE", `/v1/users/${id}/password-2fa`, undefined, "Password 2FA reset", reload);
              }}>Reset 2FA</button>
            </>
          }
        />
      ) : null}
    </>
  );
}

export function UserCreatePage(props: PageProps) {
  const [body, setBody] = useState({ email: "", global_role: "user" });
  const [invite, setInvite] = useState<any>(undefined);
  const [pending, setPending] = useState(false);
  const crumbs = [{ label: "Users", to: "/users" }, { label: "Invite user" }];
  if (!isAdmin(props.session)) return <ForbiddenPage title="Invite user" crumbs={crumbs} />;
  const formError = required(body.email, "email") || validateField("email", body.email) || validateField("global_role", body.global_role);
  const submit = async (e: Event) => {
    e.preventDefault();
    if (formError) return props.notify(formError, "error");
    setPending(true);
    const result = await api<any>("/v1/users", props.session, { method: "POST", body: JSON.stringify(body) });
    setPending(false);
    if (result.error) return props.notify(errorText(result), "error");
    props.notify("Invite created", "ok");
    if (result.data?.invite) setInvite(result.data.invite);
  };
  return (
    <>
      <PageHeader crumbs={crumbs} title="Invite user" sub="Certhub creates an invite link. Send it to the person. They set their own password." />
      {invite ? (
        <div style={{ marginBottom: 16 }}>
          <Callout tone="ok" title={`Invite link for ${invite.email}`} actions={<button type="button" className="btn sm" onClick={() => props.navigate("/users")}>Back to users</button>}>
            Role: {label(invite.global_role)}. The link expires {relTime(invite.expires_at)} ({absTime(invite.expires_at)}).
            <div className="secret"><code>{absoluteLink(invite.invite_url)}</code><button type="button" className="btn sm" onClick={() => void copyText(absoluteLink(invite.invite_url), props.notify)}><Copy size={13} aria-hidden="true" />Copy</button></div>
          </Callout>
        </div>
      ) : null}
      <div className="form-layout">
        <form className="card form-card" onSubmit={submit}>
          <FormSection title="User">
            <TextField label="Email" type="email" value={body.email} onChange={(v) => setBody({ ...body, email: v })} error={body.email ? validateField("email", body.email) : ""} placeholder="name@example.com" autoFocus />
            <RadioCards label="Global role" value={body.global_role} onChange={(v) => setBody({ ...body, global_role: v })} options={[
              { value: "user", title: "User", text: "Sees only granted applications" },
              { value: "admin", title: "Admin", text: "Sees and changes everything" }
            ]} />
          </FormSection>
          <div className="form-foot">
            <button type="button" className="btn" onClick={() => props.navigate("/users")}>Cancel</button>
            <button type="submit" className="btn primary" disabled={Boolean(formError) || pending}>{pending ? "Creating…" : "Create invite"}</button>
          </div>
        </form>
      </div>
    </>
  );
}
