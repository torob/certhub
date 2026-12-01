import { BadgeCheck, Check, Globe2, KeyRound, Lock, Pencil, Plus, Power, RefreshCw, Server, Trash2, UserPlus, Users as UsersIcon } from "lucide-react";
import { useEffect, useState } from "react";
import { api, canManageApplication, isAdmin, isSystemApplication } from "../lib/session";
import { applicationDeleteErrorText, blockingError, copyText, emptyToUndefined, errorText, initialLoading, loadingAny, mutate, queryString, rowsOf } from "../lib/data";
import { absDate, absTime, appLabel, appTitle, label, relTime, userLabel } from "../lib/format";
import { useAllPages, useAsync, useDebounced, usePagedList } from "../lib/hooks";
import {
  initialTokenExpiry, listError, required, tokenExpiryError, tokenExpiryPayload, validateField, type TokenExpiryMode
} from "../lib/validation";
import type { PageProps } from "../routes";
import { Badge, Callout, Card, CopyText, DetailList, EmptyState, ErrorBox, FilterSelect, Link, Loading, PageHeader, RefreshButton, RoleBadge, SearchBox, StatusBadge, Tabs } from "../ui/core";
import { CheckCards, DateTimeField, FormSection, ListInput, RadioCards, SearchSelectField, SelectField, TextAreaField, TextField } from "../ui/fields";
import { Menu, Modal } from "../ui/overlay";
import { DataTable, type Column } from "../ui/table";
import { AuditTable, ForbiddenPage, certificateColumns } from "./common";

type ApplicationTab = "overview" | "certificates" | "tokens" | "access" | "scopes" | "issuers" | "audit";
const managerTabs: ApplicationTab[] = ["tokens", "access", "scopes", "issuers"];
const allTabs: ApplicationTab[] = ["overview", "certificates", "tokens", "access", "scopes", "issuers", "audit"];

function applicationTabPath(appID: string, tab: ApplicationTab) {
  return tab === "overview" ? `/applications/${appID}` : `/applications/${appID}?tab=${tab}`;
}

/* ================= List ================= */

export function ApplicationsPage(props: PageProps) {
  const [refresh, setRefresh] = useState(0);
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState("");
  const debounced = useDebounced(search.trim());
  const query = queryString({ search: debounced, status, limit: "100" });
  const list = usePagedList<{ applications: any[] }>(props.session, `/v1/applications?${query}`, [refresh, query]);
  const columns: Column[] = [
    {
      key: "name",
      header: "Application",
      render: (app) => (
        <>
          <div className="row" style={{ gap: 8 }}>
            <Link to={`/applications/${app.id}`} className="cell-primary">{appTitle(app)}</Link>
            {isSystemApplication(app) ? <Badge tone="plain" square><Lock size={11} aria-hidden="true" />System</Badge> : null}
          </div>
          <div className="cell-secondary mono">{app.name}</div>
        </>
      )
    },
    { key: "status", header: "Status", render: (app) => <StatusBadge status={app.status} /> },
    { key: "role", header: "Your role", className: "hide-xs", render: (app) => <RoleBadge role={app.current_user_role} /> },
    {
      key: "certificates",
      header: "Certificates",
      className: "num",
      render: (app) => (
        <span className="row" style={{ gap: 8 }}>
          {app.certificate_count ?? 0}
          {Number(app.attention_certificate_count) > 0 ? <Badge tone="bad" title="Certificates that need attention">{app.attention_certificate_count} need attention</Badge> : null}
        </span>
      )
    },
    { key: "scopes", header: "Domain scopes", className: "num hide-sm", render: (app) => app.domain_scope_count ?? 0 },
    { key: "tokens", header: "Tokens", className: "num hide-sm", render: (app) => app.token_count ?? 0 },
    { key: "cidrs", header: "Source IPs", className: "hide-sm", render: (app) => Number(app.trusted_source_cidr_count) > 0 ? <span className="subtle">{app.trusted_source_cidr_count} range{Number(app.trusted_source_cidr_count) === 1 ? "" : "s"}</span> : <span className="muted">Any</span> },
    { key: "used", header: "Last used", className: "hide-sm nowrap", render: (app) => <span title={absTime(app.last_used_at)}>{app.last_used_at ? relTime(app.last_used_at) : <span className="muted">Never</span>}</span> },
    { key: "created", header: "Created", className: "hide-sm nowrap", render: (app) => <span title={absTime(app.created_at)}>{absDate(app.created_at)}</span> }
  ];
  return (
    <>
      <PageHeader
        title="Applications"
        sub="Applications own certificates. Their clients authenticate with application tokens."
        actions={
          <>
            <RefreshButton loading={list.loading} onRefresh={() => setRefresh((v) => v + 1)} />
            {isAdmin(props.session) ? <button type="button" className="btn primary" onClick={() => props.navigate("/applications/new")}><Plus size={15} aria-hidden="true" />Create application</button> : null}
          </>
        }
      />
      <DataTable
        result={list}
        caption="Applications"
        columns={columns}
        onRowClick={(app) => props.navigate(`/applications/${app.id}`)}
        toolbar={
          <>
            <SearchBox label="Search applications" placeholder="Search by name" value={search} onChange={setSearch} />
            <FilterSelect label="Status" value={status} onChange={setStatus} options={[["active", "Active"], ["disabled", "Disabled"]]} />
          </>
        }
        empty={{ title: search || status ? "No applications match" : "No applications yet", text: search || status ? "Change the search or the filter." : isAdmin(props.session) ? "Create the first application." : "An admin must give you access to an application." }}
      />
    </>
  );
}

/* ================= Detail ================= */

export function ApplicationDetailPage(props: PageProps) {
  const id = props.route.id || "";
  const base = `/v1/applications/${id}`;
  const [refresh, setRefresh] = useState(0);
  const reload = () => setRefresh((value) => value + 1);
  const detail = useAsync<{ application: any }>(props.session, id ? base : "", [id, refresh]);
  const app = detail.data?.application || {};
  const appLoaded = Boolean(detail.data?.application);
  const reserved = isSystemApplication(app);
  const admin = isAdmin(props.session);
  const canManage = !reserved && canManageApplication(app, props.session);
  const canManageScopes = !reserved && admin;
  const rawTab = props.route.query.get("tab") || "overview";
  const requestedTab = (allTabs.includes(rawTab as ApplicationTab) ? rawTab : "overview") as ApplicationTab;
  const activeTab: ApplicationTab = appLoaded && managerTabs.includes(requestedTab) && !canManage ? "overview" : requestedTab;
  const [deleteOpen, setDeleteOpen] = useState(false);
  useEffect(() => {
    if (!id || !appLoaded || rawTab === activeTab) return;
    props.navigate(applicationTabPath(id, activeTab), true);
  }, [id, appLoaded, rawTab, activeTab]);
  useEffect(() => setDeleteOpen(false), [id]);
  const tabs = [
    { id: "overview" as ApplicationTab, label: "Overview" },
    { id: "certificates" as ApplicationTab, label: "Certificates", count: appLoaded ? Number(app.certificate_count ?? 0) : undefined },
    ...(!appLoaded || canManage ? [
      { id: "tokens" as ApplicationTab, label: "Tokens", count: appLoaded ? Number(app.token_count ?? 0) : undefined },
      { id: "access" as ApplicationTab, label: "Access", count: appLoaded && app.user_grant_count !== undefined ? Number(app.user_grant_count) : undefined },
      { id: "scopes" as ApplicationTab, label: "Domain scopes", count: appLoaded ? Number(app.domain_scope_count ?? 0) : undefined },
      { id: "issuers" as ApplicationTab, label: "Issuers", count: appLoaded && app.issuer_count !== undefined ? Number(app.issuer_count) : undefined }
    ] : []),
    { id: "audit" as ApplicationTab, label: "Audit events" }
  ];
  const crumbs = [{ label: "Applications", to: "/applications" }, { label: appTitle(app) || "Application" }];
  if (initialLoading(detail)) return <><PageHeader title="Application" crumbs={crumbs} /><Loading /></>;
  if (blockingError(detail)) return <><PageHeader title="Application" crumbs={crumbs} /><ErrorBox error={detail.error} /></>;
  const tabProps = { ...props, app, base, refresh, reload, canManage, canManageScopes };
  return (
    <>
      <PageHeader
        crumbs={crumbs}
        title={appTitle(app)}
        badges={
          <>
            <StatusBadge status={app.status} />
            {reserved ? <Badge tone="plain" square><Lock size={11} aria-hidden="true" />System · managed by configuration</Badge> : null}
            <RoleBadge role={app.current_user_role} />
          </>
        }
        meta={
          <>
            <span className="mono">{app.name}</span>
            <span>Created {absDate(app.created_at)}</span>
            <span title={absTime(app.last_used_at)}>Last used {relTime(app.last_used_at)}</span>
          </>
        }
        actions={
          <>
            <RefreshButton loading={detail.loading} onRefresh={reload} />
            {canManage ? <button type="button" className="btn primary" disabled={app.status !== "active"} title={app.status !== "active" ? "The application is disabled" : undefined} onClick={() => props.navigate(`/certificates/new?application_id=${encodeURIComponent(app.id)}`)}><BadgeCheck size={15} aria-hidden="true" />Create certificate</button> : null}
            {admin && !reserved ? (
              <Menu label="More application actions" entries={[
                { label: "Delete application", hint: "Permanent. Removes tokens, grants, scopes, and certificates.", icon: Trash2, danger: true, onSelect: () => setDeleteOpen(true) }
              ]} />
            ) : null}
          </>
        }
      />
      {reserved ? (
        <div style={{ marginBottom: 16 }}>
          <Callout title="The server configuration manages this application">
            It represents the HTTPS certificate of Certhub. To change it, edit <code>server.public_hostname</code>, <code>self_certificate.issuer</code>, or <code>self_certificate.key_type</code> and restart the backend.
          </Callout>
        </div>
      ) : null}
      <Tabs ariaLabel="Application sections" value={activeTab} tabs={tabs} onChange={(tab) => props.navigate(applicationTabPath(id, tab))} />
      {activeTab === "overview" ? <OverviewTab {...tabProps} /> : null}
      {activeTab === "certificates" ? <CertificatesTab {...tabProps} /> : null}
      {activeTab === "tokens" && canManage ? <TokensTab {...tabProps} /> : null}
      {activeTab === "access" && canManage ? <AccessTab {...tabProps} /> : null}
      {activeTab === "scopes" && canManage ? <ScopesTab {...tabProps} /> : null}
      {activeTab === "issuers" && canManage ? <IssuersTab {...tabProps} /> : null}
      {activeTab === "audit" ? <AuditTab {...tabProps} /> : null}
      {deleteOpen ? <ApplicationDeleteDialog {...props} app={app} onClose={() => setDeleteOpen(false)} /> : null}
    </>
  );
}

type TabProps = PageProps & { app: any; base: string; refresh: number; reload: () => void; canManage: boolean; canManageScopes: boolean };

function OverviewTab(props: TabProps) {
  const app = props.app;
  const [editing, setEditing] = useState(false);
  const [body, setBody] = useState({ display_name: "", description: "", status: "active", trusted_source_cidrs: [] as string[] });
  useEffect(() => setEditing(false), [app.id]);
  const begin = () => {
    setBody({ display_name: app.display_name || "", description: app.description || "", status: app.status || "active", trusted_source_cidrs: app.trusted_source_cidrs || [] });
    setEditing(true);
  };
  const save = (e: Event) => {
    e.preventDefault();
    const error = required(body.display_name, "display_name") || validateField("status", body.status) || listError(body.trusted_source_cidrs, "trusted_source_cidrs", "ip_or_cidr");
    if (error) return props.notify(error, "error");
    void mutate(props.session, props.notify, "PATCH", props.base, {
      display_name: body.display_name,
      description: body.description || null,
      status: body.status,
      trusted_source_cidrs: body.trusted_source_cidrs
    }, "Application saved", () => {
      setEditing(false);
      props.reload();
    });
  };
  const cidrs: string[] = app.trusted_source_cidrs || [];
  return (
    <div className="grid detail">
      <form className="card" onSubmit={save}>
        <div className="card-head">
          <div className="card-head-text"><h2>Details</h2></div>
          {props.canManage ? (
            <div className="card-head-action">
              {editing ? (
                <>
                  <button type="button" className="btn sm" onClick={() => setEditing(false)}>Cancel</button>
                  <button type="submit" className="btn sm primary"><Check size={14} aria-hidden="true" />Save</button>
                </>
              ) : <button type="button" className="btn sm" onClick={begin}><Pencil size={13} aria-hidden="true" />Edit</button>}
            </div>
          ) : null}
        </div>
        <DetailList rows={[
          ["Name", <><span className="mono">{app.name}</span> <span className="muted" style={{ fontSize: 12 }}>· cannot change</span></>],
          ["Display name", editing ? <TextField label="Display name" value={body.display_name} onChange={(v) => setBody({ ...body, display_name: v })} /> : app.display_name],
          ["Description", editing ? <TextAreaField label="Description" value={body.description} onChange={(v) => setBody({ ...body, description: v })} /> : app.description || <span className="muted">No description</span>],
          ["Status", editing ? <SelectField label="Status" value={body.status} onChange={(v) => setBody({ ...body, status: v })} options={[["active", "Active"], ["disabled", "Disabled"]]} help="Application tokens do not work while the application is disabled." /> : <StatusBadge status={app.status} />],
          ["Your role", <RoleBadge role={app.current_user_role} />],
          ["Trusted source IPs", editing ? (
            <ListInput label="Trusted source IPs" values={body.trusted_source_cidrs} onChange={(v) => setBody({ ...body, trusted_source_cidrs: v })} mode="ip_or_cidr" placeholder="203.0.113.10 or 10.0.0.0/8" help="Clients must still send the token. The source IP is an extra check. Leave empty to allow any source IP." />
          ) : cidrs.length ? <div className="chips">{cidrs.map((cidr) => <span key={cidr} className="chip">{cidr}</span>)}</div> : <span className="muted">Any source IP. The token is the only check.</span>],
          ["Created", absTime(app.created_at)],
          ["Updated", absTime(app.updated_at)]
        ]} />
      </form>
      <div className="stack side">
        <Card title="At a glance" flush>
          <GlanceRow icon={BadgeCheck} title="Certificates" value={app.certificate_count} />
          {Number(app.attention_certificate_count) > 0 ? <GlanceRow icon={BadgeCheck} title="Need attention" value={app.attention_certificate_count} tone="bad" /> : null}
          <GlanceRow icon={KeyRound} title="Tokens" value={app.token_count} />
          <GlanceRow icon={Globe2} title="Domain scopes" value={app.domain_scope_count} />
          {app.user_grant_count !== undefined ? <GlanceRow icon={UsersIcon} title="User grants" value={app.user_grant_count} /> : null}
          {app.issuer_count !== undefined ? <GlanceRow icon={Server} title="Allowed issuers" value={app.issuer_count} /> : null}
        </Card>
      </div>
    </div>
  );
}

function GlanceRow(props: { icon: any; title: string; value: unknown; tone?: "bad" }) {
  return (
    <div className="check-row">
      <props.icon size={16} className={props.tone ? "tone-text-bad" : "muted"} aria-hidden="true" />
      <div className="grow">{props.title}</div>
      <strong className={`num${props.tone ? " tone-text-bad" : ""}`}>{Number(props.value ?? 0)}</strong>
    </div>
  );
}

function CertificatesTab(props: TabProps) {
  const certs = usePagedList<{ certificates: any[] }>(props.session, `/v1/certificates?application=${encodeURIComponent(props.app.id)}&sort=expires_asc&limit=100`, [props.app.id, props.refresh]);
  return (
    <DataTable
      result={certs}
      caption="Certificates of the application"
      columns={certificateColumns({ hideApp: true })}
      onRowClick={(cert) => props.navigate(`/certificates/${cert.id}`)}
      toolbar={
        <>
          <span className="toolbar-title">Certificates</span>
          <span className="spacer" />
          {props.canManage ? <button type="button" className="btn sm primary" disabled={props.app.status !== "active"} onClick={() => props.navigate(`/certificates/new?application_id=${encodeURIComponent(props.app.id)}`)}><Plus size={14} aria-hidden="true" />Create certificate</button> : null}
        </>
      }
      empty={{ title: "No certificates yet", text: props.canManage ? "Create a certificate, or let a client create one with an application token." : "Clients of this application create certificates with an application token." }}
    />
  );
}

function TokensTab(props: TabProps) {
  const tokens = usePagedList<{ tokens: any[] }>(props.session, `${props.base}/tokens?limit=100`, [props.app.id, props.refresh]);
  const [tokenValue, setTokenValue] = useState("");
  const [creating, setCreating] = useState(false);
  const [rotating, setRotating] = useState<any>(undefined);
  const [revoking, setRevoking] = useState<any>(undefined);
  useEffect(() => {
    setTokenValue("");
    setRotating(undefined);
  }, [props.app.id]);
  const columns: Column[] = [
    { key: "name", header: "Name", render: (token) => <span className="cell-primary mono">{token.name}</span> },
    { key: "status", header: "Status", render: (token) => <StatusBadge status={token.status} /> },
    { key: "expires", header: "Expires", render: (token) => token.expires_at ? <span title={absTime(token.expires_at)}>{relTime(token.expires_at)}</span> : <span className="muted">Never</span> },
    { key: "used", header: "Last used", className: "hide-xs", render: (token) => <span title={absTime(token.last_used_at)}>{relTime(token.last_used_at)}</span> },
    { key: "created", header: "Created", className: "hide-sm", render: (token) => <span title={absTime(token.created_at)}>{absDate(token.created_at)}</span> },
    {
      key: "actions",
      header: <span className="sr-only">Actions</span>,
      className: "actions",
      render: (token) => token.status === "active" ? (
        <div className="row-actions">
          <button type="button" className="btn sm" aria-label={`Rotate ${token.name}`} onClick={() => setRotating(token)}><RefreshCw size={13} aria-hidden="true" />Rotate</button>
          <button type="button" className="btn sm danger-outline" aria-label={`Revoke ${token.name}`} onClick={() => setRevoking(token)}><Trash2 size={13} aria-hidden="true" />Revoke</button>
        </div>
      ) : null
    }
  ];
  return (
    <div className="stack">
      {tokenValue ? (
        <Callout tone="warn" title="Copy the token now. Certhub shows it only one time." actions={<button type="button" className="btn sm" onClick={() => setTokenValue("")}>Done</button>}>
          Put it in the secret store of the client. Certhub keeps only a hash of it.
          <div className="secret"><code>{tokenValue}</code><button type="button" className="btn sm" onClick={() => void copyText(tokenValue, props.notify)}>Copy</button></div>
        </Callout>
      ) : null}
      <DataTable
        result={tokens}
        caption="Application tokens"
        columns={columns}
        toolbar={
          <>
            <span className="toolbar-title">Application tokens</span>
            <span className="toolbar-note hide-sm">A token authenticates the application. It has no roles.</span>
            <span className="spacer" />
            <button type="button" className="btn sm primary" onClick={() => setCreating(true)}><Plus size={14} aria-hidden="true" />Create token</button>
          </>
        }
        empty={{ icon: KeyRound, title: "No tokens yet", text: "Create a token so that a client of the application can get certificates." }}
      />
      {creating ? <TokenDialog {...props} onClose={() => setCreating(false)} onToken={(value) => { setTokenValue(value); props.reload(); }} /> : null}
      {rotating ? <TokenDialog {...props} token={rotating} onClose={() => setRotating(undefined)} onToken={(value) => { setTokenValue(value); props.reload(); }} /> : null}
      {revoking ? (
        <Modal
          title={`Revoke the token ${revoking.name}?`}
          icon={<Trash2 size={18} aria-hidden="true" />}
          tone="danger"
          size="sm"
          description="Clients that use this token stop working at once. You cannot undo this."
          onClose={() => setRevoking(undefined)}
          footer={
            <>
              <button type="button" className="btn" onClick={() => setRevoking(undefined)}>Cancel</button>
              <button type="button" className="btn danger" onClick={() => {
                const token = revoking;
                setRevoking(undefined);
                void mutate(props.session, props.notify, "DELETE", `${props.base}/tokens/${token.id}`, undefined, `Token ${token.name} revoked`, props.reload);
              }}>Revoke token</button>
            </>
          }
        />
      ) : null}
    </div>
  );
}

// Creates a token, or rotates the token in props.token.
function TokenDialog(props: TabProps & { token?: any; onClose: () => void; onToken: (value: string) => void }) {
  const rotate = Boolean(props.token);
  const initial = rotate ? initialTokenExpiry(props.token) : { mode: "default" as TokenExpiryMode, expiresAt: "" };
  const [name, setName] = useState("");
  const [mode, setMode] = useState<TokenExpiryMode>(initial.mode);
  const [expiresAt, setExpiresAt] = useState(initial.expiresAt);
  const [pending, setPending] = useState(false);
  const error = (rotate ? "" : required(name, "name")) || tokenExpiryError(mode, expiresAt);
  const submit = async (e: Event) => {
    e.preventDefault();
    if (error) return props.notify(error, "error");
    setPending(true);
    const result = rotate
      ? await api<any>(`${props.base}/tokens/${props.token.id}/rotate`, props.session, { method: "POST", body: JSON.stringify(tokenExpiryPayload(mode, expiresAt)) })
      : await api<any>(`${props.base}/tokens`, props.session, { method: "POST", body: JSON.stringify({ name, ...tokenExpiryPayload(mode, expiresAt) }) });
    setPending(false);
    if (result.error) return props.notify(errorText(result), "error");
    if (result.data?.token_value) props.onToken(result.data.token_value);
    props.notify(rotate ? `Token ${props.token.name} rotated` : "Token created", "ok");
    props.onClose();
  };
  return (
    <Modal
      as="form"
      onSubmit={submit}
      title={rotate ? `Rotate the token ${props.token.name}` : "Create application token"}
      description={rotate ? "The old value stops working. The new value shows one time." : `The token lets clients of ${appTitle(props.app)} get certificates.`}
      busy={pending}
      onClose={props.onClose}
      footer={
        <>
          <button type="button" className="btn" disabled={pending} onClick={props.onClose}>Cancel</button>
          <button type="submit" className="btn primary" disabled={Boolean(error) || pending}>{rotate ? "Rotate token" : "Create token"}</button>
        </>
      }
    >
      {rotate ? null : <TextField label="Name" value={name} onChange={setName} mono placeholder="k8s-operator-prod" help="A name that tells where the token is used." autoFocus />}
      <RadioCards
        label="Expiration"
        value={mode}
        onChange={(value) => setMode(value as TokenExpiryMode)}
        options={[
          { value: "default", title: "Default", text: "The server default" },
          { value: "custom", title: "Custom date", text: "Select a date" },
          { value: "never", title: "Never expires", text: "Not recommended" }
        ]}
      />
      {mode === "custom" ? <DateTimeField label="Expires at" value={expiresAt} onChange={setExpiresAt} error={tokenExpiryError(mode, expiresAt)} /> : null}
    </Modal>
  );
}

function AccessTab(props: TabProps) {
  const grants = usePagedList<{ grants: any[] }>(props.session, `${props.base}/users?limit=100`, [props.app.id, props.refresh]);
  const [granting, setGranting] = useState(false);
  const putRole = (grant: any, role: string) => mutate(props.session, props.notify, "PUT", `${props.base}/users/${grant.user_id}`, { role }, "Role changed", props.reload);
  const columns: Column[] = [
    { key: "user", header: "User", render: (grant) => <span className="cell-primary">{userLabel(grant.user) || "User not visible"}</span> },
    {
      key: "role",
      header: "Role",
      render: (grant) => (
        <select className="select" style={{ width: 200, height: 30 }} aria-label={`Role of ${userLabel(grant.user) || "user"}`} value={grant.role} onChange={(e: any) => void putRole(grant, e.target.value)}>
          <option value="viewer">Viewer</option>
          <option value="certificate_reader">Certificate reader</option>
          <option value="manager">Manager</option>
        </select>
      )
    },
    { key: "created", header: "Granted", className: "hide-xs", render: (grant) => <span title={absTime(grant.created_at)}>{relTime(grant.created_at)}</span> },
    {
      key: "actions",
      header: <span className="sr-only">Actions</span>,
      className: "actions",
      render: (grant) => (
        <button type="button" className="btn sm danger-outline" aria-label={`Remove ${userLabel(grant.user) || "user"}`} onClick={() => void mutate(props.session, props.notify, "DELETE", `${props.base}/users/${grant.user_id}`, undefined, "Access removed", props.reload)}>
          <Trash2 size={13} aria-hidden="true" />Remove
        </button>
      )
    }
  ];
  return (
    <>
      <DataTable
        result={grants}
        caption="User grants"
        columns={columns}
        toolbar={
          <>
            <span className="toolbar-title">People with access</span>
            <span className="toolbar-note hide-sm">Viewer: metadata. Certificate reader: also private keys. Manager: everything.</span>
            <span className="spacer" />
            <button type="button" className="btn sm primary" onClick={() => setGranting(true)}><UserPlus size={14} aria-hidden="true" />Grant access</button>
          </>
        }
        empty={{ icon: UsersIcon, title: "No user grants", text: "Only admins can see this application. Grant access to give a user a role." }}
      />
      {granting ? <GrantDialog {...props} onClose={() => setGranting(false)} /> : null}
    </>
  );
}

function GrantDialog(props: TabProps & { onClose: () => void }) {
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("viewer");
  const [pending, setPending] = useState(false);
  const emailError = email ? validateField("email", email) : "";
  const submit = async (e: Event) => {
    e.preventDefault();
    if (!email) return props.notify("email is required", "error");
    setPending(true);
    const lookup = await api<any>(`/v1/users/lookup?email=${encodeURIComponent(email)}&application_id=${encodeURIComponent(props.app.id)}`, props.session);
    const userID = lookup.data?.user?.id;
    if (!userID) {
      setPending(false);
      return props.notify(errorText(lookup), "error");
    }
    const result = await mutate(props.session, props.notify, "PUT", `${props.base}/users/${userID}`, { role }, "Access granted", props.reload);
    setPending(false);
    if (!result.error) props.onClose();
  };
  return (
    <Modal
      as="form"
      onSubmit={submit}
      title="Grant access"
      description={`Give a user a role on ${appTitle(props.app)}. A new grant replaces an existing grant of the same user.`}
      busy={pending}
      onClose={props.onClose}
      footer={
        <>
          <button type="button" className="btn" disabled={pending} onClick={props.onClose}>Cancel</button>
          <button type="submit" className="btn primary" disabled={!email || Boolean(emailError) || pending}>Grant access</button>
        </>
      }
    >
      <TextField label="User email" type="email" value={email} onChange={setEmail} error={emailError} placeholder="name@example.com" help="Enter the exact email. Certhub looks up the user." autoFocus />
      <RadioCards
        label="Role"
        value={role}
        onChange={setRole}
        options={[
          { value: "viewer", title: "Viewer", text: "Sees metadata" },
          { value: "certificate_reader", title: "Certificate reader", text: "Downloads keys" },
          { value: "manager", title: "Manager", text: "Manages everything" }
        ]}
      />
    </Modal>
  );
}

function ScopesTab(props: TabProps) {
  const scopes = usePagedList<{ domain_scopes: any[] }>(props.session, `${props.base}/domain-scopes?limit=100`, [props.app.id, props.refresh]);
  const [value, setValue] = useState("");
  const error = value ? validateField("value", value.trim().toLowerCase()) : "";
  const add = (e: Event) => {
    e.preventDefault();
    if (!value.trim() || error) return;
    void mutate(props.session, props.notify, "POST", `${props.base}/domain-scopes`, { value: value.trim().toLowerCase() }, "Domain scope added", () => {
      setValue("");
      props.reload();
    });
  };
  const columns: (Column | null)[] = [
    { key: "value", header: "Scope", render: (scope) => <span className="cell-primary mono">{scope.value}</span> },
    { key: "kind", header: "Kind", render: (scope) => scope.kind ? <Badge tone="plain" square>{label(scope.kind)}</Badge> : <span className="muted">—</span> },
    { key: "covers", header: "Covers", className: "hide-sm subtle", render: (scope) => String(scope.value || "").startsWith("*.") ? <>Names one label below <span className="mono">{String(scope.value).slice(2)}</span></> : "Only this name" },
    { key: "created", header: "Added", className: "hide-xs", render: (scope) => <span title={absTime(scope.created_at)}>{relTime(scope.created_at)}</span> },
    props.canManageScopes ? {
      key: "actions",
      header: <span className="sr-only">Actions</span>,
      className: "actions",
      render: (scope) => (
        <button type="button" className="btn sm danger-outline" aria-label={`Delete ${scope.value}`} onClick={() => void mutate(props.session, props.notify, "DELETE", `${props.base}/domain-scopes/${scope.id}`, undefined, "Domain scope deleted", props.reload)}>
          <Trash2 size={13} aria-hidden="true" />Delete
        </button>
      )
    } : null
  ];
  return (
    <DataTable
      result={scopes}
      caption="Domain scopes"
      columns={columns}
      toolbar={
        <>
          <div className="toolbar-text">
            <div className="toolbar-title">Domain scopes</div>
            <div className="toolbar-note">The certificates of this application can hold only names inside these scopes.</div>
          </div>
          {props.canManageScopes ? (
            <form className="inline-form" onSubmit={add}>
              <TextField label="New scope" value={value} onChange={setValue} mono placeholder="*.example.com" error={error} />
              <button type="submit" className="btn primary" disabled={!value.trim() || Boolean(error)}><Plus size={14} aria-hidden="true" />Add scope</button>
            </form>
          ) : <span className="toolbar-note">An admin manages the domain scopes.</span>}
        </>
      }
      empty={{ icon: Globe2, title: "No domain scopes", text: "The application cannot hold a certificate until an admin adds a domain scope." }}
    />
  );
}

function IssuersTab(props: TabProps) {
  const allowed = usePagedList<{ issuers: any[] }>(props.session, `${props.base}/issuers?limit=100`, [props.app.id, props.refresh]);
  const all = useAllPages<{ issuers: any[] }>(props.session, props.canManageScopes ? "/v1/issuers?limit=100" : "", [props.app.id, props.refresh, props.canManageScopes]);
  const [issuerID, setIssuerID] = useState("");
  const choices = rowsOf(all).filter((issuer) => !rowsOf(allowed).some((entry) => entry.issuer_id === issuer.id));
  const add = (e: Event) => {
    e.preventDefault();
    if (!issuerID) return;
    void mutate(props.session, props.notify, "POST", `${props.base}/issuers`, { issuer_id: issuerID }, "Issuer added to the allowlist", () => {
      setIssuerID("");
      props.reload();
    });
  };
  const columns: (Column | null)[] = [
    { key: "name", header: "Issuer", render: (entry) => <span className="cell-primary mono">{entry.issuer_name}</span> },
    { key: "type", header: "Type", render: (entry) => label(entry.issuer_type) },
    { key: "status", header: "Status", render: (entry) => <StatusBadge status={entry.issuer_status} /> },
    { key: "created", header: "Added", className: "hide-xs", render: (entry) => <span title={absTime(entry.created_at)}>{relTime(entry.created_at)}</span> },
    props.canManageScopes ? {
      key: "actions",
      header: <span className="sr-only">Actions</span>,
      className: "actions",
      render: (entry) => (
        <button type="button" className="btn sm danger-outline" aria-label={`Remove ${entry.issuer_name}`} onClick={() => void mutate(props.session, props.notify, "DELETE", `${props.base}/issuers/${entry.issuer_id}`, undefined, "Issuer removed from the allowlist", props.reload)}>
          <Trash2 size={13} aria-hidden="true" />Remove
        </button>
      )
    } : null
  ];
  return (
    <DataTable
      result={allowed}
      caption="Issuer allowlist"
      columns={columns}
      toolbar={
        <>
          <div className="toolbar-text">
            <div className="toolbar-title">Issuer allowlist</div>
            <div className="toolbar-note">This application can create, renew, and read certificates only with these issuers, also when it uses the default issuer.</div>
          </div>
          {props.canManageScopes ? (
            <form className="inline-form" onSubmit={add}>
              <SearchSelectField label="Issuer to add" value={issuerID} onChange={setIssuerID} placeholder={choices.length ? "Select an issuer" : "No other issuers"} disabled={!choices.length} options={choices.map((issuer) => ({ value: String(issuer.id), label: issuer.name, detail: `${label(issuer.type)}${issuer.status !== "active" ? " · disabled" : ""}` }))} />
              <button type="submit" className="btn primary" disabled={!issuerID}><Plus size={14} aria-hidden="true" />Add</button>
            </form>
          ) : <span className="toolbar-note">An admin manages the issuer allowlist.</span>}
        </>
      }
      empty={{ icon: Server, title: "No allowed issuers", text: "The application cannot get certificates until an admin adds an issuer." }}
    />
  );
}

function AuditTab(props: TabProps) {
  const [tokenID, setTokenID] = useState("");
  // Only managers and admins can list the tokens of the application.
  const tokens = useAllPages<{ tokens: any[] }>(props.session, props.canManage ? `${props.base}/tokens?limit=100` : "", [props.app.id, props.refresh, props.canManage]);
  const query = queryString({ application_id: props.app.id, application_token_id: tokenID, limit: "50" });
  const events = usePagedList<{ audit_events: any[] }>(props.session, `/v1/audit-events?${query}`, [props.app.id, props.refresh, query]);
  return (
    <AuditTable
      result={events}
      emptyText={tokenID ? "No audit events for this token" : "No audit events for this application"}
      toolbar={props.canManage ? (
        <>
          <span className="toolbar-title">Audit events</span>
          <span className="toolbar-note hide-sm">Pick a token to see what one client did.</span>
          <span className="spacer" />
          <FilterSelect label="Token" search value={tokenID} onChange={setTokenID} options={rowsOf(tokens).map((token) => ({ value: token.id, label: token.name, detail: label(token.status) }))} />
        </>
      ) : undefined}
    />
  );
}

function ApplicationDeleteDialog(props: PageProps & { app: any; onClose: () => void }) {
  const [confirmation, setConfirmation] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const confirmed = confirmation === props.app.name;
  const remove = async () => {
    setPending(true);
    setError("");
    const result = await api(`/v1/applications/${props.app.id}`, props.session, { method: "DELETE" });
    setPending(false);
    if (result.error) return setError(applicationDeleteErrorText(result));
    props.notify("Application permanently deleted", "ok");
    props.navigate("/applications");
  };
  return (
    <Modal
      title={`Delete ${appTitle(props.app)} permanently?`}
      icon={<Trash2 size={18} aria-hidden="true" />}
      tone="danger"
      busy={pending}
      description={appLabel(props.app)}
      onClose={props.onClose}
      footer={
        <>
          <button type="button" className="btn" disabled={pending} onClick={props.onClose}>Cancel</button>
          <button type="button" className="btn danger" disabled={pending || !confirmed} onClick={() => void remove()}>{pending ? "Deleting…" : "Delete permanently"}</button>
        </>
      }
    >
      <p>This removes its tokens, user grants, domain scopes, issuer allowlist, certificates, certificate versions, private keys, jobs, DNS challenges, and certificate events. The audit history stays. You cannot undo this.</p>
      <TextField label={`Type ${props.app.name} to confirm`} value={confirmation} onChange={setConfirmation} mono disabled={pending} />
      {error ? <ErrorBox>{error}</ErrorBox> : null}
    </Modal>
  );
}

/* ================= Create ================= */

export function ApplicationCreatePage(props: PageProps) {
  const [body, setBody] = useState({ name: "", display_name: "", description: "", status: "active", trusted_source_cidrs: [] as string[], domain_scopes: [] as string[], issuer_ids: null as string[] | null });
  const [pending, setPending] = useState(false);
  const issuerList = useAllPages<{ issuers: any[] }>(props.session, isAdmin(props.session) ? "/v1/issuers?limit=100" : "", []);
  const issuerRows = rowsOf(issuerList);
  // Preselect the active default issuer until the admin changes the selection.
  const selectedIssuers = body.issuer_ids ?? issuerRows.filter((issuer) => issuer.default && issuer.status === "active").map((issuer) => String(issuer.id));
  const crumbs = [{ label: "Applications", to: "/applications" }, { label: "New application" }];
  if (!isAdmin(props.session)) return <ForbiddenPage title="Create application" crumbs={crumbs} />;
  const nameError = body.name ? validateField("name", body.name) : "";
  const submit = async (e: Event) => {
    e.preventDefault();
    const scopeError = listError(body.domain_scopes, "domain_scopes", "domain");
    const cidrError = listError(body.trusted_source_cidrs, "trusted_source_cidrs", "ip_or_cidr");
    const error = required(body.name, "name") || required(body.display_name, "display_name") || validateField("name", body.name) || validateField("status", body.status) || cidrError || scopeError;
    if (error) return props.notify(error, "error");
    const payload = emptyToUndefined({ name: body.name, display_name: body.display_name, description: body.description, status: body.status }) as Record<string, unknown> & { trusted_source_cidrs?: string[] };
    if (body.trusted_source_cidrs.length) payload.trusted_source_cidrs = body.trusted_source_cidrs;
    setPending(true);
    const result = await api<any>("/v1/applications", props.session, { method: "POST", body: JSON.stringify(payload) });
    if (result.error) {
      setPending(false);
      return props.notify(errorText(result), "error");
    }
    const appID = result.data?.application?.id;
    if (appID) {
      for (const scope of body.domain_scopes) {
        const scopeResult = await api(`/v1/applications/${appID}/domain-scopes`, props.session, { method: "POST", body: JSON.stringify({ value: scope }) });
        if (scopeResult.error) {
          setPending(false);
          props.notify(`The application was created, but the domain scope ${scope} failed: ${errorText(scopeResult)}`, "error");
          props.navigate("/applications");
          return;
        }
      }
      for (const issuerID of selectedIssuers) {
        const issuerResult = await api(`/v1/applications/${appID}/issuers`, props.session, { method: "POST", body: JSON.stringify({ issuer_id: issuerID }) });
        if (issuerResult.error) {
          setPending(false);
          props.notify(`The application was created, but the issuer ${issuerID} failed: ${errorText(issuerResult)}`, "error");
          props.navigate("/applications");
          return;
        }
      }
    }
    setPending(false);
    props.notify("Application created", "ok");
    props.navigate("/applications");
  };
  return (
    <>
      <PageHeader crumbs={crumbs} title="Create application" sub="An application owns certificates. After you create it, create a token for its clients." />
      <div className="form-layout">
        <form className="card form-card" onSubmit={submit}>
          <FormSection title="Identity">
            <div className="form-fields cols">
              <TextField label="Name" value={body.name} onChange={(v) => setBody({ ...body, name: v })} mono placeholder="payments_api" error={nameError} help="Lowercase letters, digits, _, ., and -. You cannot change the name later." autoFocus />
              <TextField label="Display name" value={body.display_name} onChange={(v) => setBody({ ...body, display_name: v })} placeholder="Payments API" />
            </div>
            <TextAreaField label="Description" optional value={body.description} onChange={(v) => setBody({ ...body, description: v })} />
            <SelectField label="Status" value={body.status} onChange={(v) => setBody({ ...body, status: v })} options={[["active", "Active"], ["disabled", "Disabled"]]} />
          </FormSection>
          <FormSection title="Domains" description="The certificates of this application can hold only names inside these scopes. You can add more later.">
            <ListInput label="Domain scopes" values={body.domain_scopes} onChange={(v) => setBody({ ...body, domain_scopes: v })} mode="domain" placeholder="example.com or *.example.com" />
          </FormSection>
          <FormSection title="Issuers" description="The application can use only the issuers that you select.">
            {issuerRows.length ? (
              <CheckCards
                label="Allowed issuers"
                hideLabel
                values={selectedIssuers}
                onChange={(next) => setBody({ ...body, issuer_ids: next })}
                options={issuerRows.map((issuer) => ({
                  value: String(issuer.id),
                  title: issuer.name,
                  mono: true,
                  text: label(issuer.type),
                  badges: (
                    <>
                      {issuer.default ? <Badge tone="accent" square>Default</Badge> : null}
                      {issuer.status !== "active" ? <Badge square>Disabled</Badge> : null}
                    </>
                  )
                }))}
                help={selectedIssuers.length
                  ? `${selectedIssuers.length} issuer${selectedIssuers.length === 1 ? "" : "s"} selected. You can change the list later on the Issuers tab.`
                  : "No issuer selected. The application cannot get certificates until an admin adds an issuer."}
              />
            ) : <span className="muted">{issuerList.loading ? "Loading issuers" : "No issuers. Create an issuer first."}</span>}
          </FormSection>
          <FormSection title="Network" description="Optional. When you add IP ranges, the clients must also connect from one of them.">
            <ListInput label="Trusted source IPs" values={body.trusted_source_cidrs} onChange={(v) => setBody({ ...body, trusted_source_cidrs: v })} mode="ip_or_cidr" placeholder="203.0.113.10 or 10.0.0.0/8" help="Leave empty to allow any source IP. The token is always necessary." />
          </FormSection>
          <div className="form-foot">
            <button type="button" className="btn" onClick={() => props.navigate("/applications")}>Cancel</button>
            <button type="submit" className="btn primary" disabled={pending || !body.name || !body.display_name || Boolean(nameError)}>{pending ? "Creating…" : "Create"}</button>
          </div>
        </form>
        <div className="stack">
          <Card title="After you create it">
            <ol className="steps">
              <li><span><strong>Create a token</strong>Give it to the client, for example the Kubernetes operator.</span></li>
              <li><span><strong>Grant access</strong>Give people a role on the application.</span></li>
              <li><span><strong>Get certificates</strong>The client creates certificates for names inside the domain scopes.</span></li>
            </ol>
          </Card>
        </div>
      </div>
    </>
  );
}

// Used by the profile page and others that show grant lists.
export function grantColumns(): Column[] {
  return [
    { key: "application", header: "Application", render: (grant) => grant.application_id ? <Link to={`/applications/${grant.application_id}`}>{grant.application_name || grant.application_id}</Link> : grant.application_name },
    { key: "role", header: "Role", render: (grant) => <RoleBadge role={grant.role} /> },
    { key: "created", header: "Granted", render: (grant) => <span title={absTime(grant.created_at)}>{relTime(grant.created_at)}</span> }
  ];
}

