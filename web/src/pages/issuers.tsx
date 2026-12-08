import { Check, Globe2, Lock, Pencil, Plus } from "lucide-react";
import { useEffect, useState } from "react";
import { api, isAdmin } from "../lib/session";
import { blockingError, errorText, initialLoading, mutate } from "../lib/data";
import { absDate, absTime, formatDuration, label, relTime } from "../lib/format";
import { useAsync, usePagedList } from "../lib/hooks";
import {
  httpsURLError, letsEncryptProductionDirectoryURL, letsEncryptStagingDirectoryURL, required, validateField, vaultSegmentError
} from "../lib/validation";
import type { PageProps } from "../routes";
import { Badge, Callout, Card, DetailList, ErrorBox, Link, Loading, PageHeader, RefreshButton, StatusBadge } from "../ui/core";
import { CheckboxField, FormSection, SelectField, TextField } from "../ui/fields";
import { DataTable, type Column } from "../ui/table";
import { ForbiddenPage } from "./common";

function issuerEndpoint(issuer: any) {
  return issuer.directory_url || issuer.vault?.address || "";
}

export function IssuersPage(props: PageProps) {
  const [refresh, setRefresh] = useState(0);
  const list = usePagedList<{ issuers: any[] }>(props.session, isAdmin(props.session) ? "/v1/issuers?limit=100" : "", [refresh]);
  if (!isAdmin(props.session)) return <ForbiddenPage title="Issuers" />;
  const columns: Column[] = [
    {
      key: "name",
      header: "Issuer",
      render: (issuer) => (
        <span className="row" style={{ gap: 8 }}>
          <Link to={`/issuers/${issuer.id}`} className="cell-primary mono">{issuer.name}</Link>
          {issuer.default ? <Badge tone="accent" square>Default</Badge> : null}
        </span>
      )
    },
    { key: "type", header: "Type", render: (issuer) => <Badge tone="plain" square>{issuer.type === "vault" ? <Lock size={11} aria-hidden="true" /> : <Globe2 size={11} aria-hidden="true" />}{label(issuer.type)} <span className="sr-only">({issuer.type})</span></Badge> },
    { key: "endpoint", header: "Endpoint", className: "hide-sm", render: (issuer) => <span className="mono subtle endpoint" title={issuerEndpoint(issuer)}>{issuerEndpoint(issuer)}</span> },
    { key: "status", header: "Status", render: (issuer) => <StatusBadge status={issuer.status} /> },
    { key: "window", header: "Renewal window", className: "hide-xs nowrap", render: (issuer) => `${formatDuration(issuer.renewal_window_seconds)} before expiry` },
    { key: "certs", header: "Certificates", className: "num hide-xs", render: (issuer) => issuer.certificate_count ?? "—" }
  ];
  return (
    <>
      <PageHeader
        title="Issuers"
        sub="Certificate authorities that sign certificates. An application can use only the issuers on its allowlist."
        actions={
          <>
            <RefreshButton loading={list.loading} onRefresh={() => setRefresh((v) => v + 1)} />
            <button type="button" className="btn primary" onClick={() => props.navigate("/issuers/new")}><Plus size={15} aria-hidden="true" />Add issuer</button>
          </>
        }
      />
      <DataTable result={list} caption="Issuers" columns={columns} onRowClick={(issuer) => props.navigate(`/issuers/${issuer.id}`)} empty={{ title: "No issuers", text: "Add an issuer before you create certificates." }} />
    </>
  );
}

const emptyIssuerEdit = { default: false, status: "active", renewal_window_seconds: "2592000", contact_email: "", vault_address: "", vault_role: "", vault_auth_mount: "", vault_role_id: "", vault_secret_id: "" };

export function IssuerDetailPage(props: PageProps) {
  const id = props.route.id || "";
  const [refresh, setRefresh] = useState(0);
  const reload = () => setRefresh((v) => v + 1);
  const detail = useAsync<{ issuer: any }>(props.session, id && isAdmin(props.session) ? `/v1/issuers/${id}` : "", [id, refresh]);
  const issuer = detail.data?.issuer || {};
  const isVault = issuer.type === "vault";
  const [editing, setEditing] = useState(false);
  const [body, setBody] = useState(emptyIssuerEdit);
  useEffect(() => {
    setEditing(false);
    setBody(emptyIssuerEdit);
  }, [id]);
  const crumbs = [{ label: "Issuers", to: "/issuers" }, { label: issuer.name || "Issuer" }];
  if (!isAdmin(props.session)) return <ForbiddenPage title="Issuers" />;
  if (initialLoading(detail)) return <><PageHeader title="Issuer" crumbs={crumbs} /><Loading /></>;
  if (blockingError(detail)) return <><PageHeader title="Issuer" crumbs={crumbs} /><ErrorBox error={detail.error} /></>;
  const begin = () => {
    setBody({
      ...emptyIssuerEdit,
      default: Boolean(issuer.default),
      status: issuer.status || "active",
      renewal_window_seconds: String(issuer.renewal_window_seconds || 2592000),
      contact_email: issuer.contact_email || "",
      vault_address: issuer.vault?.address || "",
      vault_role: issuer.vault?.role || "",
      vault_auth_mount: issuer.vault?.auth?.mount || ""
    });
    setEditing(true);
  };
  const cancel = () => {
    setEditing(false);
    setBody(emptyIssuerEdit);
  };
  const save = (e: Event) => {
    e.preventDefault();
    let error = validateField("status", body.status) || (Number(body.renewal_window_seconds) <= 0 ? "renewal_window_seconds must be positive" : "");
    let payload: Record<string, unknown>;
    if (isVault) {
      const replaceCredentials = Boolean(body.vault_role_id || body.vault_secret_id);
      error = error || httpsURLError(body.vault_address, "vault_address") || vaultSegmentError(body.vault_role, "vault_role") || vaultSegmentError(body.vault_auth_mount, "vault_auth_mount") ||
        (replaceCredentials && !(body.vault_role_id && body.vault_secret_id) ? "Role ID and Secret ID must be replaced together" : "");
      const vault: Record<string, unknown> = {};
      const auth: Record<string, unknown> = {};
      if (body.vault_address !== issuer.vault?.address) vault.address = body.vault_address;
      if (body.vault_role !== issuer.vault?.role) vault.role = body.vault_role;
      if (body.vault_auth_mount !== issuer.vault?.auth?.mount) auth.mount = body.vault_auth_mount;
      if (replaceCredentials) {
        auth.role_id = body.vault_role_id;
        auth.secret_id = body.vault_secret_id;
      }
      if (Object.keys(auth).length) vault.auth = auth;
      payload = { status: body.status, renewal_window_seconds: Number(body.renewal_window_seconds) };
      if (Object.keys(vault).length) payload.vault = vault;
    } else {
      error = error || validateField("contact_email", body.contact_email);
      payload = { default: body.default, status: body.status, renewal_window_seconds: Number(body.renewal_window_seconds), contact_email: body.contact_email };
    }
    if (error) return props.notify(error, "error");
    void mutate(props.session, props.notify, "PATCH", `/v1/issuers/${id}`, payload, "Issuer saved", () => {
      setEditing(false);
      setBody(emptyIssuerEdit);
      reload();
    });
  };
  const set = (key: keyof typeof emptyIssuerEdit) => (value: any) => setBody({ ...body, [key]: value });
  return (
    <>
      <PageHeader
        crumbs={crumbs}
        mono
        title={issuer.name}
        badges={<><StatusBadge status={issuer.status} /><Badge tone="plain" square>{label(issuer.type)}</Badge>{issuer.default ? <Badge tone="accent" square>Default</Badge> : null}</>}
        meta={<><span>Created {absDate(issuer.created_at)}</span><span title={absTime(issuer.updated_at)}>Updated {relTime(issuer.updated_at)}</span></>}
        actions={<RefreshButton loading={detail.loading} onRefresh={reload} />}
      />
      <div className="grid detail">
        <form className="card" onSubmit={save}>
          <div className="card-head">
            <div className="card-head-text"><h2>Configuration</h2></div>
            <div className="card-head-action">
              {editing ? (
                <>
                  <button type="button" className="btn sm" onClick={cancel}>Cancel</button>
                  <button type="submit" className="btn sm primary"><Check size={14} aria-hidden="true" />Save</button>
                </>
              ) : <button type="button" className="btn sm" onClick={begin}><Pencil size={13} aria-hidden="true" />Edit</button>}
            </div>
          </div>
          <DetailList rows={[
            ["Type", label(issuer.type)],
            isVault ? null : ["Default", editing ? <CheckboxField label="Default issuer" help="Certificates without an issuer use the default issuer." checked={body.default} onChange={set("default")} /> : issuer.default ? "Yes" : "No"],
            ["Status", editing ? <SelectField label="Status" value={body.status} onChange={set("status")} options={[["active", "Active"], ["disabled", "Disabled"]]} /> : <StatusBadge status={issuer.status} />],
            ["Renewal window", editing ? <TextField label="Renewal window (seconds)" type="number" value={body.renewal_window_seconds} onChange={set("renewal_window_seconds")} help={formatDuration(Number(body.renewal_window_seconds)) ? `${formatDuration(Number(body.renewal_window_seconds))} before expiry` : undefined} /> : `${formatDuration(issuer.renewal_window_seconds)} before expiry`],
            ...(isVault ? [
              ["Vault address", editing ? <TextField label="Vault address" type="url" mono value={body.vault_address} onChange={set("vault_address")} /> : <span className="mono">{issuer.vault?.address}</span>] as [string, unknown],
              ["Vault mount", <span className="mono">{issuer.vault?.mount}</span>] as [string, unknown],
              ["Vault role", editing ? <TextField label="Vault role" mono value={body.vault_role} onChange={set("vault_role")} help="Certhub does not test the role. The AppRole policy must allow sign/<role>. The next issuance uses it." /> : <span className="mono">{issuer.vault?.role}</span>] as [string, unknown],
              ["Auth mount", editing ? <TextField label="Auth mount" mono value={body.vault_auth_mount} onChange={set("vault_auth_mount")} /> : <span className="mono">{issuer.vault?.auth?.mount}</span>] as [string, unknown],
              ["Credentials updated", issuer.vault?.auth?.updated_at ? <time dateTime={issuer.vault.auth.updated_at} title={issuer.vault.auth.updated_at}>{absTime(issuer.vault.auth.updated_at)} · {relTime(issuer.vault.auth.updated_at)}</time> : null] as [string, unknown],
              editing ? ["Replace credentials", (
                <div className="stack" style={{ gap: 10 }}>
                  <TextField label="Role ID" type="password" value={body.vault_role_id} onChange={set("vault_role_id")} autoComplete="new-password" />
                  <TextField label="Secret ID" type="password" value={body.vault_secret_id} onChange={set("vault_secret_id")} autoComplete="new-password" help="Leave both empty to keep the current credentials. Certhub never shows them." />
                </div>
              )] as [string, unknown] : null
            ] : [
              ["Directory URL", <span className="mono">{issuer.directory_url}</span>] as [string, unknown],
              ["Contact email", editing ? <TextField label="Contact email" type="email" value={body.contact_email} onChange={set("contact_email")} /> : issuer.contact_email] as [string, unknown],
              ["ACME account", issuer.acme_account_status ? <StatusBadge status={issuer.acme_account_status} /> : null] as [string, unknown]
            ])
          ]} />
        </form>
        <div className="stack side">
          <Card title="Usage" flush>
            <DetailList compact rows={[
              ["Certificates", issuer.certificate_count ?? "—"],
              ["Default", issuer.default ? "Yes" : "No"]
            ]} />
          </Card>
          {isVault ? <Callout title="The Vault role decides the key types">A key type that the role does not allow fails at issuance. Applications must also have this issuer on their allowlist.</Callout> : null}
        </div>
      </div>
    </>
  );
}

export function IssuerCreatePage(props: PageProps) {
  const [preset, setPreset] = useState("letsencrypt_production");
  const [pending, setPending] = useState(false);
  const [body, setBody] = useState({
    name: "letsencrypt_production",
    type: "acme",
    directory_url: letsEncryptProductionDirectoryURL,
    default: true,
    status: "active",
    renewal_window_seconds: "2592000",
    contact_email: "",
    vault_address: "",
    vault_mount: "",
    vault_role: "",
    vault_auth_mount: "approle",
    vault_role_id: "",
    vault_secret_id: ""
  });
  const crumbs = [{ label: "Issuers", to: "/issuers" }, { label: "Add issuer" }];
  if (!isAdmin(props.session)) return <ForbiddenPage title="Add issuer" crumbs={crumbs} />;
  const isVault = body.type === "vault";
  const set = (key: keyof typeof body) => (value: any) => setBody({ ...body, [key]: value });
  const applyPreset = (value: string) => {
    setPreset(value);
    if (value === "letsencrypt_production") setBody({ ...body, name: "letsencrypt_production", directory_url: letsEncryptProductionDirectoryURL });
    if (value === "letsencrypt_staging") setBody({ ...body, name: "letsencrypt_staging", directory_url: letsEncryptStagingDirectoryURL, default: false });
  };
  const applyType = (value: string) => {
    // A vault issuer is never the default issuer. Its renewal window must fit
    // the Vault role ttl: 15 days for the 30-day leaves of the PKI design.
    if (value === "vault") setBody({ ...body, type: value, name: body.name.startsWith("letsencrypt_") ? "" : body.name, default: false, renewal_window_seconds: "1296000" });
    else setBody({ ...body, type: value, renewal_window_seconds: "2592000" });
  };
  const submit = async (e: Event) => {
    e.preventDefault();
    let error: string;
    let payload: Record<string, unknown>;
    if (isVault) {
      error = required(body.name, "name") || validateField("name", body.name) || required(body.vault_address, "vault_address") || httpsURLError(body.vault_address, "vault_address") ||
        vaultSegmentError(body.vault_mount, "vault_mount") || vaultSegmentError(body.vault_role, "vault_role") || vaultSegmentError(body.vault_auth_mount, "vault_auth_mount") ||
        required(body.vault_role_id, "vault_role_id") || required(body.vault_secret_id, "vault_secret_id") || validateField("status", body.status) ||
        (Number(body.renewal_window_seconds) <= 0 ? "renewal_window_seconds is required" : "");
      payload = {
        name: body.name,
        type: "vault",
        status: body.status,
        renewal_window_seconds: Number(body.renewal_window_seconds),
        vault: { address: body.vault_address, mount: body.vault_mount, role: body.vault_role, auth: { mount: body.vault_auth_mount, role_id: body.vault_role_id, secret_id: body.vault_secret_id } }
      };
    } else {
      error = required(body.name, "name") || required(body.directory_url, "directory_url") || required(body.contact_email, "contact_email") || validateField("name", body.name) || validateField("directory_url", body.directory_url) || validateField("status", body.status) || validateField("contact_email", body.contact_email);
      payload = { name: body.name, type: "acme", directory_url: body.directory_url, default: body.default, status: body.status, renewal_window_seconds: Number(body.renewal_window_seconds || 2592000), contact_email: body.contact_email };
    }
    if (error) return props.notify(error, "error");
    setPending(true);
    const result = await api("/v1/issuers", props.session, { method: "POST", body: JSON.stringify(payload) });
    setPending(false);
    if (result.error) return props.notify(errorText(result), "error");
    props.notify("Issuer saved", "ok");
    props.navigate("/issuers");
  };
  const windowText = formatDuration(Number(body.renewal_window_seconds));
  return (
    <>
      <PageHeader crumbs={crumbs} title="Add issuer" sub="An issuer is a certificate authority. Certhub supports ACME (for example Let's Encrypt) and Vault PKI." />
      <div className="form-layout">
        <form className="card form-card" onSubmit={submit}>
          <FormSection title="Type">
            <div className="form-fields cols">
              <SelectField label="Issuer type" value={body.type} onChange={applyType} options={[["acme", "ACME"], ["vault", "Vault PKI"]]} />
              {isVault ? null : <SelectField label="Directory preset" value={preset} onChange={applyPreset} options={[["letsencrypt_production", "Let's Encrypt production"], ["letsencrypt_staging", "Let's Encrypt staging"], ["custom", "Custom"]]} />}
            </div>
          </FormSection>
          <FormSection title="Identity">
            <TextField label="Name" value={body.name} onChange={set("name")} mono error={body.name ? validateField("name", body.name) : ""} help="Lowercase letters, digits, _, ., and -. Applications and clients use this name." />
            {isVault ? null : <TextField label="Directory URL" type="url" mono value={body.directory_url} onChange={set("directory_url")} />}
            {isVault ? null : <TextField label="Contact email" type="email" value={body.contact_email} onChange={set("contact_email")} help="The ACME account email. The CA sends expiry and policy notices to it." />}
            {isVault ? null : <CheckboxField label="Default issuer" help="Certificates without an issuer use the default issuer." checked={body.default} onChange={set("default")} />}
          </FormSection>
          {isVault ? (
            <FormSection title="Vault" description="Certhub logs in to Vault with AppRole and signs certificates with the PKI role.">
              <TextField label="Vault address" type="url" mono value={body.vault_address} onChange={set("vault_address")} placeholder="vault.example.com:8200 (https only)" />
              <div className="form-fields cols">
                <TextField label="Vault mount" mono value={body.vault_mount} onChange={set("vault_mount")} placeholder="pki_int" />
                <TextField label="Vault role" mono value={body.vault_role} onChange={set("vault_role")} placeholder="certhub" />
                <TextField label="Auth mount" mono value={body.vault_auth_mount} onChange={set("vault_auth_mount")} />
              </div>
              <div className="form-fields cols">
                <TextField label="Role ID" type="password" value={body.vault_role_id} onChange={set("vault_role_id")} autoComplete="new-password" />
                <TextField label="Secret ID" type="password" value={body.vault_secret_id} onChange={set("vault_secret_id")} autoComplete="new-password" help="Certhub stores the credentials encrypted and never shows them." />
              </div>
            </FormSection>
          ) : null}
          <FormSection title="Renewal">
            <div className="form-fields cols">
              <TextField label="Renewal window (seconds)" type="number" value={body.renewal_window_seconds} onChange={set("renewal_window_seconds")} help={windowText ? `Certhub renews ${windowText} before expiry.` : undefined} />
              <SelectField label="Status" value={body.status} onChange={set("status")} options={[["active", "Active"], ["disabled", "Disabled"]]} />
            </div>
          </FormSection>
          <div className="form-foot">
            <button type="button" className="btn" onClick={() => props.navigate("/issuers")}>Cancel</button>
            <button type="submit" className="btn primary" disabled={pending}>{pending ? "Creating…" : "Create"}</button>
          </div>
        </form>
        <div className="stack">
          <Card title="After you add it">
            <ol className="steps">
              <li><span><strong>Add it to applications</strong>Each application has an issuer allowlist.</span></li>
              <li><span><strong>Add a DNS provider</strong>ACME issuers need DNS-01 validation.</span></li>
            </ol>
          </Card>
        </div>
      </div>
    </>
  );
}
