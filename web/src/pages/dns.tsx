import { Check, Pencil, Plus, RefreshCw, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";
import { api, isAdmin } from "../lib/session";
import { blockingError, errorText, initialLoading, loadingAny, mutate, resourceMap, rowsOf } from "../lib/data";
import { absDate, absTime, label, relTime } from "../lib/format";
import { useAllPages, useAsync, usePagedList } from "../lib/hooks";
import { listError, required, validateField } from "../lib/validation";
import type { PageProps } from "../routes";
import { Badge, Callout, Card, DetailList, ErrorBox, Link, Loading, PageHeader, RefreshButton, StatusBadge, Tabs } from "../ui/core";
import { FormSection, ListInput, RadioCards, SelectField, TextField } from "../ui/fields";
import { DataTable, type Column } from "../ui/table";
import { ForbiddenPage } from "./common";

function refreshStatus(provider: any) {
  const status = provider.zone_refresh_status;
  return <StatusBadge status={status} text={status === "idle" ? "Idle" : undefined} />;
}

export function DNSPage(props: PageProps) {
  const [refresh, setRefresh] = useState(0);
  const list = usePagedList<{ dns_providers: any[] }>(props.session, isAdmin(props.session) ? "/v1/dns-providers?limit=100" : "", [refresh]);
  if (!isAdmin(props.session)) return <ForbiddenPage title="DNS providers" />;
  const columns: Column[] = [
    {
      key: "name",
      header: "Provider",
      render: (provider) => (
        <>
          <Link to={`/dns-providers/${provider.id}`} className="cell-primary mono">{provider.name}</Link>
          <div className="cell-secondary">{label(provider.type)}</div>
        </>
      )
    },
    { key: "status", header: "Status", render: (provider) => <StatusBadge status={provider.status} /> },
    { key: "zones", header: "Zones", className: "nowrap", render: (provider) => <><strong className="num">{provider.zone_count ?? "—"}</strong> <span className="muted">· {provider.zone_mode === "auto" ? "found automatically" : "added by hand"}</span></> },
    { key: "refresh", header: "Zone refresh", className: "hide-xs", render: refreshStatus },
    { key: "last", header: "Last refresh", className: "hide-sm nowrap", render: (provider) => provider.last_zone_refresh_at ? <span title={absTime(provider.last_zone_refresh_at)}>{relTime(provider.last_zone_refresh_at)}</span> : <span className="muted">—</span> }
  ];
  return (
    <>
      <PageHeader
        title="DNS providers"
        sub="Certhub writes DNS-01 challenge records with these providers. Each zone belongs to one provider."
        actions={
          <>
            <RefreshButton loading={list.loading} onRefresh={() => setRefresh((v) => v + 1)} />
            <button type="button" className="btn primary" onClick={() => props.navigate("/dns-providers/new")}><Plus size={15} aria-hidden="true" />Add DNS provider</button>
          </>
        }
      />
      <DataTable result={list} caption="DNS providers" columns={columns} onRowClick={(provider) => props.navigate(`/dns-providers/${provider.id}`)} empty={{ title: "No DNS providers", text: "ACME issuers need a DNS provider for the DNS-01 validation." }} />
    </>
  );
}

const emptyEdit = { zone_mode: "auto", status: "active", api_token: "", api_key: "" };

export function DNSDetailPage(props: PageProps) {
  const id = props.route.id || "";
  const admin = isAdmin(props.session);
  const [refresh, setRefresh] = useState(0);
  const reload = () => setRefresh((v) => v + 1);
  const [tab, setTab] = useState<"zones" | "discovered">("zones");
  const detail = useAsync<{ dns_provider: any }>(props.session, id && admin ? `/v1/dns-providers/${id}` : "", [id, refresh]);
  const provider = detail.data?.dns_provider || {};
  const providers = useAllPages<{ dns_providers: any[] }>(props.session, admin ? "/v1/dns-providers?limit=100" : "", [refresh]);
  const zones = usePagedList<{ zones: any[] }>(props.session, id && admin ? `/v1/dns-providers/${id}/zones?limit=100` : "", [id, refresh]);
  const discovered = useAsync<{ zones: any[] }>(props.session, id && admin ? `/v1/dns-providers/${id}/zones/discovered?limit=100` : "", [id, refresh]);
  const [editing, setEditing] = useState(false);
  const [body, setBody] = useState(emptyEdit);
  const [zoneName, setZoneName] = useState("");
  const base = `/v1/dns-providers/${id}`;
  useEffect(() => {
    setEditing(false);
    setBody(emptyEdit);
  }, [id]);
  const crumbs = [{ label: "DNS providers", to: "/dns-providers" }, { label: provider.name || "DNS provider" }];
  if (!admin) return <ForbiddenPage title="DNS providers" />;
  if (initialLoading(detail)) return <><PageHeader title="DNS provider" crumbs={crumbs} /><Loading /></>;
  if (blockingError(detail)) return <><PageHeader title="DNS provider" crumbs={crumbs} /><ErrorBox error={detail.error} /></>;
  const providerByID = resourceMap(rowsOf(providers));
  const manual = provider.zone_mode === "manual";
  const begin = () => {
    setBody({ zone_mode: provider.zone_mode || "auto", status: provider.status || "active", api_token: "", api_key: "" });
    setEditing(true);
  };
  const cancel = () => {
    setEditing(false);
    setBody(emptyEdit);
  };
  const save = (e: Event) => {
    e.preventDefault();
    const error = validateField("zone_mode", body.zone_mode) || validateField("status", body.status);
    if (error) return props.notify(error, "error");
    const payload: Record<string, unknown> = { zone_mode: body.zone_mode, status: body.status };
    if (provider?.type === "cloudflare" && body.api_token) payload.credentials = { api_token: body.api_token };
    if (provider?.type === "arvancloud" && body.api_key) payload.credentials = { api_key: body.api_key };
    void mutate(props.session, props.notify, "PATCH", base, payload, "DNS provider saved", () => {
      setEditing(false);
      setBody(emptyEdit);
      reload();
    });
  };
  const zoneError = zoneName ? validateField("zone_name", zoneName.trim().toLowerCase()) : "";
  const addZone = (name: string) => mutate(props.session, props.notify, "POST", `${base}/zones`, { zone_name: name }, `Zone ${name} added`, () => {
    setZoneName("");
    reload();
  });
  const zoneColumns: (Column | null)[] = [
    { key: "zone", header: "Zone", render: (zone) => <span className="cell-primary mono">{zone.zone_name}</span> },
    { key: "created", header: "Added", render: (zone) => <span title={absTime(zone.created_at)}>{relTime(zone.created_at)}</span> },
    manual ? {
      key: "actions",
      header: <span className="sr-only">Actions</span>,
      className: "actions",
      render: (zone) => <button type="button" className="btn sm danger-outline" aria-label={`Delete ${zone.zone_name}`} onClick={() => void mutate(props.session, props.notify, "DELETE", `${base}/zones/${zone.id}`, undefined, `Zone ${zone.zone_name} deleted`, reload)}><Trash2 size={13} aria-hidden="true" />Delete</button>
    } : null
  ];
  const discoveredColumns: (Column | null)[] = [
    { key: "zone", header: "Zone", render: (zone) => <span className="cell-primary mono">{zone.zone_name}</span> },
    { key: "configured", header: "Configured", render: (zone) => zone.already_configured ? <Badge tone="ok">Yes</Badge> : <span className="muted">No</span> },
    { key: "conflict", header: "Other provider", render: (zone) => zone.conflict_dns_provider_id ? (providerByID.get(zone.conflict_dns_provider_id)?.name || "Configured by another provider") : <span className="muted">—</span> },
    manual ? {
      key: "actions",
      header: <span className="sr-only">Actions</span>,
      className: "actions",
      render: (zone) => <button type="button" className="btn sm" disabled={zone.already_configured} aria-label={`Add ${zone.zone_name}`} onClick={() => void addZone(zone.zone_name)}><Plus size={13} aria-hidden="true" />Add</button>
    } : null
  ];
  return (
    <>
      <PageHeader
        crumbs={crumbs}
        mono
        title={provider.name}
        badges={<><StatusBadge status={provider.status} /><Badge tone="plain" square>{label(provider.type)}</Badge></>}
        meta={<><span>{manual ? "Zones added by hand" : "Zones found automatically"}</span><span>Created {absDate(provider.created_at)}</span></>}
        actions={
          <>
            <RefreshButton loading={loadingAny(detail, providers, zones, discovered)} onRefresh={reload} />
            <button type="button" className="btn" onClick={() => void mutate(props.session, props.notify, "POST", `${base}/zones/refresh`, {}, "Zone refresh started", reload)}><RefreshCw size={15} aria-hidden="true" />Refresh zones</button>
          </>
        }
      />
      {provider.zone_refresh_failure_code ? (
        <div style={{ marginBottom: 16 }}>
          <Callout tone="bad" title={`The last zone refresh failed: ${label(provider.zone_refresh_failure_code)}`}>{provider.zone_refresh_failure_message || "Check the credentials of the provider."}</Callout>
        </div>
      ) : null}
      <div className="grid detail">
        <div className="stack">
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
              ["Type", label(provider.type)],
              ["Zone mode", editing ? <SelectField label="Zone mode" value={body.zone_mode} onChange={(v) => setBody({ ...body, zone_mode: v })} options={[["auto", "Automatic"], ["manual", "Manual"]]} help="Automatic: Certhub finds the zones with the API. Manual: you add each zone." /> : label(provider.zone_mode)],
              ["Status", editing ? <SelectField label="Status" value={body.status} onChange={(v) => setBody({ ...body, status: v })} options={[["active", "Active"], ["disabled", "Disabled"]]} /> : <StatusBadge status={provider.status} />],
              editing && provider.type === "cloudflare" ? ["Replace API token", <TextField label="New API token" type="password" value={body.api_token} onChange={(v) => setBody({ ...body, api_token: v })} autoComplete="new-password" help="Leave empty to keep the current token. Certhub never shows it." />] : null,
              editing && provider.type === "arvancloud" ? ["Replace API key", <TextField label="New API key" type="password" value={body.api_key} onChange={(v) => setBody({ ...body, api_key: v })} autoComplete="new-password" help="Leave empty to keep the current key. Certhub never shows it." />] : null,
              ["Zone refresh", refreshStatus(provider)],
              ["Last refresh", provider.last_zone_refresh_at ? absTime(provider.last_zone_refresh_at) : null],
              ["Updated", absTime(provider.updated_at)]
            ]} />
          </form>
          <div>
            <Tabs ariaLabel="Zones" value={tab} onChange={setTab} tabs={[{ id: "zones", label: "Zones", count: (zones.data as any)?.pagination?.total }, { id: "discovered", label: "Discovered zones", count: rowsOf(discovered).length }]} />
            {tab === "zones" ? (
              <DataTable
                result={zones}
                caption="Zones"
                columns={zoneColumns}
                toolbar={manual ? (
                  <form className="inline-form" onSubmit={(e: Event) => { e.preventDefault(); if (zoneName.trim() && !zoneError) void addZone(zoneName.trim().toLowerCase()); }}>
                    <TextField label="Zone name" value={zoneName} onChange={setZoneName} mono placeholder="example.com" error={zoneError} />
                    <button type="submit" className="btn primary" disabled={!zoneName.trim() || Boolean(zoneError)}><Plus size={14} aria-hidden="true" />Add zone</button>
                  </form>
                ) : <span className="toolbar-note">Certhub finds the zones of this provider automatically. Use Refresh zones to update the list.</span>}
                empty={{ title: "No zones", text: manual ? "Add the zones that this provider manages." : "Refresh the zones to find them." }}
              />
            ) : (
              <DataTable result={discovered} caption="Discovered zones" columns={discoveredColumns} empty={{ title: "No discovered zones", text: "The provider API returned no zones." }} />
            )}
          </div>
        </div>
        <div className="stack side">
          <Card title="Summary" flush>
            <DetailList compact rows={[
              ["Zones", provider.zone_count ?? (zones.data as any)?.pagination?.total ?? "—"],
              ["Mode", label(provider.zone_mode)],
              ["Refresh", refreshStatus(provider)]
            ]} />
          </Card>
        </div>
      </div>
    </>
  );
}

export function DNSCreatePage(props: PageProps) {
  const [body, setBody] = useState({ name: "", type: "cloudflare", zone_mode: "auto", status: "active", api_token: "", api_key: "", manual_zones: [] as string[] });
  const [pending, setPending] = useState(false);
  const crumbs = [{ label: "DNS providers", to: "/dns-providers" }, { label: "Add DNS provider" }];
  if (!isAdmin(props.session)) return <ForbiddenPage title="Add DNS provider" crumbs={crumbs} />;
  const submit = async (e: Event) => {
    e.preventDefault();
    const secret = body.type === "cloudflare" ? body.api_token : body.api_key;
    const zoneError = body.zone_mode === "manual" ? listError(body.manual_zones, "manual_zones", "domain") : "";
    const error = required(body.name, "name") || validateField("name", body.name) || validateField("type", body.type) || validateField("zone_mode", body.zone_mode) || validateField("status", body.status) || (!secret ? "credentials are required" : "") || zoneError;
    if (error) return props.notify(error, "error");
    const credentials = body.type === "cloudflare" ? { api_token: body.api_token } : { api_key: body.api_key };
    setPending(true);
    const result = await api<any>("/v1/dns-providers", props.session, { method: "POST", body: JSON.stringify({ name: body.name, type: body.type, zone_mode: body.zone_mode, status: body.status, credentials }) });
    if (result.error) {
      setPending(false);
      return props.notify(errorText(result), "error");
    }
    const providerID = result.data?.dns_provider?.id;
    if (providerID && body.zone_mode === "manual") {
      for (const zone of body.manual_zones) {
        const zoneResult = await api(`/v1/dns-providers/${providerID}/zones`, props.session, { method: "POST", body: JSON.stringify({ zone_name: zone }) });
        if (zoneResult.error) {
          setPending(false);
          props.notify(`The DNS provider was created, but the zone ${zone} failed: ${errorText(zoneResult)}`, "error");
          props.navigate("/dns-providers");
          return;
        }
      }
    }
    setPending(false);
    props.notify("DNS provider saved", "ok");
    props.navigate("/dns-providers");
  };
  return (
    <>
      <PageHeader crumbs={crumbs} title="Add DNS provider" sub="Certhub uses the provider API to write DNS-01 challenge records." />
      <div className="form-layout">
        <form className="card form-card" onSubmit={submit}>
          <FormSection title="Provider">
            <TextField label="Name" value={body.name} onChange={(v) => setBody({ ...body, name: v })} mono placeholder="cloudflare_main" error={body.name ? validateField("name", body.name) : ""} autoFocus />
            <RadioCards label="Type" value={body.type} onChange={(v) => setBody({ ...body, type: v })} options={[{ value: "cloudflare", title: "Cloudflare" }, { value: "arvancloud", title: "ArvanCloud" }]} />
            {body.type === "cloudflare" ? <TextField label="API token" type="password" value={body.api_token} onChange={(v) => setBody({ ...body, api_token: v })} autoComplete="new-password" help="A token with DNS edit access to the zones. Certhub stores it encrypted and never shows it." /> : null}
            {body.type === "arvancloud" ? <TextField label="API key" type="password" value={body.api_key} onChange={(v) => setBody({ ...body, api_key: v })} autoComplete="new-password" help="Certhub stores the key encrypted and never shows it." /> : null}
          </FormSection>
          <FormSection title="Zones">
            <RadioCards label="Zone mode" value={body.zone_mode} onChange={(v) => setBody({ ...body, zone_mode: v })} options={[
              { value: "auto", title: "Automatic", text: "Certhub finds the zones" },
              { value: "manual", title: "Manual", text: "You add each zone" }
            ]} />
            {body.zone_mode === "manual" ? <ListInput label="Zones" values={body.manual_zones} onChange={(v) => setBody({ ...body, manual_zones: v })} mode="domain" placeholder="example.com" /> : null}
            <SelectField label="Status" value={body.status} onChange={(v) => setBody({ ...body, status: v })} options={[["active", "Active"], ["disabled", "Disabled"]]} />
          </FormSection>
          <div className="form-foot">
            <button type="button" className="btn" onClick={() => props.navigate("/dns-providers")}>Cancel</button>
            <button type="submit" className="btn primary" disabled={pending}>{pending ? "Creating…" : "Create"}</button>
          </div>
        </form>
      </div>
    </>
  );
}
