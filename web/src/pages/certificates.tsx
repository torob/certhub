import {
  Activity, AppWindow, BadgeCheck, CheckCircle2, CircleSlash, Clock, Download, KeyRound, Lock, Plus, Power, RefreshCw, RotateCcw, Server, Trash2, XCircle
} from "lucide-react";
import { useMemo, useState } from "react";
import { api, canManageApplication, isAdmin, isSystemApplication } from "../lib/session";
import { blockingError, downloadArchive, errorText, initialLoading, loadingAny, queryString, resourceMap, rowsOf } from "../lib/data";
import { absDate, absTime, appLabel, appTitle, certificateLabel, certificateTitle, daysLeft, jsonBlock, label, parseMetadata, relTime } from "../lib/format";
import { useAllPages, useAsync, useDebounced, usePagedList } from "../lib/hooks";
import { domainCoveredByScope, listError, validateField } from "../lib/validation";
import { certificateExpiryTone } from "../expiry-tone";
import { versionRevokeBody, versionRevokeStep, type VersionRevokeEvent } from "../version-revoke";
import type { PageProps } from "../routes";
import {
  Badge, Callout, Card, CopyText, DetailList, EmptyState, ErrorBox, FilterSelect, Link, Loading, PageHeader, RefreshButton, SearchBox, Segmented,
  StatusBadge, Tabs, ValidityTrack
} from "../ui/core";
import { FormSection, ListInput, RadioCards, SearchSelectField } from "../ui/fields";
import { Menu, Modal } from "../ui/overlay";
import { DataTable, type Column } from "../ui/table";
import { AuditTable, certificateColumns } from "./common";

type View = "all" | "attention" | "expiring" | "progress" | "failed";
const progressStatuses = ["pending", "validating_dns", "issuing", "renewing", "rotating_key"];
const keyTypeOptions = [["ecdsa-p384", "ECDSA P-384"], ["ecdsa-p256", "ECDSA P-256"], ["rsa-2048", "RSA 2048"], ["rsa-3072", "RSA 3072"], ["rsa-4096", "RSA 4096"]];

/* ================= List ================= */

export function CertificatesPage(props: PageProps) {
  const [refresh, setRefresh] = useState(0);
  const rawView = props.route.query.get("view") || "all";
  const view: View = (["all", "attention", "expiring", "progress", "failed"] as View[]).includes(rawView as View) ? rawView as View : "all";
  const [search, setSearch] = useState("");
  const [applicationID, setApplicationID] = useState(props.route.query.get("application") || "");
  const [issuer, setIssuer] = useState("");
  const [keyType, setKeyType] = useState("");
  const [enabled, setEnabled] = useState("");
  const [sort, setSort] = useState<"expires_asc" | "expires_desc">("expires_asc");
  const debouncedSearch = useDebounced(search.trim().toLowerCase());
  const expiresBefore = useMemo(() => new Date(Date.now() + 30 * 86_400_000).toISOString(), [refresh]);
  const viewFilter: Record<string, string | string[]> =
    view === "attention" ? { needs_attention: "true" } :
    view === "expiring" ? { expires_before: expiresBefore, status: ["ready", "renewing", "rotating_key"] } :
    view === "progress" ? { status: progressStatuses } :
    view === "failed" ? { status: "failed" } : {};
  const query = queryString({ ...viewFilter, search: debouncedSearch, application: applicationID, issuer, key_type: keyType, enabled, sort, limit: "100" });
  const list = usePagedList<{ certificates: any[] }>(props.session, `/v1/certificates?${query}`, [refresh, query]);
  const summary = useAsync<any>(props.session, "/v1/certificates/summary", [refresh]);
  const applications = useAllPages<{ applications: any[] }>(props.session, "/v1/applications?limit=100", [refresh]);
  const issuers = useAllPages<{ issuers: any[] }>(props.session, isAdmin(props.session) ? "/v1/issuers?limit=100" : "", [refresh]);
  const appByID = resourceMap(rowsOf(applications));
  const manageable = rowsOf(applications).filter((app) => canManageApplication(app, props.session) && !isSystemApplication(app) && app.status === "active");
  const s = summary.data;
  const count = (n: unknown) => (s ? Number(n || 0) : undefined);
  const filtered = Boolean(search || applicationID || issuer || keyType || enabled);
  const setView = (next: View) => props.navigate(next === "all" ? "/certificates" : `/certificates?view=${next}`, true);
  return (
    <>
      <PageHeader
        title="Certificates"
        sub="Every certificate that you can see. The soonest expiry is first."
        actions={
          <>
            <RefreshButton loading={loadingAny(list, summary, applications, issuers)} onRefresh={() => setRefresh((v) => v + 1)} />
            <button type="button" className="btn primary" disabled={!manageable.length} title={manageable.length ? undefined : "You do not manage an application"} onClick={() => props.navigate("/certificates/new")}>
              <Plus size={15} aria-hidden="true" />Create certificate
            </button>
          </>
        }
      />
      <DataTable
        result={list}
        caption="Certificates"
        columns={certificateColumns({ appByID, sort: sort === "expires_asc" ? "asc" : "desc", onSortExpiry: () => setSort(sort === "expires_asc" ? "expires_desc" : "expires_asc") })}
        onRowClick={(cert) => props.navigate(`/certificates/${cert.id}`)}
        toolbar={
          <>
            <Segmented
              ariaLabel="Quick views"
              value={view}
              onChange={setView}
              options={[
                { id: "all", label: "All", count: count(s?.total) },
                { id: "attention", label: "Needs attention", count: count(s?.needs_attention), tone: "bad" },
                { id: "expiring", label: "Expiring in 30 days", count: count(s?.expiring_within_30d), tone: "warn" },
                { id: "progress", label: "In progress", count: s ? progressStatuses.reduce((sum, status) => sum + Number(s.by_status?.[status] || 0), 0) : undefined },
                { id: "failed", label: "Failed", count: count(s?.by_status?.failed), tone: "bad" }
              ]}
            />
            <span className="toolbar-break" />
            <SearchBox label="Search domains" placeholder="Search domains" value={search} onChange={setSearch} />
            <FilterSelect label="Application" search value={applicationID} onChange={setApplicationID} options={rowsOf(applications).map((app) => ({ value: app.id, label: appTitle(app), detail: app.name }))} />
            {isAdmin(props.session) ? <FilterSelect label="Issuer" search value={issuer} onChange={setIssuer} options={rowsOf(issuers).map((row) => [row.name, `${row.name}${row.default ? " (default)" : ""}`])} /> : null}
            <FilterSelect label="Key type" value={keyType} onChange={setKeyType} options={keyTypeOptions} />
            <FilterSelect label="Lifecycle" value={enabled} onChange={setEnabled} options={[["true", "Enabled"], ["false", "Disabled"]]} />
            {filtered ? <button type="button" className="btn ghost sm" onClick={() => { setSearch(""); setApplicationID(""); setIssuer(""); setKeyType(""); setEnabled(""); }}>Clear filters</button> : null}
          </>
        }
        empty={{
          title: filtered || view !== "all" ? "No certificates match" : "No certificates yet",
          text: filtered || view !== "all" ? "Change the view or clear the filters." : manageable.length ? "Create a certificate for an application that you manage." : "Certificates show here when an application that you can see has one."
        }}
      />
    </>
  );
}

/* ================= Detail ================= */

export function CertificateDetailPage(props: PageProps) {
  const id = props.route.id || "";
  const [refresh, setRefresh] = useState(0);
  const [tab, setTab] = useState<"versions" | "audit">("versions");
  const [failureMessage, setFailureMessage] = useState("");
  const [togglePending, setTogglePending] = useState(false);
  const [actionPending, setActionPending] = useState(false);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deletePending, setDeletePending] = useState(false);
  const [downloadVersion, setDownloadVersion] = useState<any>(undefined);
  const [revokeTarget, setRevokeTarget] = useState<any>(undefined);
  const [revokePending, setRevokePending] = useState(false);
  const detail = useAsync<{ certificate: any }>(props.session, id ? `/v1/certificates/${id}` : "", [id, refresh]);
  const cert = detail.data?.certificate || {};
  const appAccess = useAsync<{ application: any }>(props.session, cert.application_id ? `/v1/applications/${cert.application_id}` : "", [cert.application_id, refresh]);
  const versions = usePagedList<{ versions: any[] }>(props.session, id ? `/v1/certificates/${id}/versions?limit=20` : "", [id, refresh]);
  const events = usePagedList<{ audit_events: any[] }>(props.session, id ? `/v1/certificates/${id}/events?limit=20` : "", [id, refresh]);
  const reload = () => setRefresh((value) => value + 1);
  const action = (path: string, okMessage: string) => {
    setActionPending(true);
    return api(`/v1/certificates/${id}${path}`, props.session, { method: "POST" }).then((r) => {
      props.notify(r.error ? errorText(r) : okMessage, r.error ? "error" : "ok");
      reload();
    }).finally(() => setActionPending(false));
  };
  const revokeVersion = (event: VersionRevokeEvent<any>) => {
    const step = versionRevokeStep(revokeTarget, event);
    setRevokeTarget(step.confirming);
    if (!step.send) return;
    setRevokePending(true);
    void api(`/v1/certificates/${id}/versions/${step.send.id}/revoke`, props.session, { method: "POST", body: JSON.stringify(versionRevokeBody) }).then((r) => {
      props.notify(r.error ? errorText(r) : `Version ${step.send.version} revoked`, r.error ? "error" : "ok");
      reload();
    }).finally(() => {
      setRevokePending(false);
      setRevokeTarget(undefined);
    });
  };
  const toggleEnabled = () => {
    setTogglePending(true);
    api(`/v1/certificates/${id}`, props.session, { method: "PATCH", body: JSON.stringify({ enabled: !cert.enabled }) }).then((r) => {
      props.notify(r.error ? errorText(r) : `Certificate lifecycle ${cert.enabled ? "disabled" : "enabled"}`, r.error ? "error" : "ok");
      reload();
    }).finally(() => setTogglePending(false));
  };
  const app = appAccess.data?.application;
  const appRole = app?.current_user_role;
  const appLoaded = Boolean(app);
  const reserved = isSystemApplication(app);
  const admin = isAdmin(props.session);
  const canDownloadArchive = appLoaded && !reserved && (admin || appRole === "certificate_reader" || appRole === "manager");
  const canLifecycle = appLoaded && !reserved && (admin || appRole === "manager");
  const hasActiveValidVersion = cert.has_active_valid_version === true;
  const hasIssuingVersion = cert.has_issuing_version === true;
  const versionRows = rowsOf(versions);
  const validVersionCount = versionRows.filter((version) => version.status === "valid").length;
  const transientStatus = progressStatuses.includes(cert.status);
  const enabled = cert.enabled === true;
  const expired = cert.status === "expired";
  const refreshing = loadingAny(detail, appAccess, versions, events);
  const controlsBusy = togglePending || actionPending || refreshing;
  const lifecycleOff = "The certificate lifecycle is disabled";
  const needsActive = "Needs an active valid version";
  const reissueHint = hasActiveValidVersion ? "Only when no active valid version exists" : hasIssuingVersion ? "Not while a version is issuing" : "Issue a new first version";
  const reasons: string[] = cert.attention_reasons || [];
  const latest = cert.latest_version;
  const failedVersion = versionRows.find((version) => version.status === "failed");
  const crumbs = [{ label: "Certificates", to: "/certificates" }, { label: certificateTitle(cert) }];
  if (initialLoading(detail)) return <><PageHeader title="Certificate" crumbs={crumbs} /><Loading /></>;
  if (blockingError(detail)) return <><PageHeader title="Certificate" crumbs={crumbs} /><ErrorBox error={detail.error} /></>;
  return (
    <>
      <PageHeader
        crumbs={crumbs}
        mono
        title={certificateTitle(cert)}
        badges={
          <>
            <StatusBadge status={cert.status} />
            {enabled ? <Badge tone="plain"><RefreshCw size={11} aria-hidden="true" />Auto-renew on</Badge> : <Badge tone=""><CircleSlash size={11} aria-hidden="true" />Lifecycle disabled</Badge>}
            {reserved ? <Badge tone="plain" square><Lock size={11} aria-hidden="true" />System</Badge> : null}
          </>
        }
        meta={
          <>
            <span><AppWindow size={14} aria-hidden="true" />{app ? <Link to={`/applications/${app.id}`}>{appTitle(app)}</Link> : "Application not visible"}</span>
            <span><Server size={14} aria-hidden="true" />{cert.issuer_name ? <span className="mono">{cert.issuer_name}</span> : "Default issuer"}</span>
            <span><KeyRound size={14} aria-hidden="true" />{label(cert.key_type)}</span>
            <span><Clock size={14} aria-hidden="true" />Created {absDate(cert.created_at)}</span>
          </>
        }
        actions={
          <>
            <RefreshButton loading={refreshing} onRefresh={reload} />
            {canDownloadArchive && !expired ? (
              <button type="button" className="btn" disabled={!hasActiveValidVersion} title={hasActiveValidVersion ? "Download the current certificate and private key" : needsActive} onClick={() => setDownloadVersion({})}>
                <Download size={15} aria-hidden="true" />Download
              </button>
            ) : null}
            {canLifecycle ? (
              <button type="button" className="btn" disabled={controlsBusy || !enabled || !hasActiveValidVersion} title={!enabled ? lifecycleOff : !hasActiveValidVersion ? needsActive : "Start a renewal now"} onClick={() => action("/renew", "Renewal requested")}>
                <RefreshCw size={15} aria-hidden="true" />Renew
              </button>
            ) : null}
            {canLifecycle ? (
              <Menu label="More certificate actions" entries={[
                { label: "Rotate key", hint: !enabled ? lifecycleOff : !hasActiveValidVersion ? needsActive : "Issue a new version with a new private key", icon: KeyRound, disabled: controlsBusy || !enabled || !hasActiveValidVersion, onSelect: () => action("/rotate-key", "Key rotation requested") },
                { label: "Reissue", hint: !enabled ? lifecycleOff : reissueHint, icon: RotateCcw, disabled: controlsBusy || !enabled || hasActiveValidVersion || hasIssuingVersion, onSelect: () => action("/reissue", "Reissue requested") },
                { label: enabled ? "Disable lifecycle" : "Enable lifecycle", hint: enabled ? "Stop renewals and other lifecycle work" : "Allow renewals and other lifecycle work", icon: Power, disabled: controlsBusy, onSelect: toggleEnabled },
                "separator",
                { label: "Delete certificate", hint: transientStatus || hasIssuingVersion ? "Wait until the certificate work is done" : "Permanent. Removes all versions and keys.", icon: Trash2, danger: true, disabled: controlsBusy || transientStatus || hasIssuingVersion, onSelect: () => setDeleteOpen(true) }
              ]} />
            ) : null}
          </>
        }
      />

      <div className="stack" style={{ marginBottom: 16 }}>
        {reserved ? (
          <Callout title="Certhub manages this certificate from its configuration">
            Certhub uses it for its own HTTPS. To change it, edit <code>server.public_hostname</code>, <code>self_certificate.issuer</code>, or <code>self_certificate.key_type</code> and restart the backend.
          </Callout>
        ) : null}
        {cert.failure_code || cert.failure_message ? (
          <Callout
            tone="bad"
            title={`Failed: ${label(cert.failure_code || "certificate_issuance_failed")}`}
            actions={
              <>
                {latest?.id || versionRows[0]?.id ? <Link className="btn sm" to={`/certificates/${id}/versions/${(versionRows[0] || latest).id}/events`}>View events</Link> : null}
                {canLifecycle && enabled && !hasActiveValidVersion && !hasIssuingVersion ? <button type="button" className="btn sm primary" disabled={controlsBusy} onClick={() => action("/reissue", "Reissue requested")}>Reissue</button> : null}
              </>
            }
          >
            {cert.failure_message || "The last issuance attempt failed."}
          </Callout>
        ) : null}
        {reasons.includes("renewal_failed") && failedVersion ? (
          <Callout tone="warn" title="The last renewal attempt failed" actions={<Link className="btn sm" to={`/certificates/${id}/versions/${failedVersion.id}/events`}>View events</Link>}>
            The current version is still valid and in use. {failedVersion.failure_code ? `Failure: ${label(failedVersion.failure_code)}.` : ""}
          </Callout>
        ) : null}
        {reasons.includes("renewal_overdue") ? <Callout tone="warn" title="The renewal is overdue">More than half of the renewal window has passed and no new version is issuing. Check the issuer and the DNS provider.</Callout> : null}
        {reasons.includes("issuer_disabled") ? <Callout tone="warn" title="The issuer of this certificate is disabled">Certhub cannot renew the certificate until an admin enables the issuer.</Callout> : null}
        {reasons.includes("issuer_revocation_failed") ? <Callout tone="warn" title="A revocation at the issuer failed">Certhub revoked the version, but the issuer did not confirm it. See the versions below.</Callout> : null}
        {!enabled ? <Callout title="The lifecycle is disabled">Certhub does not renew or rotate this certificate. Valid versions stay downloadable, and you can still revoke them.</Callout> : null}
      </div>

      <div className="grid detail">
        <div style={{ minWidth: 0 }}>
          <Tabs
            ariaLabel="Certificate sections"
            value={tab}
            onChange={setTab}
            tabs={[{ id: "versions", label: "Versions", count: (versions.data as any)?.pagination?.total ?? versionRows.length }, { id: "audit", label: "Audit events", count: (events.data as any)?.pagination?.total }]}
          />
          {tab === "versions" ? (
            <DataTable
              result={versions}
              caption="Certificate versions"
              columns={versionColumns({ certificateID: id, canDownload: canDownloadArchive, canLifecycle, onFailure: setFailureMessage, onDownload: setDownloadVersion, onRevoke: (version) => revokeVersion({ type: "request", version }) })}
              empty={{ title: "No versions yet", text: "The first version starts when the issuance job runs." }}
            />
          ) : (
            <AuditTable result={events} emptyText="No audit events for this certificate" />
          )}
        </div>
        <div className="stack side">
          <Card title="Validity">
            <ValidityCard cert={cert} />
          </Card>
          <Card title="Domains" sub={`${(cert.normalized_sans || []).length} subject alternative name${(cert.normalized_sans || []).length === 1 ? "" : "s"}`}>
            <div className="chips">{(cert.normalized_sans || []).map((san: string) => <span key={san} className="chip">{san}</span>)}</div>
          </Card>
          <Card title="Details" flush>
            <DetailList compact rows={[
              ["Version", latest ? `v${latest.version} · ${label(latest.reason)}` : null],
              ["SHA-256", latest?.fingerprint_sha256 ? <CopyText value={latest.fingerprint_sha256} display={`${latest.fingerprint_sha256.slice(0, 20)}…`} label="SHA-256 fingerprint" /> : null],
              ["Serial", latest?.serial_number ? <CopyText value={latest.serial_number} display={latest.serial_number.length > 24 ? `${latest.serial_number.slice(0, 22)}…` : latest.serial_number} label="serial number" /> : null],
              ["ID", <CopyText value={cert.id} display={`${String(cert.id).slice(0, 13)}…`} label="certificate ID" />],
              ["Lifecycle", canLifecycle ? (
                <button type="button" className="btn sm" disabled={controlsBusy} onClick={toggleEnabled}>{enabled ? "Enabled · Disable" : "Disabled · Enable"}</button>
              ) : enabled ? "Enabled" : "Disabled"],
              ["Updated", <span title={absTime(cert.updated_at)}>{relTime(cert.updated_at)}</span>]
            ]} />
          </Card>
        </div>
      </div>

      {failureMessage ? (
        <Modal title="Failure message" size="lg" onClose={() => setFailureMessage("")} footer={<button type="button" className="btn" onClick={() => setFailureMessage("")}>Close</button>}>
          <pre className="code" style={{ margin: 0 }}>{failureMessage}</pre>
        </Modal>
      ) : null}

      {downloadVersion ? (
        <Modal
          title={downloadVersion.id ? `Download version ${downloadVersion.version}?` : "Download the certificate archive?"}
          icon={<Lock size={18} aria-hidden="true" />}
          description="The archive has the private key. Certhub records the download in the audit log with your identity and IP address."
          size="sm"
          onClose={() => setDownloadVersion(undefined)}
          footer={
            <>
              <button type="button" className="btn" onClick={() => setDownloadVersion(undefined)}>Cancel</button>
              <button type="button" className="btn primary" onClick={() => {
                const version = downloadVersion;
                setDownloadVersion(undefined);
                void downloadArchive(props.session, cert.id, props.notify, version.id);
              }}><Download size={15} aria-hidden="true" />Download</button>
            </>
          }
        />
      ) : null}

      {revokeTarget ? (
        <Modal
          title="Revoke this version?"
          icon={<XCircle size={18} aria-hidden="true" />}
          tone="danger"
          busy={revokePending}
          size="sm"
          description={`Version ${revokeTarget.version} of ${certificateLabel(cert)}`}
          onClose={() => revokeVersion({ type: "close" })}
          footer={
            <>
              <button type="button" className="btn" disabled={revokePending} onClick={() => revokeVersion({ type: "close" })}>Cancel</button>
              <button type="button" className="btn danger" disabled={revokePending} onClick={() => revokeVersion({ type: "confirm" })}>{revokePending ? "Revoking…" : "Revoke permanently"}</button>
            </>
          }
        >
          <p>The material endpoints stop serving this version at once. Other active valid versions stay current.</p>
          <p className="muted">Reason: {label(versionRevokeBody.reason)}. Certhub also sends the revocation to the issuer when the issuer supports it. You cannot undo this.</p>
        </Modal>
      ) : null}

      {deleteOpen ? (
        <CertificateDeleteDialog
          certificate={cert}
          validVersionCount={validVersionCount}
          pending={deletePending}
          onClose={() => setDeleteOpen(false)}
          onDelete={async (force) => {
            setDeletePending(true);
            const result = await api(`/v1/certificates/${id}`, props.session, { method: "DELETE", body: JSON.stringify({ force }) });
            setDeletePending(false);
            if (result.error) {
              props.notify(errorText(result), "error");
              return;
            }
            props.notify("Certificate permanently deleted", "ok");
            props.navigate("/certificates");
          }}
        />
      ) : null}
    </>
  );
}

function ValidityCard(props: { cert: any }) {
  const latest = props.cert.latest_version;
  const days = daysLeft(latest?.not_after);
  if (!latest?.not_after || days === undefined) {
    return <p className="muted">{props.cert.status === "revoked" ? "All versions are revoked." : "No valid version yet."}</p>;
  }
  const tone = certificateExpiryTone({ notAfter: latest.not_after, renewalNotBefore: props.cert.renewal_not_before, attentionReasons: props.cert.attention_reasons });
  return (
    <div className={`validity ${tone}`}>
      <div className="validity-days">
        <strong>{days < 0 ? "Expired" : days < 1 ? `${Math.max(1, Math.round(days * 24))}h` : Math.floor(days)}</strong>
        <span>{days < 0 ? relTime(latest.not_after) : days < 1 ? "left" : "days left"}</span>
      </div>
      {latest.not_before ? <ValidityTrack notBefore={latest.not_before} notAfter={latest.not_after} renewalNotBefore={props.cert.renewal_not_before} /> : null}
      <div className="validity-legend"><span>{absDate(latest.not_before)}</span><span>{absDate(latest.not_after)}</span></div>
      <p className="validity-note">
        {!props.cert.enabled ? "Automatic renewal is off." :
          props.cert.renewal_not_before ? (new Date(props.cert.renewal_not_before).getTime() <= Date.now() ? "The renewal window is open. Certhub renews the certificate soon." : `Certhub renews it from ${absDate(props.cert.renewal_not_before)}, at the start of the renewal window.`) :
            "Certhub renews it before it expires."}
      </p>
    </div>
  );
}

function versionColumns(options: { certificateID: string; canDownload: boolean; canLifecycle: boolean; onFailure: (message: string) => void; onDownload: (version: any) => void; onRevoke: (version: any) => void }): Column[] {
  return [
    {
      key: "version",
      header: "Version",
      render: (version) => (
        <>
          <div className="cell-primary">v{version.version}</div>
          <div className="cell-secondary nowrap">{label(version.reason)}</div>
        </>
      )
    },
    {
      key: "status",
      header: "Status",
      render: (version) => (
        <>
          <StatusBadge status={version.status} />
          {version.failure_code ? <div className="cell-secondary tone-text-bad">{label(version.failure_code)}</div> : null}
          {version.revocation_reason ? <div className="cell-secondary">{label(version.revocation_reason)}</div> : null}
          {version.issuer_revocation_status === "failed" ? <div className="cell-secondary tone-text-warn">Issuer revocation failed</div> : null}
        </>
      )
    },
    {
      key: "validity",
      header: "Validity",
      className: "nowrap hide-xs",
      render: (version) => version.not_after ? (
        <>
          <div className="num">{absDate(version.not_before)} → {absDate(version.not_after)}</div>
          <div className="cell-secondary" title={absTime(version.not_after)}>{new Date(version.not_after).getTime() < Date.now() ? `Expired ${relTime(version.not_after)}` : `Expires ${relTime(version.not_after)}`}</div>
        </>
      ) : <span className="muted">Not issued</span>
    },
    {
      key: "serial",
      header: "Serial",
      className: "hide-sm",
      render: (version) => version.serial_number ? <CopyText value={version.serial_number} display={`${String(version.serial_number).slice(0, 11)}…`} label="serial number" /> : <span className="muted">—</span>
    },
    {
      key: "actions",
      header: <span className="sr-only">Actions</span>,
      className: "actions",
      render: (version) => (
        <div className="row-actions">
          {version.failure_message ? (
            <button type="button" className="btn sm" aria-label={`View failure message for version ${version.version}`} onClick={() => options.onFailure(String(version.failure_message))}>Why it failed</button>
          ) : null}
          <Link className="btn sm ghost" to={`/certificates/${options.certificateID}/versions/${version.id}/events`} title={`View events for version ${version.version}`}>
            <Activity size={14} aria-hidden="true" />Events
          </Link>
          {options.canDownload || options.canLifecycle ? (
            <Menu small label={`Actions for version ${version.version}`} entries={[
              options.canDownload ? { label: "Download this version", hint: versionDownloadable(version) ? "Includes the private key. Audited." : "Only valid or revoked versions with material", icon: Download, disabled: !versionDownloadable(version), onSelect: () => options.onDownload(version) } : null,
              options.canLifecycle ? "separator" : null,
              options.canLifecycle ? { label: "Revoke version", hint: version.status === "valid" ? "Clients stop getting this version" : "Only valid versions", icon: XCircle, danger: true, disabled: version.status !== "valid", onSelect: () => options.onRevoke(version) } : null
            ]} />
          ) : null}
        </div>
      )
    }
  ];
}

function versionDownloadable(version: any) {
  return (version.status === "valid" || version.status === "revoked") && Boolean(version.material_etag);
}

function CertificateDeleteDialog(props: { certificate: any; validVersionCount: number; pending: boolean; onClose: () => void; onDelete: (force: boolean) => void }) {
  const [force, setForce] = useState(false);
  const requiresForce = props.validVersionCount > 0;
  return (
    <Modal
      title="Delete this certificate permanently?"
      icon={<Trash2 size={18} aria-hidden="true" />}
      tone="danger"
      busy={props.pending}
      size="sm"
      description={<span className="mono">{certificateLabel(props.certificate)}</span>}
      onClose={props.onClose}
      footer={
        <>
          <button type="button" className="btn" disabled={props.pending} onClick={props.onClose}>Cancel</button>
          <button type="button" className="btn danger" disabled={props.pending || (requiresForce && !force)} onClick={() => props.onDelete(force)}>{props.pending ? "Deleting…" : "Delete permanently"}</button>
        </>
      }
    >
      <p>This removes every version, private key, issuance job, DNS challenge record, and certificate event. You cannot undo this.</p>
      {requiresForce ? (
        <Callout tone="warn" title={`${props.validVersionCount} valid version${props.validVersionCount === 1 ? "" : "s"} must be revoked before a normal deletion`}>
          <label className="checkbox" style={{ marginTop: 8 }}>
            <input type="checkbox" checked={force} disabled={props.pending} onChange={(e: any) => setForce(e.target.checked)} />
            <span>Force the deletion without a revocation of the valid versions</span>
          </label>
        </Callout>
      ) : null}
    </Modal>
  );
}

/* ================= Version events ================= */

export function CertificateVersionEventsPage(props: PageProps) {
  const certificateID = props.route.id || "";
  const versionID = props.route.versionID || "";
  const [refresh, setRefresh] = useState(0);
  const detail = useAsync<{ certificate: any }>(props.session, certificateID ? `/v1/certificates/${certificateID}` : "", [certificateID, refresh]);
  const versions = useAllPages<{ versions: any[] }>(props.session, certificateID ? `/v1/certificates/${certificateID}/versions?limit=100` : "", [certificateID, refresh]);
  const events = usePagedList<{ certificate_events: any[] }>(props.session, certificateID && versionID ? `/v1/certificates/${certificateID}/versions/${versionID}/events?limit=100` : "", [certificateID, versionID, refresh]);
  const cert = detail.data?.certificate || {};
  const version = rowsOf(versions).find((row) => row.id === versionID);
  const eventRows = rowsOf(events);
  const failure = certificateEventFailureSummary(version, eventRows);
  const title = version ? `Version ${version.version} events` : "Version events";
  return (
    <>
      <PageHeader
        crumbs={[{ label: "Certificates", to: "/certificates" }, { label: certificateTitle(cert), to: `/certificates/${certificateID}` }, { label: title }]}
        title={title}
        badges={version ? <StatusBadge status={version.status} /> : null}
        sub={<span className="mono">{certificateLabel(cert)}</span>}
        actions={<RefreshButton loading={loadingAny(detail, versions, events)} onRefresh={() => setRefresh((v) => v + 1)} />}
      />
      {blockingError(detail) ? <ErrorBox error={detail.error} /> : (
        <div className="grid detail">
          <div className="stack">
            {failure ? (
              <Callout tone="bad" title={failure.code ? `Latest failure: ${label(failure.code)}` : "Latest failure"}>
                {failure.message ? <div>{failure.message}</div> : null}
                {failure.hint ? <div style={{ marginTop: 6 }}><strong>What to do:</strong> {failure.hint}</div> : null}
              </Callout>
            ) : null}
            <Card title="Issuance timeline" sub="The oldest event is first." flush>
              <div className="card-body">
                {blockingError(events) ? <ErrorBox error={events.error} /> : initialLoading(events) ? <Loading /> : <EventTimeline events={eventRows} />}
              </div>
              {events.pager ? <div className="table-foot"><span /><TablePager pager={events.pager} /></div> : null}
            </Card>
          </div>
          <div className="stack side">
            <Card title="Version" flush>
              <DetailList compact rows={[
                ["Version", version ? `v${version.version}` : versionID],
                ["Status", version ? <StatusBadge status={version.status} /> : null],
                ["Reason", version ? label(version.reason) : null],
                ["Started", version?.started_at ? absTime(version.started_at) : null],
                ["Completed", version?.completed_at ? absTime(version.completed_at) : null],
                ["Not after", version?.not_after ? absTime(version.not_after) : null],
                ["Failure", version?.failure_code ? label(version.failure_code) : null]
              ]} />
            </Card>
          </div>
        </div>
      )}
    </>
  );
}

function TablePager(props: { pager: any }) {
  return props.pager?.nextPath ? <button type="button" className="btn sm" disabled={props.pager.disabled} onClick={props.pager.loadMore}>{props.pager.loading ? "Loading" : "Load more"}</button> : null;
}

function EventTimeline(props: { events: any[] }) {
  if (!props.events.length) return <EmptyState icon={Activity} title="No issuance events recorded" />;
  return (
    <ol className="timeline">
      {props.events.map((event) => {
        const metadata = parseMetadata(event.metadata);
        const failed = event.result === "failure";
        const failureCode = failed ? metadata.failure_code : "";
        const message = event.message || (failed ? metadata.failure_message : "");
        return (
          <li key={event.id || `${event.event_type}-${event.created_at}`} className={`tl-item${failed ? " fail" : ""}`}>
            <span className="tl-dot">{failed ? <XCircle size={15} aria-hidden="true" /> : <CheckCircle2 size={15} aria-hidden="true" />}</span>
            <div className="tl-body">
              <div className="tl-head">
                <strong>{label(event.event_type || "event")}</strong>
                <StatusBadge status={event.result || "success"} />
                <span className="tl-time" title={absTime(event.created_at)}>{absTime(event.created_at)}</span>
              </div>
              {failureCode ? <div className="tl-msg tone-text-bad">{label(failureCode)}</div> : null}
              {message ? <div className="tl-msg">{message}</div> : null}
              <div className="tl-meta">
                {event.issuance_job_id ? <span>Job <span className="mono">{event.issuance_job_id}</span></span> : null}
                {event.correlation_id ? <span>Correlation <span className="mono">{event.correlation_id}</span></span> : null}
              </div>
              <details className="raw"><summary>Metadata</summary><pre className="code">{jsonBlock(event.metadata || {})}</pre></details>
            </div>
          </li>
        );
      })}
    </ol>
  );
}

function certificateEventFailureSummary(version: any, events: any[]) {
  const failedEvents = events.filter((event) => event.result === "failure");
  const latestFailure = failedEvents.length ? failedEvents[failedEvents.length - 1] : undefined;
  const metadata = parseMetadata(latestFailure?.metadata);
  const code = metadata.failure_code || version?.failure_code || "";
  const message = latestFailure?.message || metadata.failure_message || version?.failure_message || "";
  if (!code && !message && version?.status !== "failed") return undefined;
  return { code, message, hint: certificateFailureHint(code, message) };
}

function certificateFailureHint(code?: string, message?: string) {
  const text = `${code || ""} ${message || ""}`.toLowerCase();
  if (text.includes("certificate_version_overlap") || text.includes("too many active valid certificate versions")) {
    return "This certificate already has the maximum number of active valid versions. Revoke an older valid version, or wait for one to expire, then retry renewal or key rotation.";
  }
  if (text.includes("certificate_material_store_failed") && text.includes("sqlstate p0001")) {
    return "This material-store failure was raised by a database rule. In this phase, SQLSTATE P0001 commonly means the certificate already has too many active valid versions. Revoke an older valid version, or wait for one to expire, then retry renewal or key rotation.";
  }
  if (text.includes("vault_sign_rejected")) {
    return "Vault refused to sign. Check that the Vault role allows this key type and these names, and that the AppRole policy allows sign on the role. Then reissue.";
  }
  if (text.includes("dns")) {
    return "Check that the DNS provider of the zone can write TXT records and that public resolvers can see them. Then renew or reissue.";
  }
  return "";
}

/* ================= Create ================= */

export function CertificateCreatePage(props: PageProps) {
  const lockedID = props.route.query.get("application_id") || "";
  const appList = useAllPages<{ applications: any[] }>(props.session, "/v1/applications?limit=100", []);
  const applications = rowsOf(appList).filter((app) => canManageApplication(app, props.session) && !isSystemApplication(app));
  const [applicationID, setApplicationID] = useState(lockedID);
  const [domains, setDomains] = useState<string[]>([]);
  const [keyType, setKeyType] = useState("ecdsa-p384");
  const [issuer, setIssuer] = useState("");
  const [pending, setPending] = useState(false);
  const allowed = useAllPages<{ issuers: any[] }>(props.session, applicationID ? `/v1/applications/${applicationID}/issuers?limit=100` : "", [applicationID]);
  const scopes = useAllPages<{ domain_scopes: any[] }>(props.session, applicationID ? `/v1/applications/${applicationID}/domain-scopes?limit=100` : "", [applicationID]);
  const selectedApp = applications.find((app) => app.id === applicationID);
  const scopeValues = rowsOf(scopes).map((scope) => String(scope.value || "").toLowerCase());
  const covered = (domain: string) => scopeValues.some((scope) => domainCoveredByScope(domain, scope));
  const uncovered = rowsOf(scopes).length || !scopes.loading ? domains.filter((domain) => !covered(domain)) : [];
  const activeIssuers = rowsOf(allowed).filter((entry) => entry.issuer_status === "active");
  const selectedIssuer = activeIssuers.find((entry) => entry.issuer_name === issuer);
  const vault = selectedIssuer?.issuer_type === "vault";
  const fieldError = validateField("application_id", applicationID) || listError(domains, "Domains", "domain") || validateField("key_type", keyType);
  const canSubmit = Boolean(applicationID && domains.length && !fieldError && !pending && selectedApp);
  const backTo = lockedID ? `/applications/${lockedID}?tab=certificates` : "/certificates";
  const submit = async (e: Event) => {
    e.preventDefault();
    if (fieldError) return props.notify(fieldError, "error");
    if (!selectedApp) return props.notify("Select an application that you manage.", "error");
    setPending(true);
    const result = await api<any>(`/v1/applications/${applicationID}/certificates`, props.session, { method: "POST", body: JSON.stringify({ domains, key_type: keyType || undefined, issuer: issuer || undefined }) });
    setPending(false);
    if (result.error) {
      const details = (result.error.details || {}) as Record<string, any>;
      if (Array.isArray(details.unauthorized_domains)) {
        return props.notify(`${result.error.code}: ${result.error.message} Not authorized: ${details.unauthorized_domains.join(", ")}. request_id=${result.requestID}`, "error");
      }
      return props.notify(errorText(result), "error");
    }
    props.notify("Certificate created. Issuance started.", "ok");
    const id = result.data?.certificate?.id;
    props.navigate(id ? `/certificates/${id}` : "/certificates");
  };
  return (
    <>
      <PageHeader
        crumbs={lockedID && selectedApp ? [{ label: "Applications", to: "/applications" }, { label: appTitle(selectedApp), to: `/applications/${lockedID}` }, { label: "New certificate" }] : [{ label: "Certificates", to: "/certificates" }, { label: "New certificate" }]}
        title="Create certificate"
        sub="The certificate belongs to an application. The domain scopes of the application decide which names it can hold."
      />
      <div className="form-layout">
        <form className="card form-card" onSubmit={submit}>
          <FormSection title="Application" description={lockedID ? "The certificate belongs to this application." : "Only the applications that you manage are in this list."}>
            {lockedID ? (
              <div className="field"><span className="help">Application</span><strong>{selectedApp ? appLabel(selectedApp) : initialLoading(appList) ? "Loading" : "Application not available"}</strong></div>
            ) : (
              <SearchSelectField label="Application" value={applicationID} onChange={(value) => { setApplicationID(value); setIssuer(""); }} placeholder={initialLoading(appList) ? "Loading" : "Select an application"} options={applications.map((app) => ({ value: app.id, label: appTitle(app), detail: app.name }))} />
            )}
          </FormSection>
          <FormSection title="Domains" description="The first domain is the name of the certificate. Press Enter after each domain, or paste a list.">
            <ListInput
              label="Domains"
              hideLabel
              values={domains}
              onChange={setDomains}
              mode="domain"
              placeholder="app.example.com or *.example.com"
              chipState={(domain) => (applicationID && !scopes.loading ? (covered(domain) ? "ok" : "bad") : "")}
              chipTitle={(domain) => (covered(domain) ? "A domain scope covers this name" : "No domain scope covers this name")}
              help={!applicationID ? "Select an application first." : uncovered.length ? undefined : domains.length ? "The domain scopes of the application cover all domains." : "Add at least one domain."}
            />
            {uncovered.length ? <span className="field-error">Not in the domain scopes of {appTitle(selectedApp)}: {uncovered.join(", ")}. Remove them or ask an admin to add a scope. The backend makes the final check.</span> : null}
          </FormSection>
          <FormSection title="Issuer" description="Only the active issuers on the allowlist of the application.">
            {!applicationID ? <span className="muted">Select an application first.</span> : allowed.error ? <ErrorBox error={allowed.error} /> : (
              <RadioCards
                label="Issuer"
                hideLabel
                value={issuer}
                onChange={setIssuer}
                options={[
                  { value: "", title: "Default issuer", text: "The default issuer of the server" },
                  ...activeIssuers.map((entry) => ({ value: entry.issuer_name, title: entry.issuer_name, text: label(entry.issuer_type), mono: true }))
                ]}
              />
            )}
          </FormSection>
          <FormSection title="Key type">
            <RadioCards
              label="Key type"
              hideLabel
              value={keyType}
              onChange={setKeyType}
              help={vault ? "The Vault role decides which key types it signs. If it refuses this key type, issuance fails and the certificate page shows the Vault error." : "ECDSA P-384 is the recommended key type."}
              options={[
                { value: "ecdsa-p384", title: "ECDSA P-384", text: "Recommended" },
                { value: "ecdsa-p256", title: "ECDSA P-256", text: "Smaller key" },
                { value: "rsa-2048", title: "RSA 2048", text: "For old clients" },
                { value: "rsa-3072", title: "RSA 3072" },
                { value: "rsa-4096", title: "RSA 4096" }
              ]}
            />
          </FormSection>
          <div className="form-foot">
            <button type="button" className="btn" onClick={() => props.navigate(backTo)}>Cancel</button>
            <button type="submit" className="btn primary" disabled={!canSubmit}><BadgeCheck size={15} aria-hidden="true" />{pending ? "Creating…" : "Create certificate"}</button>
          </div>
        </form>
        <div className="stack">
          <Card title="What happens next">
            <ol className="steps">
              <li><span><strong>Certhub creates the certificate</strong>Its status is Pending.</span></li>
              <li><span><strong>DNS validation</strong>For ACME issuers, Certhub writes TXT records with the DNS provider of each zone.</span></li>
              <li><span><strong>Issue</strong>The issuer signs version 1. The status changes to Valid.</span></li>
              <li><span><strong>Use</strong>The clients of the application get the certificate with their application token.</span></li>
            </ol>
          </Card>
          {applicationID ? (
            <Card title="Domain scopes" sub={selectedApp ? `${appTitle(selectedApp)} can hold these names` : undefined} flush>
              {initialLoading(scopes) ? <Loading /> : rowsOf(scopes).length ? rowsOf(scopes).map((scope) => (
                <div key={scope.id || scope.value} className="check-row"><span className="mono grow">{scope.value}</span>{scope.kind ? <Badge tone="plain" square>{label(scope.kind)}</Badge> : null}</div>
              )) : <EmptyState title="No domain scopes">An admin must add a domain scope before the application can hold a certificate.</EmptyState>}
            </Card>
          ) : null}
        </div>
      </div>
    </>
  );
}
