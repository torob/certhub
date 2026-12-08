// Page parts that more than one page uses: access messages, certificate
// table columns, and the audit event table.
import { Activity, Bot, Cpu, KeyRound, Lock, User } from "lucide-react";
import { absTime, appTitle, certificateTitle, label, parseMetadata, relTime } from "../lib/format";
import { EmptyState, ExpiryCell, Link, PageHeader, StatusBadge, type Crumb } from "../ui/core";
import { DataTable, type Column } from "../ui/table";

export function ForbiddenPage(props: { title: string; crumbs?: Crumb[] }) {
  return (
    <>
      <PageHeader title={props.title} crumbs={props.crumbs} />
      <section className="card"><EmptyState icon={Lock} title="Only admins can open this page">Ask an admin if you need access.</EmptyState></section>
    </>
  );
}

export function NotFoundPage() {
  return (
    <>
      <PageHeader title="Page not found" />
      <section className="card"><EmptyState title="This page does not exist">Check the address, or use the navigation.</EmptyState></section>
    </>
  );
}

/* ---------- Certificates ---------- */

export function sansCell(cert: any) {
  const sans: string[] = cert.normalized_sans || [];
  const rest = sans.length - 1;
  return (
    <div className="sans-cell">
      <Link to={`/certificates/${cert.id}`} className="cell-primary mono" title={sans.join("\n")}>{certificateTitle(cert)}</Link>
      {rest > 0 ? <span className="more"> +{rest} more</span> : null}
      <div className="cell-secondary">
        {label(cert.key_type)}
        {cert.enabled === false ? " · Lifecycle disabled" : ""}
      </div>
      <div className="show-xs" style={{ marginTop: 4 }}><StatusBadge status={cert.status} /></div>
    </div>
  );
}

export function certificateColumns(options: {
  appByID?: Map<string, any>;
  hideApp?: boolean;
  sort?: "asc" | "desc" | "none";
  onSortExpiry?: () => void;
}): Column[] {
  const columns: (Column | null)[] = [
    { key: "domains", header: "Domains", render: sansCell },
    { key: "status", header: "Status", className: "hide-xs", render: (cert) => <StatusBadge status={cert.status} /> },
    options.hideApp ? null : {
      key: "application",
      header: "Application",
      className: "hide-sm",
      render: (cert) => {
        const app = options.appByID?.get(cert.application_id);
        if (!app) return <span className="muted">Not visible</span>;
        return (
          <>
            <div>{appTitle(app)}</div>
            <div className="cell-secondary mono">{app.name}</div>
          </>
        );
      }
    },
    { key: "issuer", header: "Issuer", className: "hide-sm", render: (cert) => cert.issuer_name ? <span className="mono subtle">{cert.issuer_name}</span> : <span className="muted">Default issuer</span> },
    {
      key: "expires",
      header: "Expires",
      sort: options.sort,
      onSort: options.onSortExpiry,
      render: (cert) => (
        <>
          <ExpiryCell notBefore={cert.latest_version?.not_before} notAfter={cert.latest_version?.not_after} status={cert.status} renewalNotBefore={cert.renewal_not_before} attentionReasons={cert.attention_reasons} />
          {cert.renewal_not_before && cert.enabled ? (
            <div className="cell-secondary" title={absTime(cert.renewal_not_before)}>
              {new Date(cert.renewal_not_before).getTime() <= Date.now() ? "Renewal window is open" : `Renews ${relTime(cert.renewal_not_before)}`}
            </div>
          ) : null}
        </>
      )
    },
    { key: "updated", header: "Updated", className: "hide-sm nowrap", render: (cert) => <span title={absTime(cert.updated_at)}>{relTime(cert.updated_at)}</span> }
  ];
  return columns.filter(Boolean) as Column[];
}

/* ---------- Audit ---------- */

const identityIcons: Record<string, any> = { user: User, application: Cpu, system: Bot };

export function auditIdentityText(event: any) {
  if (event.identity_type === "system") return "System";
  return event.identity_label || label(event.identity_type || "identity");
}

export function auditTargetText(event: any) {
  if (event.target_label) return event.target_label;
  const metadata = parseMetadata(event.metadata);
  if (metadata.name) return String(metadata.name);
  return label(event.target_type || "resource");
}

// The audit event table. The spec does not allow raw IDs, correlation IDs, or
// metadata in technical detail panels, so a row shows only labels.
export function AuditTable(props: { result: any; toolbar?: unknown; emptyText?: string }) {
  const columns: Column[] = [
    {
      key: "when",
      header: "When",
      className: "nowrap",
      render: (event) => (
        <>
          <div>{relTime(event.created_at)}</div>
          <div className="cell-secondary">{absTime(event.created_at)}</div>
        </>
      )
    },
    {
      key: "action",
      header: "Action",
      render: (event) => (
        <>
          <div className="cell-primary">{label(event.action)}</div>
          <div className="cell-secondary">{label(event.target_type)}</div>
        </>
      )
    },
    { key: "target", header: "Target", render: (event) => <span className="mono target-cell">{auditTargetText(event)}</span> },
    {
      key: "identity",
      header: "Actor",
      className: "hide-sm",
      render: (event) => {
        const Icon = identityIcons[event.identity_type] || User;
        return (
          <>
            <span className="actor"><Icon size={14} className="muted" aria-hidden="true" />{auditIdentityText(event)}</span>
            {event.application_token_id ? (
              <div className="cell-secondary actor-token"><KeyRound size={12} aria-hidden="true" />Token {event.application_token_name || "(deleted)"}</div>
            ) : null}
          </>
        );
      }
    },
    { key: "result", header: "Result", render: (event) => <StatusBadge status={event.result} /> },
    { key: "source", header: "Source IP", className: "hide-sm mono subtle nowrap", render: (event) => event.source_ip || "—" }
  ];
  return (
    <DataTable
      result={props.result}
      columns={columns}
      toolbar={props.toolbar}
      caption="Audit events"
      empty={{ icon: Activity, title: props.emptyText || "No audit events", text: "Events show here when somebody changes something, signs in, or reads a private key." }}
    />
  );
}

export function Kpi(props: { tone: "ok" | "warn" | "bad" | "info"; icon: any; title: string; value: string | number; hint: string; to: string; hot?: boolean }) {
  return (
    <Link to={props.to} className={`kpi tone-${props.tone}`}>
      <div className="kpi-top">{props.title}<span className="kpi-icon"><props.icon size={15} aria-hidden="true" /></span></div>
      <div className={`kpi-value${props.hot ? " hot" : ""}`}>{props.value}</div>
      <div className="kpi-hint">{props.hint}</div>
    </Link>
  );
}
