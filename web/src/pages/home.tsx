import { AlertTriangle, BadgeCheck, CalendarClock, CheckCircle2, Loader2, Plus, ShieldAlert, XCircle } from "lucide-react";
import { useState } from "react";
import { homeAdminRequestPaths, homeRequestPaths } from "../home-requests";
import { initialLoading, pageTotal, rowsOf } from "../lib/data";
import { absDate, absTime, appTitle, certificateTitle, label, relTime } from "../lib/format";
import { useAllPages, useAsync } from "../lib/hooks";
import { canManageApplication, isAdmin, isSystemApplication } from "../lib/session";
import type { PageProps } from "../routes";
import { Card, EmptyState, ErrorBox, Link, Loading, PageHeader, RefreshButton, RoleBadge, StatusBadge } from "../ui/core";
import { auditIdentityText, auditTargetText, Kpi } from "./common";

const progressStatuses = ["pending", "validating_dns", "issuing", "renewing", "rotating_key"];

export function HomePage(props: PageProps) {
  const [refresh, setRefresh] = useState(0);
  const admin = isAdmin(props.session);
  const adminPaths = homeAdminRequestPaths(admin);
  const summary = useAsync<any>(props.session, homeRequestPaths.summary, [refresh]);
  const attention = useAsync<{ certificates: any[] }>(props.session, homeRequestPaths.attention, [refresh]);
  const applications = useAllPages<{ applications: any[] }>(props.session, homeRequestPaths.applications, [refresh]);
  const ready = useAsync<{ ready: boolean; checks: { name: string; status: string }[] }>(props.session, homeRequestPaths.readiness, [refresh]);
  const issuers = useAsync<{ issuers: any[] }>(props.session, adminPaths.activeIssuers, [refresh]);
  const providers = useAsync<{ dns_providers: any[] }>(props.session, adminPaths.providers, [refresh]);
  const recent = useAsync<{ audit_events: any[] }>(props.session, adminPaths.recentAudit, [refresh]);
  const refreshing = [summary, attention, applications, ready, issuers, providers, recent].some((result) => result.loading);
  const apps = rowsOf(applications).filter((app) => !isSystemApplication(app));
  const appByID = new Map(rowsOf(applications).map((app) => [app.id, app]));
  const manageable = apps.filter((app) => canManageApplication(app, props.session) && app.status === "active");
  const s = summary.data;
  const byStatus = s?.by_status || {};
  const inProgress = progressStatuses.reduce((sum, status) => sum + Number(byStatus[status] || 0), 0);
  const value = (n: unknown) => (initialLoading(summary) ? "…" : summary.error && !s ? "—" : String(n ?? 0));
  return (
    <>
      <PageHeader
        title="Overview"
        sub={admin ? "Certificate health for all applications." : "Certificate health for the applications that you can see."}
        actions={
          <>
            <RefreshButton loading={refreshing} onRefresh={() => setRefresh((v) => v + 1)} />
            <button type="button" className="btn primary" disabled={!manageable.length} title={manageable.length ? undefined : "You do not manage an application"} onClick={() => props.navigate("/certificates/new")}>
              <Plus size={15} aria-hidden="true" />Create certificate
            </button>
          </>
        }
      />
      {summary.error && !s ? <div style={{ marginBottom: 16 }}><ErrorBox error={summary.error} /></div> : null}
      <div className="grid kpis">
        <Kpi tone="ok" icon={BadgeCheck} title="Certificates" value={value(s?.total)} hint={s ? `${byStatus.ready || 0} valid · ${s.disabled || 0} lifecycle disabled` : "Total"} to="/certificates" />
        <Kpi tone="warn" icon={CalendarClock} title="Expire within 30 days" value={value(s?.expiring_within_30d)} hint={s ? `${s.expiring_within_7d || 0} within 7 days` : "Most renew automatically"} to="/certificates?view=expiring" hot={Number(s?.expiring_within_7d) > 0} />
        <Kpi tone="info" icon={Loader2} title="In progress" value={s ? String(inProgress) : value(undefined)} hint="Issuing, renewing, or rotating" to="/certificates?view=progress" />
        <Kpi tone="bad" icon={ShieldAlert} title="Need attention" value={value(s?.needs_attention)} hint={s ? `${byStatus.failed || 0} failed` : "Problems that need an operator"} to="/certificates?view=attention" hot={Number(s?.needs_attention) > 0} />
      </div>
      <div className="grid two">
        <div className="stack">
          <Card title="Needs attention" sub="Problems that do not fix themselves. The soonest expiry is first." action={<Link to="/certificates?view=attention">View all</Link>} flush>
            {initialLoading(attention) ? <Loading /> : attention.error && !attention.data ? <div className="card-body"><ErrorBox error={attention.error} /></div> : rowsOf(attention).length ? (
              <div className="list">
                {rowsOf(attention).map((cert) => <AttentionRow key={cert.id} cert={cert} app={appByID.get(cert.application_id)} />)}
              </div>
            ) : <EmptyState icon={CheckCircle2} title="All clear">No certificate needs action now.</EmptyState>}
          </Card>
          <ExpiryForecast summary={s} loading={initialLoading(summary)} />
        </div>
        <div className="stack">
          {admin ? <SetupCard issuers={issuers} providers={providers} /> : <AccessCard apps={apps} />}
          <Card title="Service health" sub="From the /readyz check" flush>
            {initialLoading(ready) ? <Loading /> : (ready.data?.checks || []).length ? (ready.data?.checks || []).map((check) => (
              <div key={check.name} className="check-row">
                {check.status === "ok" ? <CheckCircle2 size={16} className="tone-text-ok" aria-hidden="true" /> : <XCircle size={16} className="tone-text-bad" aria-hidden="true" />}
                <div className="grow">{label(check.name)}</div>
                <span className={check.status === "ok" ? "muted" : "tone-text-bad"}>{label(check.status)}</span>
              </div>
            )) : <div className="card-body">{ready.error ? <ErrorBox error={ready.error} /> : <span className="muted">No checks reported.</span>}</div>}
          </Card>
          {admin ? (
            <Card title="Recent activity" action={<Link to="/audit">Audit log</Link>} flush>
              {initialLoading(recent) ? <Loading /> : rowsOf(recent).length ? (
                <div className="list">
                  {rowsOf(recent).map((event) => (
                    <Link key={event.id} to="/audit" className="list-row two">
                      <div style={{ minWidth: 0 }}>
                        <div className="t">{label(event.action)}{event.result === "failure" ? <span className="badge bad" style={{ marginLeft: 6 }}>Failure</span> : null}</div>
                        <div className="s"><span className="mono">{auditTargetText(event)}</span> · {auditIdentityText(event)}</div>
                      </div>
                      <span className="muted nowrap" style={{ fontSize: 12 }} title={absTime(event.created_at)}>{relTime(event.created_at)}</span>
                    </Link>
                  ))}
                </div>
              ) : <EmptyState title="No events yet" />}
            </Card>
          ) : null}
        </div>
      </div>
    </>
  );
}

function attentionText(cert: any) {
  const reasons: string[] = cert.attention_reasons || [];
  const parts = reasons.map((reason) => {
    if (reason === "issuance_failed" && cert.failure_code) return `Issuance failed: ${label(cert.failure_code)}`;
    if (reason === "renewal_overdue" && cert.latest_version?.not_after) return `Renewal is overdue. Expires ${relTime(cert.latest_version.not_after)}`;
    return label(reason);
  });
  return parts.join(" · ") || label(cert.status);
}

function AttentionRow(props: { cert: any; app?: any }) {
  const reasons: string[] = props.cert.attention_reasons || [];
  const bad = reasons.some((reason) => ["issuance_failed", "expired", "issuer_disabled"].includes(reason));
  return (
    <Link to={`/certificates/${props.cert.id}`} className="list-row">
      <span className={`list-ico ${bad ? "bad" : "warn"}`}>{bad ? <ShieldAlert size={16} aria-hidden="true" /> : <AlertTriangle size={16} aria-hidden="true" />}</span>
      <div style={{ minWidth: 0 }}>
        <div className="t mono">{certificateTitle(props.cert)}{(props.cert.normalized_sans || []).length > 1 ? <span className="more"> +{props.cert.normalized_sans.length - 1}</span> : null}</div>
        <div className="s">{attentionText(props.cert)}{props.app ? ` · ${appTitle(props.app)}` : ""}</div>
      </div>
      <StatusBadge status={props.cert.status} />
    </Link>
  );
}

function SetupCard(props: { issuers: any; providers: any }) {
  const issuerRows = rowsOf(props.issuers);
  const providerRows = rowsOf(props.providers);
  const activeProviders = providerRows.filter((provider) => provider.status === "active");
  const zones = activeProviders.reduce((sum, provider) => sum + Number(provider.zone_count || 0), 0);
  const failedRefresh = providerRows.filter((provider) => provider.zone_refresh_status === "failed");
  const defaultIssuer = issuerRows.find((issuer) => issuer.default);
  const loading = initialLoading(props.issuers) || initialLoading(props.providers);
  const activeIssuers = pageTotal(props.issuers, issuerRows);
  return (
    <Card title="Issuance setup" sub="What a new certificate needs" flush>
      {loading ? <Loading /> : (
        <>
          <SetupRow ok={activeIssuers > 0} title="Issuer" detail={activeIssuers ? `${activeIssuers} active${defaultIssuer ? ` · default ${defaultIssuer.name}` : " · no default issuer"}` : "No active issuer. Add one."} to="/issuers" />
          <SetupRow ok={activeProviders.length > 0} title="DNS provider" detail={activeProviders.length ? `${activeProviders.length} active` : "No active DNS provider. Add one."} to="/dns-providers" />
          <SetupRow ok={zones > 0} title="DNS zones" detail={zones ? `${zones} zone${zones === 1 ? "" : "s"} on active providers` : "No zone on an active provider"} to="/dns-providers" />
          {failedRefresh.length ? <SetupRow ok={false} title="Zone refresh" detail={`Failed for ${failedRefresh.map((provider) => provider.name).join(", ")}`} to={`/dns-providers/${failedRefresh[0].id}`} /> : null}
        </>
      )}
    </Card>
  );
}

function SetupRow(props: { ok: boolean; title: string; detail: string; to: string }) {
  return (
    <div className="check-row">
      {props.ok ? <CheckCircle2 size={16} className="tone-text-ok" aria-hidden="true" /> : <AlertTriangle size={16} className="tone-text-warn" aria-hidden="true" />}
      <div className="grow">{props.title}<small>{props.detail}</small></div>
      <Link to={props.to}>Open</Link>
    </div>
  );
}

function AccessCard(props: { apps: any[] }) {
  return (
    <Card title="Your applications" sub="Your role on each application" action={<Link to="/applications">All</Link>} flush>
      {props.apps.length ? props.apps.slice(0, 6).map((app) => (
        <div key={app.id} className="check-row">
          <div className="grow"><Link to={`/applications/${app.id}`}>{appTitle(app)}</Link><small className="mono">{app.name}</small></div>
          <RoleBadge role={app.current_user_role} />
        </div>
      )) : <EmptyState title="No applications yet">An admin must give you access to an application.</EmptyState>}
    </Card>
  );
}

function ExpiryForecast(props: { summary: any; loading: boolean }) {
  const [hover, setHover] = useState<number | null>(null);
  const weeks: { starts_at: string; count: number }[] = props.summary?.expiry_weeks || [];
  const W = 640;
  const H = 200;
  const padL = 28;
  const padB = 26;
  const padT = 30;
  const max = Math.max(4, ...weeks.map((week) => Number(week.count) || 0));
  const cw = weeks.length ? (W - padL) / weeks.length : 1;
  const bw = Math.min(30, cw - 10);
  const y = (n: number) => padT + (H - padT - padB) * (1 - n / max);
  const ticks = [0, Math.round(max / 2), max];
  const total = weeks.reduce((sum, week) => sum + Number(week.count || 0), 0);
  return (
    <Card title="Expiry forecast" sub="Certificates that expire in each of the next 12 weeks. Most renew before this date." flush>
      {props.loading ? <Loading /> : !weeks.length ? <EmptyState title="No data" /> : (
        <div className="chart" onMouseLeave={() => setHover(null)}>
          <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`Bar chart: ${total} certificates expire in the next 12 weeks`}>
            <rect className="band" x={padL} y={padT - 6} width={Math.min(W - padL, (30 / 7) * cw)} height={H - padT - padB + 6} />
            <text className="band-label" x={padL + 4} y={padT - 12}>Usual renewal window (30 days)</text>
            {ticks.map((tick) => (
              <g key={tick} className="axis">
                <line className="grid-line" x1={padL} x2={W} y1={y(tick)} y2={y(tick)} />
                <text x={padL - 8} y={y(tick) + 4} textAnchor="end">{tick}</text>
              </g>
            ))}
            {weeks.map((week, i) => {
              const count = Number(week.count) || 0;
              const x = padL + i * cw + (cw - bw) / 2;
              const h = Math.max(0, y(0) - y(count));
              const r = Math.min(4, h / 2);
              return (
                <g key={week.starts_at} className="col" onMouseEnter={() => setHover(i)}>
                  <rect className="hit" x={padL + i * cw} y={padT} width={cw} height={H - padT - padB} />
                  {count ? <path className={`bar${i === 0 ? " hot" : ""}`} d={`M${x},${y(0)} V${y(0) - h + r} Q${x},${y(0) - h} ${x + r},${y(0) - h} H${x + bw - r} Q${x + bw},${y(0) - h} ${x + bw},${y(0) - h + r} V${y(0)} Z`} /> : null}
                  {count ? <text className="val" x={x + bw / 2} y={y(count) - 5} textAnchor="middle">{count}</text> : null}
                  <g className="axis"><text x={padL + i * cw + cw / 2} y={H - 8} textAnchor="middle">{i === 0 ? "This wk" : `+${i}w`}</text></g>
                </g>
              );
            })}
          </svg>
          {hover !== null && weeks[hover] ? (
            <div className="tooltip" style={{ left: `${((padL + hover * cw + cw / 2) / W) * 100}%`, top: `${(y(Number(weeks[hover].count) || 0) / H) * 100}%` }}>
              <strong>Week of {absDate(weeks[hover].starts_at)}</strong>
              <div>{weeks[hover].count} certificate{Number(weeks[hover].count) === 1 ? "" : "s"}</div>
            </div>
          ) : null}
        </div>
      )}
    </Card>
  );
}
