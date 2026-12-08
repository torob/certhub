// Small shared UI parts: badges, cards, page headers, callouts, and the
// expiry display.
import { AlertCircle, CheckCircle2, ChevronRight, Copy, Info, Loader2, RefreshCw, Search, X } from "lucide-react";
import { useState } from "react";
import { certificateExpiryTone } from "../expiry-tone";
import { copyText } from "../lib/data";
import { absDate, absTime, daysLeft, label } from "../lib/format";
import { useApp } from "./context";
import { SearchSelect, type SearchOption } from "./searchselect";

type Children = { children?: unknown };

/* ---------- Links ---------- */

export function Link(props: { to: string; className?: string; title?: string; children?: unknown }) {
  const { navigate } = useApp();
  return (
    <a
      href={props.to}
      className={props.className}
      title={props.title}
      onClick={(e: MouseEvent) => {
        if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
        e.preventDefault();
        e.stopPropagation();
        navigate(props.to);
      }}
    >
      {props.children}
    </a>
  );
}

/* ---------- Badges ---------- */

const statusTone: Record<string, string> = {
  ready: "ok", valid: "ok", active: "ok", success: "ok", succeeded: "ok", ok: "ok", linked: "ok", enabled: "ok",
  pending: "info", validating_dns: "info", issuing: "info", renewing: "info", rotating_key: "info", running: "info",
  failed: "bad", failure: "bad", expired: "bad",
  revoked: "", disabled: "", not_required: "", deleted: ""
};
const animatedStatus = new Set(["pending", "validating_dns", "issuing", "renewing", "rotating_key", "running"]);

export function StatusBadge(props: { status?: string | null; text?: string }) {
  const status = props.status || "";
  const tone = statusTone[status] ?? "";
  return (
    <span className={`badge ${tone}`}>
      <span className={`dot${animatedStatus.has(status) ? " pulse" : ""}`} aria-hidden="true" />
      {props.text || label(status) || "Unknown"}
    </span>
  );
}

export function Badge(props: { tone?: "ok" | "warn" | "bad" | "info" | "accent" | "plain" | ""; square?: boolean; title?: string; children?: unknown }) {
  return <span className={`badge ${props.tone ?? "plain"}${props.square ? " square" : ""}`} title={props.title}>{props.children}</span>;
}

export function RoleBadge(props: { role?: string | null }) {
  if (!props.role) return null;
  const strong = props.role === "manager" || props.role === "admin";
  return <Badge tone={strong ? "accent" : "plain"} square>{label(props.role)}</Badge>;
}

/* ---------- Layout ---------- */

export type Crumb = { label: string; to?: string };

export function PageHeader(props: { title: unknown; crumbs?: Crumb[]; badges?: unknown; sub?: unknown; meta?: unknown; actions?: unknown; mono?: boolean }) {
  return (
    <header className="page-head">
      <div className="page-head-main">
        {props.crumbs?.length ? (
          <nav className="crumbs" aria-label="Breadcrumb">
            {props.crumbs.map((crumb, i) => (
              <span key={`${crumb.label}-${i}`} className="crumb">
                {i > 0 ? <ChevronRight size={13} className="sep" aria-hidden="true" /> : null}
                {crumb.to ? <Link to={crumb.to}>{crumb.label}</Link> : <span aria-current="page">{crumb.label}</span>}
              </span>
            ))}
          </nav>
        ) : null}
        <div className="page-title">
          <h1 className={props.mono ? "mono" : ""}>{props.title}</h1>
          {props.badges}
        </div>
        {props.sub ? <p className="page-sub">{props.sub}</p> : null}
        {props.meta ? <div className="page-meta">{props.meta}</div> : null}
      </div>
      {props.actions ? <div className="page-actions">{props.actions}</div> : null}
    </header>
  );
}

export function Card(props: { title?: unknown; sub?: unknown; action?: unknown; flush?: boolean; className?: string; foot?: unknown; id?: string; children?: unknown }) {
  return (
    <section className={`card${props.className ? ` ${props.className}` : ""}`} id={props.id}>
      {props.title ? (
        <div className="card-head">
          <div className="card-head-text">
            <h2>{props.title}</h2>
            {props.sub ? <p>{props.sub}</p> : null}
          </div>
          {props.action ? <div className="card-head-action">{props.action}</div> : null}
        </div>
      ) : null}
      {props.flush ? props.children : <div className="card-body">{props.children}</div>}
      {props.foot ? <div className="card-foot">{props.foot}</div> : null}
    </section>
  );
}

export function Callout(props: { tone?: "bad" | "warn" | "ok" | "info"; title: unknown; actions?: unknown; children?: unknown }) {
  const Icon = props.tone === "ok" ? CheckCircle2 : props.tone === "bad" || props.tone === "warn" ? AlertCircle : Info;
  return (
    <div className={`callout ${props.tone || "info"}`} role={props.tone === "bad" ? "alert" : undefined}>
      <Icon size={18} aria-hidden="true" />
      <div className="callout-text">
        <strong>{props.title}</strong>
        {props.children ? <div className="callout-body">{props.children}</div> : null}
      </div>
      {props.actions ? <div className="callout-actions">{props.actions}</div> : null}
    </div>
  );
}

export function EmptyState(props: { icon?: any; title: string; children?: unknown }) {
  const Icon = props.icon || Search;
  return (
    <div className="empty-state">
      <Icon size={28} aria-hidden="true" />
      <strong>{props.title}</strong>
      {props.children ? <span>{props.children}</span> : null}
    </div>
  );
}

export function Loading(props: { text?: string }) {
  return (
    <div className="loading-state" role="status">
      <Loader2 size={16} className="spin" aria-hidden="true" />
      {props.text || "Loading"}
    </div>
  );
}

export function ErrorBox(props: { error?: any; children?: unknown }) {
  return (
    <div className="error-box" role="alert">
      <AlertCircle size={16} aria-hidden="true" />
      <span>{props.children || (props.error ? `${props.error.code || "request_failed"}: ${props.error.message || ""}` : "Request failed")}</span>
    </div>
  );
}

export function Stack(props: Children & { gap?: number }) {
  return <div className="stack" style={props.gap ? { gap: `${props.gap}px` } : undefined}>{props.children}</div>;
}

/* ---------- Controls ---------- */

export function RefreshButton(props: { loading: boolean; onRefresh: () => void }) {
  return (
    <button
      type="button"
      className="btn icon refresh-button"
      disabled={props.loading}
      title={props.loading ? "Refreshing" : "Refresh page data"}
      aria-label="Refresh"
      aria-busy={props.loading ? "true" : "false"}
      onClick={props.onRefresh}
    >
      <RefreshCw size={15} className={props.loading ? "spin" : undefined} aria-hidden="true" />
    </button>
  );
}

export function CopyText(props: { value: string; display?: string; mono?: boolean; label?: string }) {
  const { notify } = useApp();
  return (
    <span className="copy-line">
      <span className={props.mono === false ? "copy-value" : "copy-value mono"} title={props.value}>{props.display ?? props.value}</span>
      <button
        type="button"
        className="copy-btn"
        title={`Copy ${props.label || "value"}`}
        aria-label={`Copy ${props.label || "value"}`}
        onClick={(e: MouseEvent) => {
          e.stopPropagation();
          void copyText(props.value, notify);
        }}
      >
        <Copy size={13} aria-hidden="true" />
      </button>
    </span>
  );
}

export type TabSpec<T extends string> = { id: T; label: string; count?: number };

export function Tabs<T extends string>(props: { value: T; tabs: TabSpec<T>[]; ariaLabel: string; onChange: (tab: T) => void }) {
  return (
    <div className="tabs" role="tablist" aria-label={props.ariaLabel}>
      {props.tabs.map((tab) => (
        <button
          key={tab.id}
          type="button"
          role="tab"
          aria-selected={tab.id === props.value}
          className={`tab${tab.id === props.value ? " on" : ""}`}
          onClick={() => props.onChange(tab.id)}
        >
          {tab.label}
          {tab.count !== undefined ? <span className="n" aria-label={`${tab.count} items`}>{tab.count}</span> : null}
        </button>
      ))}
    </div>
  );
}

export type SegmentOption<T extends string> = { id: T; label: string; count?: number | string; tone?: "bad" | "warn" };

export function Segmented<T extends string>(props: { value: T; options: SegmentOption<T>[]; ariaLabel: string; onChange: (value: T) => void }) {
  return (
    <div className="segmented" role="radiogroup" aria-label={props.ariaLabel}>
      {props.options.map((option) => (
        <button
          key={option.id}
          type="button"
          role="radio"
          aria-checked={option.id === props.value}
          className={option.id === props.value ? "on" : ""}
          onClick={() => props.onChange(option.id)}
        >
          {option.label}
          {option.count !== undefined ? <span className={`n${option.tone && Number(option.count) > 0 ? ` ${option.tone}` : ""}`}>{option.count}</span> : null}
        </button>
      ))}
    </div>
  );
}

export function SearchBox(props: { value: string; placeholder: string; label: string; onChange: (value: string) => void }) {
  return (
    <label className="search-box">
      <Search size={15} aria-hidden="true" />
      <input type="search" aria-label={props.label} placeholder={props.placeholder} value={props.value} autoComplete="off" onChange={(e: any) => props.onChange(e.target.value)} />
      {props.value ? (
        <button type="button" className="copy-btn" aria-label="Clear search" onClick={() => props.onChange("")}>
          <X size={13} aria-hidden="true" />
        </button>
      ) : null}
    </label>
  );
}

// A list filter: a dropdown with "Any" and a search box for long lists.
// search: always show the search box. Use it for lists that come from data
// (applications, issuers). Short fixed lists show it only above 6 options.
export function FilterSelect(props: { label: string; value: string; options: string[][] | SearchOption[]; anyLabel?: string; search?: boolean; onChange: (value: string) => void }) {
  const options: SearchOption[] = (props.options as any[]).map((option) => Array.isArray(option) ? { value: option[0], label: option[1] } : option);
  return <SearchSelect label={props.label} value={props.value} options={options} anyLabel={props.anyLabel || "Any"} searchThreshold={props.search ? 0 : undefined} onChange={props.onChange} />;
}

/* ---------- Expiry ---------- */

function shortLeft(days: number) {
  if (days < 0) return `${Math.max(1, Math.round(-days))}d ago`;
  if (days < 1) return `${Math.max(1, Math.round(days * 24))}h`;
  return `${Math.floor(days)}d`;
}

// The expiry of a certificate: days left, the date, and a bar of the part
// of the validity that is left. The color follows the issuer renewal window
// (see certificateExpiryTone).
export function ExpiryCell(props: { notBefore?: string | null; notAfter?: string | null; status?: string; renewalNotBefore?: string | null; attentionReasons?: readonly string[] | null }) {
  const days = daysLeft(props.notAfter);
  if (days === undefined) {
    return <span className="muted">{props.status === "revoked" ? "Revoked" : "Not issued"}</span>;
  }
  const start = props.notBefore ? new Date(props.notBefore).getTime() : NaN;
  const end = new Date(props.notAfter!).getTime();
  const total = Number.isNaN(start) ? 90 * 86_400_000 : end - start;
  const pct = total > 0 ? Math.max(0, Math.min(100, ((end - Date.now()) / total) * 100)) : 0;
  const tone = certificateExpiryTone({ notAfter: props.notAfter, renewalNotBefore: props.renewalNotBefore, attentionReasons: props.attentionReasons });
  return (
    <div className={`expiry ${tone}`} title={`Not after ${absTime(props.notAfter)}`}>
      <div className="expiry-top">
        <strong>{days < 0 ? "Expired" : shortLeft(days)}</strong>
        <span>{days < 0 ? shortLeft(days) : absDate(props.notAfter)}</span>
      </div>
      <div className="expiry-bar" aria-hidden="true"><i style={{ width: `${pct}%` }} /></div>
    </div>
  );
}

// The validity of one version: the used part and the start of the renewal
// window.
export function ValidityTrack(props: { notBefore: string; notAfter: string; renewalNotBefore?: string | null }) {
  const start = new Date(props.notBefore).getTime();
  const end = new Date(props.notAfter).getTime();
  const total = end - start;
  const used = total > 0 ? Math.max(0, Math.min(1, (Date.now() - start) / total)) : 1;
  const windowAt = props.renewalNotBefore && total > 0 ? Math.max(0, Math.min(1, (new Date(props.renewalNotBefore).getTime() - start) / total)) : undefined;
  return (
    <div className="validity-track" role="img" aria-label={`${Math.round(used * 100)}% of the validity is used`}>
      <div className="used" style={{ width: `${used * 100}%` }} />
      {windowAt !== undefined ? <div className="window" style={{ left: `${windowAt * 100}%` }} title="The renewal window starts here" /> : null}
    </div>
  );
}

export function Avatar(props: { text: string }) {
  return <span className="avatar" aria-hidden="true">{props.text}</span>;
}

/* ---------- Definition list ---------- */

export type DetailRow = [label: string, value: unknown] | null | false | undefined;

export function DetailList(props: { rows: DetailRow[]; compact?: boolean }) {
  return (
    <dl className={`dl${props.compact ? " compact" : ""}`}>
      {props.rows.filter(Boolean).map((row) => {
        const [name, value] = row as [string, unknown];
        return [
          <dt key={`${name}-t`}>{name}</dt>,
          <dd key={`${name}-d`}>{value === null || value === undefined || value === "" ? <span className="muted">—</span> : value}</dd>
        ];
      })}
    </dl>
  );
}
