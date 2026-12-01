import { SlidersHorizontal, X } from "lucide-react";
import { useMemo, useState } from "react";
import { auditActionFilter, auditActionGroups, auditActions } from "../audit-actions";
import { auditTargetTypeOptions } from "../audit-targets";
import { isAdmin } from "../lib/session";
import { loadingAny, queryString, rowsOf } from "../lib/data";
import { appTitle, certificateLabel, formatDateTime, label } from "../lib/format";
import { useAllPages, usePagedList } from "../lib/hooks";
import type { PageProps } from "../routes";
import { PageHeader, RefreshButton, Segmented } from "../ui/core";
import { DateTimeField, SelectField, TextField } from "../ui/fields";
import { AuditTable, ForbiddenPage } from "./common";

type Filters = {
  action: string;
  result: string;
  identity_type: string;
  range: string;
  created_at_from: string;
  created_at_to: string;
  application_id: string;
  certificate_id: string;
  target_type: string;
  target_id: string;
  identity_id: string;
  correlation_id: string;
};

const emptyFilters: Filters = {
  action: "", result: "", identity_type: "", range: "", created_at_from: "", created_at_to: "",
  application_id: "", certificate_id: "", target_type: "", target_id: "", identity_id: "", correlation_id: ""
};

const ranges: Record<string, number> = { "24h": 1, "7d": 7, "30d": 30 };

export function AuditPage(props: PageProps) {
  const admin = isAdmin(props.session);
  const [refresh, setRefresh] = useState(0);
  const [filters, setFilters] = useState<Filters>(emptyFilters);
  const [more, setMore] = useState(false);
  const set = (key: keyof Filters) => (value: string) => setFilters((current) => ({ ...current, [key]: value }));
  const from = useMemo(() => {
    if (filters.range === "custom") return filters.created_at_from;
    const days = ranges[filters.range];
    return days ? new Date(Date.now() - days * 86_400_000).toISOString() : "";
  }, [filters.range, filters.created_at_from, refresh]);
  const query = queryString({
    action: auditActionFilter(filters.action),
    result: filters.result,
    identity_type: filters.identity_type,
    created_at_from: from,
    created_at_to: filters.range === "custom" ? filters.created_at_to : "",
    application_id: filters.application_id,
    certificate_id: filters.certificate_id,
    target_type: filters.target_type,
    target_id: filters.target_id.trim(),
    identity_id: filters.identity_id.trim(),
    correlation_id: filters.correlation_id.trim(),
    limit: "100"
  });
  const list = usePagedList<{ audit_events: any[] }>(props.session, admin ? `/v1/audit-events?${query}` : "", [query, refresh]);
  const applications = useAllPages<{ applications: any[] }>(props.session, admin ? "/v1/applications?limit=100" : "", [refresh]);
  const certificates = useAllPages<{ certificates: any[] }>(props.session, admin && more ? "/v1/certificates?limit=100" : "", [refresh, more]);
  if (!admin) return <ForbiddenPage title="Audit log" />;
  const advancedKeys: (keyof Filters)[] = ["application_id", "certificate_id", "target_type", "target_id", "identity_id", "correlation_id"];
  const advancedCount = advancedKeys.filter((key) => filters[key]).length;
  const anyFilter = (Object.keys(filters) as (keyof Filters)[]).some((key) => filters[key]);
  const chips = advancedKeys.filter((key) => filters[key]).map((key) => {
    const value = filters[key];
    const text = key === "application_id" ? appTitle(rowsOf(applications).find((app) => app.id === value)) || value :
      key === "certificate_id" ? certificateLabel(rowsOf(certificates).find((cert) => cert.id === value)) :
        key === "target_type" ? label(value) : value;
    return { key, text: `${label(key.replace(/_id$/, "")) || key}: ${text}` };
  });
  return (
    <>
      <PageHeader
        title="Audit log"
        sub="Every change, every sign-in, and every private-key read."
        actions={<RefreshButton loading={loadingAny(list, applications, certificates)} onRefresh={() => setRefresh((v) => v + 1)} />}
      />
      <AuditTable
        result={list}
        emptyText={anyFilter ? "No events match the filters" : "No audit events"}
        toolbar={
          <div className="audit-filters">
            <div className="row">
              <Segmented ariaLabel="Result" value={filters.result || "all"} onChange={(value) => set("result")(value === "all" ? "" : value)} options={[{ id: "all", label: "All results" }, { id: "success", label: "Success" }, { id: "failure", label: "Failure" }]} />
              <select className={`filter-select${filters.action ? " set" : ""}`} aria-label="Action" value={filters.action} onChange={(e: any) => set("action")(e.target.value)}>
                <option value="">Action: Any</option>
                <optgroup label="Groups">
                  {auditActionGroups.map((group) => <option key={group.id} value={`group:${group.id}`}>Action: {group.label}</option>)}
                </optgroup>
                <optgroup label="Actions">
                  {auditActions.map((action) => <option key={action} value={action}>Action: {label(action)}</option>)}
                </optgroup>
              </select>
              <select className={`filter-select${filters.identity_type ? " set" : ""}`} aria-label="Actor type" value={filters.identity_type} onChange={(e: any) => set("identity_type")(e.target.value)}>
                <option value="">Actor: Any</option>
                <option value="user">Actor: Users</option>
                <option value="application">Actor: Applications</option>
                <option value="system">Actor: System</option>
              </select>
              <select className={`filter-select${filters.range ? " set" : ""}`} aria-label="Time" value={filters.range} onChange={(e: any) => set("range")(e.target.value)}>
                <option value="">Time: Any</option>
                <option value="24h">Time: Last 24 hours</option>
                <option value="7d">Time: Last 7 days</option>
                <option value="30d">Time: Last 30 days</option>
                <option value="custom">Time: Custom range</option>
              </select>
              <button type="button" className={`btn sm${more || advancedCount ? "" : " ghost"}`} aria-expanded={more} onClick={() => setMore(!more)}>
                <SlidersHorizontal size={14} aria-hidden="true" />More filters{advancedCount ? ` (${advancedCount})` : ""}
              </button>
              {anyFilter ? <button type="button" className="btn sm ghost" onClick={() => setFilters(emptyFilters)}>Clear filters</button> : null}
            </div>
            {filters.range === "custom" ? (
              <div className="form-fields cols">
                <DateTimeField label="From" value={filters.created_at_from} onChange={set("created_at_from")} />
                <DateTimeField label="To" value={filters.created_at_to} onChange={set("created_at_to")} />
              </div>
            ) : null}
            {more ? (
              <div className="form-fields cols">
                <SelectField label="Application" value={filters.application_id} onChange={set("application_id")} options={[["", "Any"], ...rowsOf(applications).map((app) => [app.id, appTitle(app)])]} />
                <SelectField label="Certificate" value={filters.certificate_id} onChange={set("certificate_id")} options={[["", certificates.loading ? "Loading" : "Any"], ...rowsOf(certificates).map((cert) => [cert.id, certificateLabel(cert)])]} />
                <SelectField label="Target type" value={filters.target_type} onChange={set("target_type")} options={[["", "Any"], ...auditTargetTypeOptions.map(([value, text]) => [value, text])]} />
                <TextField label="Target ID" mono value={filters.target_id} onChange={set("target_id")} placeholder="UUID" />
                <TextField label="Actor ID" mono value={filters.identity_id} onChange={set("identity_id")} placeholder="UUID" />
                <TextField label="Correlation ID" mono value={filters.correlation_id} onChange={set("correlation_id")} />
              </div>
            ) : null}
            {!more && chips.length ? (
              <div className="chips">
                {chips.map((chip) => (
                  <button key={chip.key} type="button" className="chip" title="Remove this filter" onClick={() => set(chip.key)("")}>{chip.text}<X size={12} aria-hidden="true" /></button>
                ))}
              </div>
            ) : null}
            {filters.range === "custom" && (filters.created_at_from || filters.created_at_to) ? <span className="toolbar-note">From {formatDateTime(filters.created_at_from) || "the start"} to {formatDateTime(filters.created_at_to) || "now"}</span> : null}
          </div>
        }
      />
    </>
  );
}
