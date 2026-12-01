// Helpers for API list responses, mutations, errors, and archive downloads.
import type { PageMeta } from "../list-pages";
import { api, refreshSession, requestID, type APIResult, type Session } from "./session";

export type Notify = (message: string, tone?: NoticeTone) => void;
export type NoticeTone = "ok" | "error" | "info";

export function rowsOf(result: { data?: any }): any[] {
  const key = Object.keys(result.data || {}).find((k) => Array.isArray(result.data[k]));
  return key ? result.data[key] : [];
}

// The response data with the rows of all loaded pages and the merged pagination.
export function withListRows<T>(data: T, rows: any[], pagination: PageMeta | undefined): T {
  const record = data as Record<string, unknown>;
  const key = Object.keys(record || {}).find((k) => Array.isArray(record[k]));
  if (!key) return data;
  return { ...record, [key]: rows, pagination } as T;
}

export function pageMeta(result: { data?: { pagination?: PageMeta } }): PageMeta | undefined {
  return result.data?.pagination;
}

export function pageTotal(result: { data?: { pagination?: PageMeta } }, fallback: number | any[] = rowsOf(result)): number {
  const total = result.data?.pagination?.total;
  return typeof total === "number" ? total : Array.isArray(fallback) ? fallback.length : fallback;
}

export function initialLoading(result: { data?: any; loading?: boolean }): boolean {
  return Boolean(result.loading && result.data === undefined);
}

export function initialLoadingAny(...results: { data?: any; loading?: boolean }[]): boolean {
  return results.some(initialLoading);
}

export function blockingError(result: { data?: any; error?: unknown }): boolean {
  return Boolean(result.error && result.data === undefined);
}

export function loadingAny(...results: { loading?: boolean }[]): boolean {
  return results.some((result) => result.loading);
}

export function resourceMap(rows: any[]) {
  return new Map(rows.filter((row) => row?.id).map((row) => [row.id, row]));
}

// Query string of non-empty values. An array value adds one parameter for
// each item (?status=a&status=b).
export function queryString(values: Record<string, string | string[] | undefined>) {
  const params = new URLSearchParams();
  Object.entries(values).forEach(([key, value]) => {
    if (Array.isArray(value)) value.filter(Boolean).forEach((item) => params.append(key, item));
    else if (value) params.set(key, value);
  });
  return params.toString();
}

export function emptyToUndefined(body: Record<string, string>) {
  return Object.fromEntries(Object.entries(body).map(([k, v]) => [k, v === "" ? undefined : v]));
}

export function errorText(result: APIResult<unknown>) {
  if (result.error?.code === "system_managed_resource") return `system_managed_resource: this resource is read-only and managed by backend process configuration request_id=${result.requestID}`;
  return `${result.error?.code || "request_failed"}: ${result.error?.message || `HTTP ${result.status}`} request_id=${result.requestID}`;
}

export function applicationDeleteErrorText(result: APIResult<unknown>) {
  const details = (result.error?.details || {}) as Record<string, unknown>;
  if (result.error?.code === "application_busy") {
    return `Deletion is blocked by certificate work: ${Number(details.active_jobs || 0)} active job(s), ${Number(details.issuing_versions || 0)} issuing version(s), and ${Number(details.unclean_dns_challenges || 0)} DNS challenge(s) awaiting cleanup. Wait for work and cleanup to finish, then try again.`;
  }
  if (result.error?.code === "application_has_active_certificates") {
    return `Deletion is blocked by ${Number(details.active_certificates || 0)} certificate(s) with currently usable material. Revoke the active versions or wait for them to expire, then try again.`;
  }
  return errorText(result);
}

// Sends one mutation and shows the result as a notification. okMessage is
// the success text; the error text has the error code and the request ID.
export async function mutate(session: Session, notify: Notify, method: string, path: string, body: unknown, okMessage: string, onOK?: () => void) {
  const result = await api(path, session, { method, body: body === undefined ? undefined : JSON.stringify(body) });
  if (result.error) notify(errorText(result), "error");
  else {
    notify(okMessage, "ok");
    onOK?.();
  }
  return result;
}

export async function downloadArchive(session: Session, id: string, notify: Notify, versionID?: string) {
  const rid = requestID();
  const path = versionID ? `/v1/certificates/${id}/versions/${versionID}/tls-archive` : `/v1/certificates/${id}/tls-archive`;
  let response = await fetch(path, { headers: { Authorization: `Bearer ${session.accessToken}`, Accept: "application/gzip", "X-Request-ID": rid }, cache: "no-store", redirect: "error" });
  if (response.status === 401 && await refreshSession(session)) {
    response = await fetch(path, { headers: { Authorization: `Bearer ${session.accessToken}`, Accept: "application/gzip", "X-Request-ID": rid }, cache: "no-store", redirect: "error" });
  }
  if (!response.ok) {
    const requestIDHeader = response.headers.get("X-Request-ID") || rid;
    const text = await response.text();
    try {
      const parsed = text ? JSON.parse(text) : undefined;
      const error = parsed?.error || parsed;
      return notify(`${error?.code || "archive_failed"}: ${error?.message || `HTTP ${response.status}`} request_id=${requestIDHeader}`, "error");
    } catch {
      return notify(`archive_failed: HTTP ${response.status} request_id=${requestIDHeader}`, "error");
    }
  }
  const name = response.headers.get("Content-Disposition")?.match(/filename="([^"]+)"/)?.[1] || `${id}.tar.gz`;
  saveBlob(name, await response.blob(), "application/gzip");
  notify("Archive downloaded. The private-key read is in the audit log.", "ok");
}

function saveBlob(name: string, content: BlobPart | Blob, type: string) {
  const blob = content instanceof Blob ? content : new Blob([content], { type });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.rel = "noopener";
  a.click();
  URL.revokeObjectURL(a.href);
}

export async function copyText(value: string, notify: Notify) {
  try {
    await navigator.clipboard.writeText(value);
    notify("Copied to the clipboard", "ok");
  } catch {
    notify("The browser did not allow access to the clipboard. Select the text and copy it.", "error");
  }
}
