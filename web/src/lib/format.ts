// Human-readable text for API values: enum labels, times, and resource names.

const DAY_MS = 86_400_000;

const enumLabels: Record<string, string> = {
  // Certificate status. "ready" means a valid version is in use.
  ready: "Valid",
  pending: "Pending",
  validating_dns: "Validating DNS",
  issuing: "Issuing",
  renewing: "Renewing",
  rotating_key: "Rotating key",
  expired: "Expired",
  revoked: "Revoked",
  failed: "Failed",
  deleted: "Deleted",
  // Version status and reason.
  valid: "Valid",
  initial_issue: "Initial issue",
  renewal: "Renewal",
  key_rotation: "Key rotation",
  reissue: "Reissue",
  // Roles.
  certificate_reader: "Certificate reader",
  manager: "Manager",
  viewer: "Viewer",
  admin: "Admin",
  user: "User",
  // Generic status.
  active: "Active",
  disabled: "Disabled",
  success: "Success",
  failure: "Failure",
  succeeded: "Succeeded",
  not_required: "Not required",
  ok: "OK",
  postgresql: "PostgreSQL",
  never: "Never",
  // Key types.
  "ecdsa-p256": "ECDSA P-256",
  "ecdsa-p384": "ECDSA P-384",
  "rsa-2048": "RSA 2048",
  "rsa-3072": "RSA 3072",
  "rsa-4096": "RSA 4096",
  // Issuer and DNS types.
  acme: "ACME",
  vault: "Vault PKI",
  cloudflare: "Cloudflare",
  arvancloud: "ArvanCloud",
  auto: "Automatic",
  manual: "Manual",
  // Revocation reasons.
  key_compromise: "Key compromise",
  superseded: "Superseded",
  cessation_of_operation: "Cessation of operation",
  unspecified: "Unspecified",
  // Attention reasons.
  issuance_failed: "Issuance failed",
  renewal_failed: "Last renewal failed",
  renewal_overdue: "Renewal is overdue",
  issuer_disabled: "Issuer is disabled",
  issuer_revocation_failed: "Issuer revocation failed"
};

const acronyms = /\b(dns|acme|ip|oidc|totp|2fa|cidr|tls|id|url|api|sha|pki)\b/gi;

// label returns the display text of an enum value or a snake_case key.
export function label(value: unknown): string {
  if (value === null || value === undefined || value === "") return "";
  const text = String(value);
  if (enumLabels[text]) return enumLabels[text];
  const words = text.replaceAll("_", " ").replace(acronyms, (m) => m.toUpperCase());
  return words.replace(/^\w/, (c) => c.toUpperCase());
}

export function relTime(value?: string | null, now = Date.now()): string {
  if (!value) return "Never";
  const time = new Date(value).getTime();
  if (Number.isNaN(time)) return String(value);
  const diff = time - now;
  const abs = Math.abs(diff);
  const fmt = (n: number, unit: string) => `${n} ${unit}${n === 1 ? "" : "s"}`;
  if (abs < 60_000) return diff < 0 ? "just now" : "in less than a minute";
  let text: string;
  if (abs < 3_600_000) text = fmt(Math.round(abs / 60_000), "minute");
  else if (abs < DAY_MS) text = fmt(Math.round(abs / 3_600_000), "hour");
  else text = fmt(Math.round(abs / DAY_MS), "day");
  return diff < 0 ? `${text} ago` : `in ${text}`;
}

export function absTime(value?: string | null): string {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString(undefined, { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

export function absDate(value?: string | null): string {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

export function formatDateTime(value?: string | null) {
  if (!value) return "";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

export function daysLeft(value?: string | null, now = Date.now()): number | undefined {
  if (!value) return undefined;
  const time = new Date(value).getTime();
  return Number.isNaN(time) ? undefined : (time - now) / DAY_MS;
}

// A duration in seconds as days or hours, for example "30 days".
export function formatDuration(seconds?: number | null): string {
  if (seconds === null || seconds === undefined || Number.isNaN(Number(seconds))) return "";
  const s = Number(seconds);
  if (s % 86_400 === 0) return `${s / 86_400} day${s === 86_400 ? "" : "s"}`;
  if (s % 3_600 === 0) return `${s / 3_600} hour${s === 3_600 ? "" : "s"}`;
  return `${s} seconds`;
}

export function localDateTimeInputValue(value: string) {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  const local = new Date(date.getTime() - date.getTimezoneOffset() * 60_000);
  return local.toISOString().slice(0, 16);
}

export function rfc3339FromLocalInput(value: string) {
  if (!value) return "";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "" : date.toISOString();
}

export function cell(value: unknown): string {
  if (value == null) return "";
  if (Array.isArray(value)) return value.join(", ");
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

export function jsonBlock(value: unknown): string {
  if (typeof value === "string") {
    try {
      return JSON.stringify(JSON.parse(value), null, 2);
    } catch {
      return value;
    }
  }
  return JSON.stringify(value || {}, null, 2);
}

export function parseMetadata(value: unknown): Record<string, any> {
  if (!value) return {};
  if (typeof value === "string") {
    try {
      return JSON.parse(value);
    } catch {
      return {};
    }
  }
  return value as Record<string, any>;
}

export function appLabel(app: any) {
  if (!app) return "";
  const display = app.display_name && app.display_name !== app.name ? ` - ${app.display_name}` : "";
  return `${app.name}${display}`;
}

export function appTitle(app: any) {
  if (!app) return "";
  return app.display_name || app.name || "";
}

export function userLabel(user: any) {
  if (!user) return "";
  if (user.email && user.display_name && user.display_name !== user.email) return `${user.email} - ${user.display_name}`;
  return user.email || user.display_name || "";
}

export function certificateLabel(cert: any) {
  if (!cert) return "Certificate";
  const domains = cert.normalized_sans || cert.domains;
  if (Array.isArray(domains) && domains.length) return domains.join(", ");
  return "Certificate";
}

export function certificateTitle(cert: any) {
  const domains = cert?.normalized_sans || cert?.domains;
  return Array.isArray(domains) && domains.length ? String(domains[0]) : "Certificate";
}

export function identityText(identity?: any) {
  if (!identity) return "Signed in";
  return cell(identity.email || identity.name || identity.id);
}

export function initials(text: string) {
  const clean = text.split("@")[0].replace(/[^A-Za-z0-9 ._-]/g, "");
  const parts = clean.split(/[ ._-]+/).filter(Boolean);
  const value = parts.length > 1 ? parts[0][0] + parts[1][0] : clean.slice(0, 2);
  return value.toUpperCase() || "?";
}
