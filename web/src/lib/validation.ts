// Client-side validation. The rules are unchanged from the earlier
// single-file app; the backend validation stays authoritative.

export type ListInputMode = "domain" | "ip_or_cidr";
export type TokenExpiryMode = "default" | "custom" | "never";

export function required(value: string, label: string) {
  return value.trim() ? "" : `${label} is required`;
}

export function splitList(value: string) {
  return value.split(/[,;\n]+/).map((v) => v.trim()).filter(Boolean);
}

export function validateField(field: string, value: string) {
  if (!value) return "";
  const label = field.toLowerCase();
  if (label.includes("email") && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) return "invalid email";
  if ((label.includes("url") || label.includes("issuer")) && value && !/^https:\/\/[^\s/$.?#].[^\s]*$/.test(value) && label.includes("url")) return "must be an https URL";
  if (["name", "issuer", "type", "zone_mode", "status", "role", "key_type", "global_role"].some((k) => label === k || label.endsWith(`_${k}`))) {
    if (!/^[a-z0-9][a-z0-9_.-]*$/.test(value)) return "invalid machine value";
  }
  if (label.includes("domain") || (label.includes("zone") && label !== "zone_mode") || label === "value") {
    const domains = splitList(value);
    if (new Set(domains.map((v) => v.toLowerCase())).size !== domains.length) return "duplicate domain";
    for (const domain of domains) {
      if (!/^(\*\.)?([a-z0-9-]+\.)+[a-z]{2,}$/i.test(domain)) return "invalid domain";
      if (domain.includes("*") && !domain.startsWith("*.")) return "wildcard must be the full left-most label";
      if (/^\*\.(com|co\.uk)$/i.test(domain)) return "public-suffix wildcard is not allowed";
    }
  }
  if (label.includes("cidr")) {
    for (const cidr of splitList(value)) {
      if (!/^([0-9a-f:.]+)(\/\d{1,3})?$/i.test(cidr)) return "invalid IP or CIDR";
    }
  }
  if (label.includes("expires_at") && value && Number.isNaN(Date.parse(value))) return "invalid date-time";
  if (/[\u0000-\u001f\u007f]/.test(value)) return "control characters are not allowed";
  return "";
}

export function normalizeListValues(values: string[], mode: ListInputMode) {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of values) {
    const value = normalizeListValue(raw, mode);
    if (!value) continue;
    const key = value.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(value);
  }
  return out;
}

export function normalizeListValue(value: string, _mode: ListInputMode) {
  return value.trim().replace(/\.$/, "").toLowerCase();
}

export function listError(values: string[], label: string, mode: ListInputMode) {
  const seen = new Set<string>();
  for (const value of values) {
    const normalized = normalizeListValue(value, mode);
    if (!normalized) return `${label} has an empty value`;
    const key = normalized.toLowerCase();
    if (seen.has(key)) return `${label} has duplicate value`;
    seen.add(key);
    const error = listItemError(normalized, mode);
    if (error) return `${label}: ${error}`;
  }
  return "";
}

export function listItemError(value: string, mode: ListInputMode) {
  const normalized = normalizeListValue(value, mode);
  if (!normalized) return "";
  return mode === "domain" ? validateField("domain", normalized) : validateField("cidr", normalized);
}

export function domainCoveredByScope(domain: string, scope: string) {
  if (!scope) return false;
  if (scope.startsWith("*.")) {
    const suffix = scope.slice(1);
    return domain.endsWith(suffix) && domain !== scope.slice(2);
  }
  return domain === scope;
}

const vaultSegmentPattern = /^[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,126}[A-Za-z0-9_])?$/;

export function vaultSegmentError(value: string, label: string) {
  return vaultSegmentPattern.test(value) ? "" : `${label} must be one Vault path segment (letters, digits, _, -, .)`;
}

export function httpsURLError(value: string, label: string) {
  return /^https:\/\/[^\s/$.?#].[^\s]*$/.test(value) ? "" : `${label} must be an https URL`;
}

export function acmeDirectoryURL(host: string) {
  return ["https:", "", host, "directory"].join("/");
}

export const letsEncryptProductionDirectoryURL = acmeDirectoryURL("acme-v02.api.letsencrypt.org");
export const letsEncryptStagingDirectoryURL = acmeDirectoryURL("acme-staging-v02.api.letsencrypt.org");

export function tokenExpiryPayload(mode: TokenExpiryMode, expiresAt: string) {
  if (mode === "never") return { expires_at: null };
  if (mode === "custom") return { expires_at: expiresAt };
  return {};
}

export function tokenExpiryError(mode: TokenExpiryMode, expiresAt: string) {
  if (mode !== "custom") return "";
  if (!expiresAt) return "expires_at is required";
  const date = new Date(expiresAt);
  if (Number.isNaN(date.getTime())) return "invalid date-time";
  if (date.getTime() <= Date.now()) return "expires_at must be in the future";
  return "";
}

export function initialTokenExpiry(token: any): { mode: TokenExpiryMode; expiresAt: string } {
  if (token?.expires_at) return { mode: "custom", expiresAt: token.expires_at };
  return { mode: "never", expiresAt: "" };
}

export function passwordError(password: string, confirm: string) {
  if (!password) return "password is required";
  if (password.length < 12) return "password must be at least 12 characters";
  if (password !== confirm) return "passwords do not match";
  return "";
}
