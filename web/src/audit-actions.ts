// Options for the audit log "Action" filter. The list has every value of the
// OpenAPI AuditAction enum and also the actions that the server writes but
// the enum does not list yet (dns_provider_zone_created,
// dns_provider_zone_deleted, dns_provider_zone_refresh_requested,
// password_reset_*, password_2fa_login_setup_*, password_2fa_reset).
export const auditActions: readonly string[] = [
  "bootstrap_admin_created",
  "user_created",
  "user_invite_created",
  "user_invite_signup_started",
  "user_invite_consumed",
  "user_updated",
  "user_login_succeeded",
  "user_login_failed",
  "user_session_created",
  "user_session_refreshed",
  "user_session_revoked",
  "password_reset_link_created",
  "password_reset_completed",
  "password_2fa_setup_started",
  "password_2fa_login_setup_started",
  "password_2fa_login_setup_completed",
  "password_2fa_enabled",
  "password_2fa_disabled",
  "password_2fa_reset",
  "application_created",
  "application_updated",
  "application_deleted",
  "application_token_created",
  "application_token_rotated",
  "application_token_revoked",
  "domain_scope_created",
  "domain_scope_deleted",
  "application_access_granted",
  "application_access_revoked",
  "issuer_created",
  "issuer_updated",
  "issuer_credentials_replaced",
  "issuer_disabled",
  "application_issuer_added",
  "application_issuer_removed",
  "acme_account_created",
  "dns_provider_created",
  "dns_provider_updated",
  "dns_provider_credentials_replaced",
  "dns_provider_zone_added",
  "dns_provider_zone_created",
  "dns_provider_zone_removed",
  "dns_provider_zone_deleted",
  "dns_provider_zone_refresh_requested",
  "dns_provider_zone_refresh_started",
  "dns_provider_zone_refreshed",
  "dns_zone_discovery_failed",
  "certificate_created",
  "certificate_enabled",
  "certificate_disabled",
  "certificate_issuance_started",
  "certificate_issuance_succeeded",
  "certificate_issuance_failed",
  "certificate_renewal_started",
  "certificate_renewal_succeeded",
  "certificate_renewal_failed",
  "certificate_key_rotation_started",
  "certificate_key_rotation_succeeded",
  "certificate_key_rotation_failed",
  "certificate_revoked",
  "certificate_revocation_retried",
  "certificate_revocation_failed",
  "certificate_deleted",
  "private_key_read",
  "server_self_certificate_synced"
];

// Groups of actions for the filter. The UI sends one "action" query
// parameter for each action of the group.
export const auditActionGroups: ReadonlyArray<{ id: string; label: string; actions: readonly string[] }> = [
  { id: "private_keys", label: "Private key reads", actions: ["private_key_read"] },
  { id: "certificates", label: "Certificate lifecycle", actions: auditActions.filter((action) => action.startsWith("certificate_") || action === "server_self_certificate_synced") },
  { id: "sign_in", label: "Sign-in and sessions", actions: auditActions.filter((action) => action.startsWith("user_login_") || action.startsWith("user_session_") || action.startsWith("password_") || action.startsWith("user_invite_")) },
  { id: "access", label: "Applications and access", actions: auditActions.filter((action) => action.startsWith("application_") || action.startsWith("domain_scope_")) },
  { id: "configuration", label: "Issuers and DNS", actions: auditActions.filter((action) => action.startsWith("issuer_") || action.startsWith("dns_") || action === "acme_account_created") },
  { id: "users", label: "User administration", actions: ["bootstrap_admin_created", "user_created", "user_updated"] }
];

// The action query values of a filter value: "group:<id>" or one action.
export function auditActionFilter(value: string): string[] {
  if (!value) return [];
  if (value.startsWith("group:")) return [...(auditActionGroups.find((group) => `group:${group.id}` === value)?.actions || [])];
  return [value];
}
