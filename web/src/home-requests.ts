// Admin-only requests of the Home page. An empty path means "do not send".
// The server allows these endpoints only for users with the admin global role
// (internal/issuers ListIssuers, internal/dnsproviders ListProviders,
// internal/audit ListEvents without application_id: actor.admin()). It
// returns 403 for other users. Until GET /v1/auth/me returns the identity,
// the role is not known and nothing is sent.
export type HomeAdminRequestPaths = {
  activeIssuers: string;
  providers: string;
  recentAudit: string;
};

export function homeAdminRequestPaths(admin: boolean): HomeAdminRequestPaths {
  if (!admin) return { activeIssuers: "", providers: "", recentAudit: "" };
  return {
    activeIssuers: "/v1/issuers?limit=100&status=active",
    providers: "/v1/dns-providers?limit=100",
    recentAudit: "/v1/audit-events?limit=6"
  };
}

// Requests of the Home page that every user sends.
export const homeRequestPaths = {
  summary: "/v1/certificates/summary",
  attention: "/v1/certificates?needs_attention=true&sort=expires_asc&limit=6",
  applications: "/v1/applications?limit=100",
  readiness: "/v1/readiness"
} as const;
