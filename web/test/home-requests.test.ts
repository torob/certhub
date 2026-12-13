import assert from "node:assert/strict";
import test from "node:test";
import { asyncEffectDeps, asyncStateIsStale } from "../src/async-request.ts";
import { homeAdminRequestPaths, homeRequestPaths } from "../src/home-requests.ts";

// A model of one useAsync call. After a render, React runs the request effect
// when an item of the effect deps changed (Object.is). useAsync sends the
// request only when the path is not empty.
class RequestHook {
  private previous?: unknown[];
  readonly sent: string[] = [];

  render(path: string, deps: unknown[]) {
    const next = asyncEffectDeps(path, deps);
    const previous = this.previous;
    this.previous = next;
    if (previous && previous.length === next.length && previous.every((value, index) => Object.is(value, next[index]))) return;
    if (path) this.sent.push(path);
  }
}

type HomeRender = { admin: boolean; refresh?: number };

// Renders the admin-only requests of HomePage (src/pages/home.tsx) with the
// same paths and deps, and returns the requests that each one sent.
function renderHome(renders: HomeRender[]) {
  const hooks = {
    activeIssuers: new RequestHook(),
    providers: new RequestHook(),
    recentAudit: new RequestHook()
  };
  for (const { admin, refresh = 0 } of renders) {
    const paths = homeAdminRequestPaths(admin);
    hooks.activeIssuers.render(paths.activeIssuers, [refresh]);
    hooks.providers.render(paths.providers, [refresh]);
    hooks.recentAudit.render(paths.recentAudit, [refresh]);
  }
  return {
    activeIssuers: hooks.activeIssuers.sent,
    providers: hooks.providers.sent,
    recentAudit: hooks.recentAudit.sent
  };
}

const adminRequests = {
  activeIssuers: ["/v1/issuers?limit=100&status=active"],
  providers: ["/v1/dns-providers?limit=100"],
  recentAudit: ["/v1/audit-events?limit=6"]
};

test("useAsync sends the request again when only its path changes", () => {
  assert.notDeepEqual(asyncEffectDeps("", [0]), asyncEffectDeps("/v1/issuers?limit=100&status=active", [0]));
  assert.deepEqual(asyncEffectDeps("/v1/applications?limit=100", [0]), asyncEffectDeps("/v1/applications?limit=100", [0]));
});

test("admin Home sends the admin requests after GET /v1/auth/me returns the admin role", () => {
  // Right after login the session has no identity yet, so isAdmin() is false.
  const sent = renderHome([{ admin: false }, { admin: true }, { admin: true }]);
  assert.deepEqual(sent, adminRequests);
});

test("admin Home shows Loading, not zero counts, before the first admin response", () => {
  // While the role is not known, useAsync stores a state without a path for
  // the empty path. In the first render after GET /v1/auth/me returns the
  // admin role, that state is stale until the effect sends the request.
  const paths = homeAdminRequestPaths(true);
  for (const path of [paths.activeIssuers, paths.providers, paths.recentAudit]) {
    assert.equal(asyncStateIsStale(undefined, path), true, path);
    assert.equal(asyncStateIsStale("", path), true, path);
  }
  assert.equal(asyncStateIsStale(paths.activeIssuers, paths.activeIssuers), false);
  assert.equal(asyncStateIsStale(undefined, ""), false);
});

test("admin Home sends each request once per refresh", () => {
  const sent = renderHome([{ admin: true }, { admin: true }, { admin: true, refresh: 1 }]);
  assert.deepEqual(sent, {
    activeIssuers: [...adminRequests.activeIssuers, ...adminRequests.activeIssuers],
    providers: [...adminRequests.providers, ...adminRequests.providers],
    recentAudit: [...adminRequests.recentAudit, ...adminRequests.recentAudit]
  });
});

test("non-admin Home sends no issuer, DNS provider, or global audit request", () => {
  // The server allows these list endpoints only for the admin global role. A
  // user who is not an admin gets 403 for the audit list without application_id.
  assert.deepEqual(homeAdminRequestPaths(false), { activeIssuers: "", providers: "", recentAudit: "" });
  const sent = renderHome([{ admin: false }, { admin: false }, { admin: false, refresh: 1 }]);
  assert.deepEqual(sent, { activeIssuers: [], providers: [], recentAudit: [] });
});

test("Home request paths are unchanged", () => {
  assert.deepEqual(homeAdminRequestPaths(true), {
    activeIssuers: "/v1/issuers?limit=100&status=active",
    providers: "/v1/dns-providers?limit=100",
    recentAudit: "/v1/audit-events?limit=6"
  });
  assert.deepEqual(homeRequestPaths, {
    summary: "/v1/certificates/summary",
    attention: "/v1/certificates?needs_attention=true&sort=expires_asc&limit=6",
    applications: "/v1/applications?limit=100",
    readiness: "/v1/readiness"
  });
});
