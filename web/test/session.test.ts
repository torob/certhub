import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import test, { afterEach } from "node:test";

// src/lib/session.ts connects the tested rules to sessionStorage, the address of
// the page and the API. These tests run it with a small browser. Vite finds the
// imports of src without a file extension, but Node needs one.
const src = new URL("../src/", import.meta.url).href;
registerHooks({
  resolve: (specifier, context, nextResolve) =>
    nextResolve(context.parentURL?.startsWith(src) && specifier.startsWith(".") ? `${specifier}.ts` : specifier, context)
});

const origin = "https://certhub.example.com";
const sessionKey = "certhub.session.v1";
const items = new Map<string, string>();
const page = Object.assign(new EventTarget(), {
  location: { href: `${origin}/`, origin },
  history: { replaceState: (_state: unknown, _title: string, url: string) => void (page.location.href = new URL(url, page.location.href).href) },
  __CERTHUB_CONFIG__: undefined as unknown
});
const sessionStorage = {
  getItem: (key: string) => items.get(key) ?? null,
  setItem: (key: string, value: string) => void items.set(key, value),
  removeItem: (key: string) => void items.delete(key)
};

type SentRequest = { method: string; path: string; token?: string; body?: any; storedSession: string | null; address: string };
let requests: SentRequest[] = [];
let respond: (request: SentRequest) => Response | Promise<Response>;

async function fetch(input: string, init: RequestInit = {}) {
  const request = {
    method: init.method || "GET",
    path: input.replace(origin, ""),
    token: new Headers(init.headers).get("Authorization")?.replace("Bearer ", ""),
    body: init.body ? JSON.parse(String(init.body)) : undefined,
    storedSession: sessionStorage.getItem(sessionKey),
    address: page.location.href
  };
  requests.push(request);
  return respond(request);
}

for (const [name, value] of Object.entries({ window: page, sessionStorage, fetch })) {
  Object.defineProperty(globalThis, name, { configurable: true, value });
}

const { finishOIDCLogin, loadSession, newLoginSession, openOIDCLogin, reloadIdentity, saveSession, signOut } = await import("../src/lib/session.ts");

function json(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status });
}

function tokens(accessToken: string) {
  return {
    access_token: accessToken,
    access_expires_at: new Date(Date.now() + 300_000).toISOString(),
    session_expires_at: new Date(Date.now() + 28_800_000).toISOString()
  };
}

// A login in this tab.
function login(accessToken: string) {
  const session = newLoginSession(tokens(accessToken), { receivedAt: Date.now() });
  saveSession(session);
  return session;
}

afterEach(() => {
  // Also closes the BroadcastChannel and the Web Lock of the session.
  saveSession(undefined);
  items.clear();
  requests = [];
  page.location.href = `${origin}/`;
  page.__CERTHUB_CONFIG__ = undefined;
});

test("sign-out removes the session from the tab before it sends the request", async () => {
  respond = () => new Response(null, { status: 204 });
  // The session object of the page can have an older token than the tab.
  const old = login("cth_uat_v1_old");
  saveSession({ ...old, accessToken: "cth_uat_v1_new" });
  const done = signOut(old);
  assert.equal(loadSession(), undefined, "the tab has a session after the sign-out");
  await done;
  assert.deepEqual(requests.map(({ method, path, token, storedSession }) => ({ method, path, token, storedSession })), [
    { method: "POST", path: "/v1/auth/logout", token: "cth_uat_v1_new", storedSession: null }
  ]);
});

test("a refused sign-out request does not remove the session of the next user", async () => {
  let release = () => {};
  const gate = new Promise<void>((resolve) => (release = resolve));
  respond = async () => {
    await gate;
    return json(401, { error: { code: "invalid_token", message: "x", retryable: false } });
  };
  const done = signOut(login("cth_uat_v1_first"));
  login("cth_uat_v1_second");
  release();
  await done;
  assert.equal(loadSession()?.accessToken, "cth_uat_v1_second");
});

// The browser goes to the identity provider and comes back with the return URL
// that the server got (internal/auth appendHandoffID).
function comeBack(handoffID: string) {
  const start = new URL(page.location.href, origin);
  assert.equal(start.pathname, "/v1/auth/oidc/login");
  const address = new URL(start.searchParams.get("return_url")!);
  address.searchParams.set("handoff_id", handoffID);
  page.location.href = address.href;
}

test("an SSO login stores the session and leaves no handoff ID in the address", async () => {
  respond = () => json(200, tokens("cth_uat_v1_sso"));
  for (const [oidcReturnURL, want] of [
    [undefined, `${origin}/`],
    [`${origin}/`, `${origin}/`],
    [`${origin}/certificates`, `${origin}/certificates`],
    // These listed URLs are no page of the web UI.
    [`${origin}/auth/callback`, `${origin}/`],
    [`${origin}/auth/callback?next=%2F`, `${origin}/`]
  ]) {
    page.__CERTHUB_CONFIG__ = { auth: { oidcEnabled: true, oidcReturnURL } };
    openOIDCLogin();
    comeBack("cth_oidc_handoff_own");
    const result = await finishOIDCLogin();
    assert.equal(result.status, "completed");
    assert.equal(loadSession()?.accessToken, "cth_uat_v1_sso");
    assert.equal(page.location.href, want);
    const [request, ...others] = requests;
    assert.deepEqual([request.method, request.path, request.body, others.length], ["POST", "/v1/auth/oidc/handoff", { handoff_id: "cth_oidc_handoff_own" }, 0]);
    assert.equal(request.address, want, "the handoff ID is in the address while the request runs");
    saveSession(undefined);
    requests = [];
  }
});

test("SSO under another host name first opens the return URL", () => {
  for (const oidcReturnURL of ["https://sso.example.com/", "https://sso.example.com/auth/callback", "https://certhub.example.com:8443/"]) {
    page.location.href = `${origin}/login`;
    page.__CERTHUB_CONFIG__ = { auth: { oidcEnabled: true, oidcReturnURL } };
    openOIDCLogin();
    assert.equal(page.location.href, oidcReturnURL);
    assert.deepEqual([...items.keys()], [], "a login ID that the return cannot use is stored");
  }
});

test("a handoff ID does not replace the session of the tab and is not sent", async () => {
  openOIDCLogin();
  comeBack("cth_oidc_handoff_x");
  const session = login("cth_uat_v1_own");
  assert.deepEqual(await finishOIDCLogin(), { status: "signed_in" });
  assert.deepEqual(loadSession(), session);
  assert.equal(page.location.href, `${origin}/`);
  assert.deepEqual(requests, []);
});

test("a handoff ID of a login that the tab did not start is not sent", async () => {
  for (const started of [false, true]) {
    if (started) openOIDCLogin();
    page.location.href = `${origin}/auth/callback?handoff_id=cth_oidc_handoff_x&login_id=0123456789abcdef`;
    assert.deepEqual(await finishOIDCLogin(), { status: "refused" });
    assert.equal(page.location.href, `${origin}/`);
  }
  assert.equal(loadSession(), undefined);
  assert.deepEqual(requests, []);
});

test("a page that no SSO login opened keeps its address", async () => {
  page.location.href = `${origin}/certificates?view=attention`;
  assert.deepEqual(await finishOIDCLogin(), { status: "none" });
  assert.equal(page.location.href, `${origin}/certificates?view=attention`);
});

test("an identity that arrives after a sign-out or another login is not stored", async () => {
  const identity = { identity_type: "user", email: "first@example.com" };
  const session = login("cth_uat_v1_first");
  respond = () => json(200, { identity });
  assert.equal(await reloadIdentity(session), true);
  assert.deepEqual(loadSession()?.identity, identity);

  respond = () => {
    saveSession(undefined);
    return json(200, { identity });
  };
  assert.equal(await reloadIdentity(session), false);
  assert.equal(loadSession(), undefined, "the tab has a session after the sign-out");

  saveSession(session);
  respond = () => {
    login("cth_uat_v1_second");
    return json(403, { error: { code: "user_disabled", message: "x", retryable: false } });
  };
  assert.equal(await reloadIdentity(session), false);
  assert.equal(loadSession()?.accessToken, "cth_uat_v1_second");
});
