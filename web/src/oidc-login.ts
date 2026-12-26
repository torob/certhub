// SSO sign-in that only the browser tab that started it can finish.
//
// After the identity provider, the server redirects the browser to the web UI
// with a one-time handoff_id, and the web UI exchanges it for a session. The
// web UI makes sure that the handoff_id belongs to a login of this tab. Rules:
//
// - When the user starts the login, the tab keeps a random login ID in its
//   sessionStorage and adds the same ID to return_url. It takes a handoff_id
//   only when the address has the ID that it keeps.
// - A login ID is good for one handoff_id and for a short time.
// - A handoff_id never replaces a session that the tab has.

export type OIDCLoginStore = Pick<Storage, "getItem" | "setItem" | "removeItem">;

export type OIDCReturn =
  // The address has no handoff_id.
  | { status: "none" }
  // The tab has a session, or it did not start this login. The result has no
  // handoff ID, so the caller cannot use it.
  | { status: "signed_in" | "refused"; cleanURL: string }
  | { status: "accepted"; cleanURL: string; handoffID: string };

type StartedLogin = { id: string; startedAt: number };

const loginPath = "/v1/auth/oidc/login";
const loginIDParam = "login_id";
const storeKey = "certhub.oidc-login.v1";
// The server also ends a login after this time (internal/auth oidcLoginStateTTL).
const loginLifeMs = 10 * 60_000;

// Starts a login in this tab. Returns the URL that the tab must open. The ID is
// at the end of return_url, because the server compares the rest with
// auth.oidc.allowed_return_urls (internal/auth normalizeReturnURL).
export function startOIDCLogin(store: OIDCLoginStore, returnURL: string, id: string): string {
  const started: StartedLogin = { id, startedAt: Date.now() };
  store.setItem(storeKey, JSON.stringify(started));
  const separator = returnURL.includes("?") ? "&" : "?";
  return `${loginPath}?return_url=${encodeURIComponent(`${returnURL}${separator}${loginIDParam}=${id}`)}`;
}

// Reads the handoff_id of the address href and uses up the login ID of the tab.
// cleanURL is the address without the query.
export function takeOIDCReturn(href: string, store: OIDCLoginStore, signedIn: boolean, now = Date.now()): OIDCReturn {
  const url = new URL(href);
  const handoffID = url.searchParams.get("handoff_id") || url.searchParams.get("handoff");
  if (!handoffID) return { status: "none" };
  const returnedID = url.searchParams.get(loginIDParam);
  url.search = "";
  const cleanURL = url.href;
  const started = readStartedLogin(store);
  store.removeItem(storeKey);
  if (signedIn) return { status: "signed_in", cleanURL };
  if (!started || !isCurrent(started, now) || returnedID !== started.id) return { status: "refused", cleanURL };
  return { status: "accepted", cleanURL, handoffID };
}

function isCurrent(started: StartedLogin, now: number): boolean {
  const age = now - started.startedAt;
  return age >= 0 && age < loginLifeMs;
}

function readStartedLogin(store: OIDCLoginStore): StartedLogin | undefined {
  try {
    const started = JSON.parse(store.getItem(storeKey) || "null");
    const valid = typeof started?.id === "string" && started.id && typeof started.startedAt === "number";
    return valid ? started as StartedLogin : undefined;
  } catch {
    return undefined;
  }
}
