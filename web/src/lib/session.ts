// Login session, token refresh, and the API client. The rules are in
// session-clock.ts, session-sync.ts, oidc-login.ts, and unauthorized.ts.
import { QueryClient } from "@tanstack/react-query";
import type { components } from "../api-types";
import { apiRequestURL } from "../api-url";
import { startOIDCLogin, takeOIDCReturn } from "../oidc-login";
import { parseRoute } from "../routes";
import {
  isAccessExpired,
  isSessionExpired,
  sessionTimesFromTokens,
  shouldRefreshAccess,
  type TokenTimes
} from "../session-clock";
import { createSessionSync, isSameLogin, newSessionLineage, type SyncedSession } from "../session-sync";
import { unauthorizedDecision } from "../unauthorized";

export type ErrorBody = components["schemas"]["ErrorEnvelope"];
export type Identity = components["schemas"]["UserIdentity"] | components["schemas"]["ApplicationIdentity"];

// Session times are on the local clock (see session-clock.ts).
export type Session = SyncedSession & {
  identity?: Identity;
};

export type APIResult<T> = {
  data?: T;
  error?: ErrorBody;
  status: number;
  requestID: string;
  retryAfter?: number;
  // Date.now() when the request was sent and when the response arrived, and
  // the HTTP Date header of the response.
  sentAt?: number;
  receivedAt?: number;
  serverDate?: string;
};

export type TokenResponse = TokenTimes & { access_token: string };
type ResponseClock = Pick<APIResult<unknown>, "sentAt" | "receivedAt" | "serverDate">;

type RuntimeConfig = {
  auth?: {
    oidcEnabled?: boolean;
    // The server accepts this return_url, also with the login ID at its end.
    oidcReturnURL?: string;
  };
};

declare global {
  interface Window {
    __CERTHUB_CONFIG__?: RuntimeConfig;
  }
}

export const queryClient = new QueryClient();
const sessionKey = "certhub.session.v1";
export const authExpiredEvent = "certhub-auth-expired";
export const sessionAdoptedEvent = "certhub-session-adopted";
let refreshInFlight: Promise<boolean> | undefined;

export function oidcLoginEnabled() {
  return window.__CERTHUB_CONFIG__?.auth?.oidcEnabled === true;
}

// Starts the SSO login in this tab (oidc-login.ts). The browser keeps the login
// ID for one origin. So a page under another host name first opens the return
// URL, where the user can start the login.
export function openOIDCLogin() {
  const returnURL = window.__CERTHUB_CONFIG__?.auth?.oidcReturnURL || `${window.location.origin}/`;
  const sameOrigin = new URL(returnURL).origin === window.location.origin;
  window.location.href = sameOrigin ? startOIDCLogin(sessionStorage, returnURL, randomSessionID()) : returnURL;
}

export type OIDCLoginResult =
  // none: the page was not opened by an SSO login. signed_in, refused: the
  // handoff ID was not used (oidc-login.ts).
  | { status: "none" | "signed_in" | "refused" }
  | { status: "failed"; message: string }
  | { status: "completed"; session: Session };

// Finishes the SSO login that opened this page, if there is one. Removes the
// handoff ID from the address before it sends a request.
export async function finishOIDCLogin(): Promise<OIDCLoginResult> {
  const oidcReturn = takeOIDCReturn(window.location.href, sessionStorage, Boolean(loadSession()));
  if (oidcReturn.status === "none") return { status: "none" };
  // A listed return URL can be no page of the web UI, for example /auth/callback.
  window.history.replaceState({}, "", parseRoute(oidcReturn.cleanURL).invalid ? "/" : oidcReturn.cleanURL);
  if (oidcReturn.status !== "accepted") return { status: oidcReturn.status };
  const result = await api<TokenResponse>("/v1/auth/oidc/handoff", undefined, {
    method: "POST",
    body: JSON.stringify({ handoff_id: oidcReturn.handoffID })
  });
  if (!result.data) return { status: "failed", message: result.error?.message || result.error?.code || `HTTP ${result.status}` };
  const session = newLoginSession(result.data, result);
  saveSession(session);
  return { status: "completed", session };
}

export function requestID() {
  return randomHex(12);
}

function randomHex(size: number) {
  const bytes = crypto.getRandomValues(new Uint8Array(size));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function randomSessionID() {
  return randomHex(16);
}

export function loadSession(): Session | undefined {
  const raw = sessionStorage.getItem(sessionKey);
  if (!raw) return undefined;
  try {
    return JSON.parse(raw) as Session;
  } catch {
    sessionStorage.removeItem(sessionKey);
    return undefined;
  }
}

export function saveSession(session?: Session) {
  if (!session) {
    sessionStorage.removeItem(sessionKey);
  } else {
    sessionStorage.setItem(sessionKey, JSON.stringify(session));
  }
  sessionSync.track(session);
}

function sharedLocalStorage(): Storage | undefined {
  try {
    return window.localStorage;
  } catch {
    return undefined;
  }
}

export function clearSession(notify = false) {
  saveSession(undefined);
  queryClient.clear();
  if (notify) window.dispatchEvent(new Event(authExpiredEvent));
}

// Clears the session of this tab when session is not usable any more. After a
// new login in this tab, the stored session is another one and stays.
function endSession(session: Session) {
  const stored = loadSession();
  if (!stored || isSameLogin(stored, session)) clearSession(true);
}

export function clientError(message: string, retryable = false): APIResult<never> {
  return {
    status: 0,
    requestID: requestID(),
    error: { code: "invalid_request", message, retryable }
  };
}

function authExpiredResult(requestID: string): APIResult<never> {
  return {
    status: 401,
    requestID,
    error: { code: "session_expired", message: "session expired", retryable: false }
  };
}

function isRefreshableRequest(pathname: string): boolean {
  return ![
    "/v1/auth/login",
    "/v1/auth/logout",
    "/v1/auth/refresh",
    "/v1/auth/oidc/handoff"
  ].includes(pathname);
}

export function copyLatestSession(session: Session) {
  const latest = loadSession();
  if (!latest?.accessToken) return;
  session.accessToken = latest.accessToken;
  session.accessIssuedAt = latest.accessIssuedAt;
  session.accessExpiresAt = latest.accessExpiresAt;
  session.sessionExpiresAt = latest.sessionExpiresAt;
  session.syncId = latest.syncId;
  session.channelId = latest.channelId;
  session.generation = latest.generation;
  session.identity = latest.identity || session.identity;
}

// Shares rotated access tokens between the tabs of one login session
// (session-sync.ts).
export const sessionSync = createSessionSync<Session>({
  load: loadSession,
  save: saveSession,
  adopted: () => window.dispatchEvent(new Event(sessionAdoptedEvent))
}, {
  locks: typeof navigator !== "undefined" ? navigator.locks : undefined,
  openChannel: typeof BroadcastChannel === "function" ? (name, onMessage) => {
    const channel = new BroadcastChannel(name);
    channel.onmessage = (event) => onMessage(event.data);
    return { post: (message) => channel.postMessage(message), close: () => channel.close() };
  } : undefined,
  sharedStorage: sharedLocalStorage(),
  randomID: randomSessionID
});

// Session times of a login, OIDC handoff, 2FA setup or refresh response, on
// the local clock.
function sessionFromTokens(tokens: TokenResponse, response: ResponseClock): Session {
  const timing = { sentAt: response.sentAt, receivedAt: response.receivedAt ?? Date.now(), serverDate: response.serverDate };
  return { accessToken: tokens.access_token, ...sessionTimesFromTokens(tokens, timing) };
}

// A new login session: a new token-sharing group of tabs.
export function newLoginSession(tokens: TokenResponse, response: ResponseClock): Session {
  return { ...sessionFromTokens(tokens, response), ...newSessionLineage(randomSessionID) };
}

// Revokes a login session on the server. api() gets the token as a header and
// not as a session, so a refused token does not clear the session that the tab
// has now. keepalive: the request completes also when the user closes the tab.
async function revokeSession(session: Session): Promise<void> {
  await api("/v1/auth/logout", undefined, { method: "POST", keepalive: true, headers: { Authorization: `Bearer ${session.accessToken}` } });
}

// Signs the user out of this tab. The session is removed before the request: a
// token refresh that is in flight then finds no session in this tab and revokes
// the new token (session-sync.ts).
export async function signOut(session?: Session): Promise<void> {
  const ended = loadSession() || session;
  clearSession();
  if (ended) await revokeSession(ended);
}

// Reads the identity of session from the server and stores it. Returns true
// when the stored session changed. The user can sign out, or sign in again,
// while the request runs. Then the answer is not for the session of this tab.
export async function reloadIdentity(session: Session): Promise<boolean> {
  const result = await api<{ identity: Identity }>("/v1/auth/me", session);
  const stored = loadSession();
  if (!isSameLogin(stored, session)) return false;
  if (result.data?.identity) saveSession({ ...stored, identity: result.data.identity });
  else if (result.status === 401 || result.status === 403) saveSession(undefined);
  else return false;
  return true;
}

async function performRefreshSession(session: Session): Promise<boolean> {
  const outcome = await sessionSync.refresh(session, {
    usable: (current) => Boolean(current.accessToken) && !isAccessExpired(current) && !isSessionExpired(current),
    rotate: async (current) => {
      const result = await api<TokenResponse>("/v1/auth/refresh", undefined, {
        method: "POST",
        body: JSON.stringify({ access_token: current.accessToken })
      }, false);
      if (!result.data) return undefined;
      return { ...current, ...sessionFromTokens(result.data, result), identity: loadSession()?.identity || current.identity };
    },
    revoke: revokeSession
  });
  // lost: another tab rotated this token and no tab sent the new one. This
  // tab must not send the rotated token (the server would revoke the session
  // of all tabs), so only this tab logs out.
  if (outcome.status !== "refreshed" && outcome.status !== "adopted") {
    endSession(session);
    return false;
  }
  copyLatestSession(session);
  return true;
}

export async function refreshSession(session: Session): Promise<boolean> {
  if (!session.accessToken || isAccessExpired(session) || isSessionExpired(session)) {
    endSession(session);
    return false;
  }
  if (!refreshInFlight) {
    refreshInFlight = performRefreshSession(session).finally(() => {
      refreshInFlight = undefined;
    });
  }
  try {
    const refreshed = await refreshInFlight;
    if (refreshed) copyLatestSession(session);
    return refreshed;
  } catch {
    endSession(session);
    return false;
  }
}

export async function api<T>(path: string, session: Session | undefined, init: RequestInit = {}, allowRefresh = true): Promise<APIResult<T>> {
  let requestURL: string;
  try {
    requestURL = apiRequestURL(path, window.location.origin);
  } catch {
    return clientError("API requests must target this server's API.");
  }
  const url = new URL(requestURL);
  const rid = requestID();
  const canRefresh = Boolean(allowRefresh && session?.accessToken && isRefreshableRequest(url.pathname));
  if (canRefresh && session && shouldRefreshAccess(session)) {
    const refreshed = await refreshSession(session);
    if (!refreshed) return authExpiredResult(rid);
  }
  const headers = new Headers(init.headers);
  headers.set("Accept", "application/json");
  headers.set("X-Request-ID", rid);
  if (init.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  if (session?.accessToken) headers.set("Authorization", `Bearer ${session.accessToken}`);
  let response: Response;
  const sentAt = Date.now();
  try {
    response = await fetch(requestURL, { ...init, headers, cache: "no-store", redirect: "error" });
  } catch (err) {
    return clientError(`network error: ${(err as Error).message}`, true);
  }
  const receivedAt = Date.now();
  const serverDate = response.headers.get("Date") || undefined;
  const noBody = response.status === 204 || response.status === 304;
  const text = noBody ? "" : await response.text();
  let parsed: any;
  let parseError: unknown;
  try {
    parsed = text ? JSON.parse(text) : undefined;
  } catch (err) {
    parseError = err;
  }
  const unauthorized = unauthorizedDecision({
    status: response.status,
    canRefresh,
    sessionUsable: Boolean(session && !isAccessExpired(session) && !isSessionExpired(session)),
    hasAccessToken: Boolean(session?.accessToken),
    body: parsed
  });
  if (unauthorized.refresh && session) {
    const refreshed = await refreshSession(session);
    if (refreshed) return api<T>(path, session, init, false);
  }
  const requestHeader = response.headers.get("X-Request-ID") || rid;
  const retryAfter = Number(response.headers.get("Retry-After") || "0") || undefined;
  if (unauthorized.clearSession && session) endSession(session);
  if (noBody) {
    return { status: response.status, requestID: requestHeader, retryAfter, sentAt, receivedAt, serverDate };
  }
  if (parseError) throw parseError;
  if (!response.ok) return { status: response.status, requestID: requestHeader, retryAfter, sentAt, receivedAt, serverDate, error: parsed?.error || parsed };
  return { status: response.status, requestID: requestHeader, retryAfter, sentAt, receivedAt, serverDate, data: parsed };
}

export function isAdmin(session?: Session) {
  return (session?.identity as any)?.global_role === "admin";
}

export function canManageApplication(app: any, session: Session) {
  return isAdmin(session) || app?.current_user_role === "manager";
}

export function isSystemApplication(app: any) {
  return app?.system_kind === "certhub_server" || app?.name === "certhub_server";
}
