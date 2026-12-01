// Login session, token refresh, and the API client. The logic is unchanged
// from the earlier single-file app (see session-clock.ts, session-sync.ts,
// unauthorized.ts for the tested parts).
import { QueryClient } from "@tanstack/react-query";
import type { components } from "../api-types";
import { apiRequestURL } from "../api-url";
import {
  isAccessExpired,
  isSessionExpired,
  sessionTimesFromTokens,
  shouldRefreshAccess,
  type TokenTimes
} from "../session-clock";
import { createSessionSync, newSessionLineage, type SyncedSession } from "../session-sync";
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
    }
  });
  // lost: another tab rotated this token and no tab sent the new one. This
  // tab must not send the rotated token (the server would revoke the session
  // of all tabs), so only this tab logs out.
  if (outcome.status === "failed" || outcome.status === "lost") {
    clearSession(true);
    return false;
  }
  copyLatestSession(session);
  return true;
}

export async function refreshSession(session: Session): Promise<boolean> {
  if (!session.accessToken || isAccessExpired(session) || isSessionExpired(session)) {
    clearSession(true);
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
    clearSession(true);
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
  if (unauthorized.clearSession) clearSession(true);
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
