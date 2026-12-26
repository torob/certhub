import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import test from "node:test";
import { startOIDCLogin, takeOIDCReturn } from "../src/oidc-login.ts";

const origin = "https://certhub.example.com";
const minute = 60_000;

function randomID() {
  return randomBytes(16).toString("hex");
}

// sessionStorage of one tab.
function tabStorage() {
  const items = new Map<string, string>();
  return {
    items,
    getItem: (key: string) => items.get(key) ?? null,
    setItem: (key: string, value: string) => void items.set(key, value),
    removeItem: (key: string) => void items.delete(key)
  };
}

// The address to which the server sends the browser after a login with this
// return URL (internal/auth appendHandoffID).
function callback(returnURL: string) {
  const handoffID = `cth_oidc_handoff_${randomID()}`;
  const url = new URL(returnURL);
  url.searchParams.set("handoff_id", handoffID);
  return { address: url.href, handoffID };
}

// The user selects "Continue with SSO" in a tab and signs in at the identity
// provider. Returns the address that the browser opens after that.
function signIn(store: ReturnType<typeof tabStorage>, returnURL = `${origin}/`) {
  const start = new URL(startOIDCLogin(store, returnURL, randomID()), origin);
  assert.equal(start.pathname, "/v1/auth/oidc/login");
  return callback(start.searchParams.get("return_url")!);
}

test("the login ID is at the end of the return URL, which does not change", () => {
  for (const [returnURL, want] of [
    [`${origin}/`, `${origin}/?login_id=abc`],
    [`${origin}/auth/callback`, `${origin}/auth/callback?login_id=abc`],
    [`${origin}/app?next=%2F&q=a+b`, `${origin}/app?next=%2F&q=a+b&login_id=abc`]
  ]) {
    const url = new URL(startOIDCLogin(tabStorage(), returnURL, "abc"), origin);
    assert.deepEqual([...url.searchParams], [["return_url", want]]);
  }
});

test("the tab that started the login gets its handoff ID once", () => {
  for (const path of ["/", "/auth/callback", "/certificates?view=all"]) {
    const tab = tabStorage();
    const { address, handoffID } = signIn(tab, origin + path);
    const cleanURL = origin + path.replace(/\?.*/, "");
    assert.deepEqual(takeOIDCReturn(address, tab, false), { status: "accepted", cleanURL, handoffID });
    assert.equal(tab.items.size, 0, "the login ID is still in sessionStorage");
    assert.deepEqual(takeOIDCReturn(address, tab, false), { status: "refused", cleanURL });
  }
});

test("the handoff ID of another login is refused in a tab that started no login", () => {
  const { address } = signIn(tabStorage());
  // The result has no handoff ID, so the web UI cannot exchange it.
  assert.deepEqual(takeOIDCReturn(address, tabStorage(), false), { status: "refused", cleanURL: `${origin}/` });
});

test("a tab with an unfinished login refuses the handoff ID of another login", () => {
  const withoutID = callback(`${origin}/`).address;
  for (const address of [signIn(tabStorage()).address, withoutID, `${withoutID}&login_id=`, `${withoutID}&login_id=undefined`]) {
    const tab = tabStorage();
    signIn(tab);
    assert.equal(takeOIDCReturn(address, tab, false).status, "refused", address);
  }
});

test("a handoff ID does not replace the session of the tab", () => {
  const tab = tabStorage();
  const { address } = signIn(tab);
  assert.deepEqual(takeOIDCReturn(address, tab, true), { status: "signed_in", cleanURL: `${origin}/` });
  assert.equal(tab.items.size, 0, "the login ID is still in sessionStorage");
});

test("a login that takes 10 minutes or more is refused", () => {
  const inTime = tabStorage();
  assert.equal(takeOIDCReturn(signIn(inTime).address, inTime, false, Date.now() + 9 * minute).status, "accepted");
  const late = tabStorage();
  assert.equal(takeOIDCReturn(signIn(late).address, late, false, Date.now() + 10 * minute).status, "refused");
});

test("both names of the handoff parameter are checked", () => {
  for (const name of ["handoff_id", "handoff"]) {
    assert.deepEqual(takeOIDCReturn(`${origin}/certificates?${name}=cth_oidc_handoff_x&view=all`, tabStorage(), false), { status: "refused", cleanURL: `${origin}/certificates` });
  }
});

test("an address without a handoff ID changes nothing", () => {
  const tab = tabStorage();
  const { address } = signIn(tab);
  assert.deepEqual(takeOIDCReturn(`${origin}/certificates?view=attention`, tab, false), { status: "none" });
  assert.equal(takeOIDCReturn(address, tab, false).status, "accepted");
});

test("a damaged login ID in sessionStorage is refused", () => {
  const tab = tabStorage();
  signIn(tab);
  const [key] = tab.items.keys();
  for (const value of ["", "{", "null", "{}", `{"id":"x"}`, `{"id":"","startedAt":${Date.now()}}`, `{"id":"x","startedAt":"now"}`]) {
    tab.items.set(key, value);
    assert.equal(takeOIDCReturn(`${origin}/?handoff_id=cth_oidc_handoff_x&login_id=x`, tab, false).status, "refused", value);
    assert.equal(takeOIDCReturn(`${origin}/?handoff_id=cth_oidc_handoff_x&login_id=`, tab, false).status, "refused", value);
  }
});
