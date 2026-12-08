import assert from "node:assert/strict";
import test from "node:test";
import { certificateExpiryTone } from "../src/expiry-tone.ts";

const DAY_MS = 86_400_000;
const now = Date.parse("2026-12-08T12:00:00Z");
const at = (days: number) => new Date(now + days * DAY_MS).toISOString();

// A certificate of an issuer with a 15-day renewal window.
function withWindow(daysLeft: number, windowDays = 15) {
  return { notAfter: at(daysLeft), renewalNotBefore: at(daysLeft - windowDays) };
}

test("the color follows the renewal window, not a fixed 30 days", () => {
  assert.equal(certificateExpiryTone(withWindow(30), now), "ok");
  assert.equal(certificateExpiryTone(withWindow(16), now), "ok");
  // The window is open and the certificate is not renewed yet.
  assert.equal(certificateExpiryTone(withWindow(10), now), "warn");
  assert.equal(certificateExpiryTone(withWindow(15), now), "warn");
  // A 60-day window opens earlier than the old 30-day limit.
  assert.equal(certificateExpiryTone(withWindow(45, 60), now), "warn");
});

test("an overdue renewal or an expired certificate is red", () => {
  assert.equal(certificateExpiryTone({ ...withWindow(5), attentionReasons: ["renewal_overdue"] }, now), "bad");
  assert.equal(certificateExpiryTone({ ...withWindow(5), attentionReasons: ["expired"] }, now), "bad");
  assert.equal(certificateExpiryTone({ notAfter: at(-1), renewalNotBefore: at(-16) }, now), "bad");
  // Other reasons do not change the color.
  assert.equal(certificateExpiryTone({ ...withWindow(20), attentionReasons: ["issuer_revocation_failed"] }, now), "ok");
});

test("without a renewal window start, the fixed limits apply", () => {
  assert.equal(certificateExpiryTone({ notAfter: at(40) }, now), "ok");
  assert.equal(certificateExpiryTone({ notAfter: at(20), renewalNotBefore: null }, now), "warn");
  assert.equal(certificateExpiryTone({ notAfter: at(5) }, now), "bad");
});

test("without an expiry date there is no color", () => {
  assert.equal(certificateExpiryTone({}, now), "none");
  assert.equal(certificateExpiryTone({ notAfter: null, renewalNotBefore: at(1) }, now), "none");
  assert.equal(certificateExpiryTone({ notAfter: "not a date" }, now), "none");
});
