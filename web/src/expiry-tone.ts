// The color of a certificate expiry. It follows the renewal window of the
// issuer, because the renewal worker starts renewal as soon as the window
// opens:
//
//   - ok (green): the renewal window is not open yet.
//   - warn (amber): the window is open and the certificate is not renewed yet,
//     so the renewal is late.
//   - bad (red): the certificate is expired, or the backend reports
//     renewal_overdue (more than half of the window passed) or expired.
//
// Without renewal_not_before (no active valid version), fixed limits apply:
// red below 7 days and amber below 30 days.

export type ExpiryTone = "none" | "ok" | "warn" | "bad";

export type ExpiryToneInput = {
  notAfter?: string | null;
  renewalNotBefore?: string | null;
  attentionReasons?: readonly string[] | null;
};

const DAY_MS = 86_400_000;

function timeOf(value?: string | null): number | undefined {
  if (!value) return undefined;
  const time = new Date(value).getTime();
  return Number.isNaN(time) ? undefined : time;
}

export function certificateExpiryTone(input: ExpiryToneInput, now = Date.now()): ExpiryTone {
  const notAfter = timeOf(input.notAfter);
  if (notAfter === undefined) return "none";
  if (notAfter <= now) return "bad";
  const reasons = input.attentionReasons || [];
  if (reasons.includes("renewal_overdue") || reasons.includes("expired")) return "bad";
  const renewalNotBefore = timeOf(input.renewalNotBefore);
  if (renewalNotBefore !== undefined) return now >= renewalNotBefore ? "warn" : "ok";
  const days = (notAfter - now) / DAY_MS;
  if (days < 7) return "bad";
  if (days < 30) return "warn";
  return "ok";
}
