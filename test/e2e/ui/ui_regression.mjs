// Browser regression test of the Certhub web UI. The Go e2e harness
// (test/e2e/regression, CERTHUB_E2E_UI=1) runs it against a live server that
// already has the e2e data: the ACME issuer, a vault issuer, an application,
// and certificates. Playwright is not a repo dependency: the harness passes
// the directory of an installed Playwright in CERTHUB_UI_PLAYWRIGHT_DIR.
import { createHmac } from "node:crypto";
import { mkdirSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";

const env = (name) => {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required`);
  return value;
};

const require = createRequire(path.join(env("CERTHUB_UI_PLAYWRIGHT_DIR"), "/"));
const { chromium, expect } = require("@playwright/test");

const baseURL = env("CERTHUB_UI_URL");
const artifacts = env("CERTHUB_UI_ARTIFACTS");
const vault = {
  issuerID: env("CERTHUB_UI_VAULT_ISSUER_ID"),
  issuerName: env("CERTHUB_UI_VAULT_ISSUER_NAME"),
  address: env("CERTHUB_UI_VAULT_ADDRESS"),
  mount: env("CERTHUB_UI_VAULT_MOUNT"),
  role: env("CERTHUB_UI_VAULT_ROLE"),
  roleAlt: env("CERTHUB_UI_VAULT_ROLE_ALT"),
  roleID: env("CERTHUB_UI_VAULT_ROLE_ID"),
  replaceSecretID: env("CERTHUB_UI_VAULT_SECRET_ID_REPLACE"),
  createSecretID: env("CERTHUB_UI_VAULT_SECRET_ID_CREATE")
};
const acmeIssuerName = env("CERTHUB_UI_ACME_ISSUER_NAME");
const appID = env("CERTHUB_UI_APPLICATION_ID");
const vaultCertID = env("CERTHUB_UI_VAULT_CERTIFICATE_ID");
const secrets = [env("CERTHUB_UI_PASSWORD"), vault.roleID, vault.replaceSecretID, vault.createSecretID];
mkdirSync(artifacts, { recursive: true });

// RFC 6238 TOTP, SHA-1, 6 digits, 30-second period.
function totp(secretBase32) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const char of secretBase32.replace(/=+$/, "").toUpperCase()) {
    bits += alphabet.indexOf(char).toString(2).padStart(5, "0");
  }
  const bytes = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000 / 30)));
  const mac = createHmac("sha1", bytes).update(counter).digest();
  const offset = mac[mac.length - 1] & 0x0f;
  const code = (mac.readUInt32BE(offset) & 0x7fffffff) % 1000000;
  return String(code).padStart(6, "0");
}

const browser = await chromium.launch();
// The server certificate comes from the e2e test CA.
const context = await browser.newContext({ baseURL, ignoreHTTPSErrors: true, viewport: { width: 1400, height: 1000 } });
const page = await context.newPage();
const pageErrors = [];
page.on("pageerror", (error) => pageErrors.push(String(error)));
page.on("console", (message) => {
  if (message.type() === "error") pageErrors.push(`console: ${message.text()}`);
});
// Expected API errors (403, 400) log a console error for the failed
// request. They are not page errors.
const ignoredConsole = (text) => /Failed to load resource: the server responded with a status of (400|403|404|409)/.test(text);

let stepNumber = 0;
async function step(name, fn) {
  stepNumber += 1;
  const label = `${String(stepNumber).padStart(2, "0")}-${name.replace(/[^a-z0-9]+/gi, "-").toLowerCase()}`;
  console.log(`== UI step ${stepNumber}: ${name}`);
  try {
    await fn();
    await page.screenshot({ path: path.join(artifacts, `${label}.png`), fullPage: true });
  } catch (error) {
    await page.screenshot({ path: path.join(artifacts, `${label}-FAILED.png`), fullPage: true }).catch(() => {});
    console.error(`UI step ${stepNumber} (${name}) failed: ${error.stack || error}`);
    await browser.close();
    process.exit(1);
  }
}

async function toast(text) {
  await expect(page.locator(".toast").filter({ hasText: text }).last()).toBeVisible({ timeout: 15000 });
}

async function dismissToasts() {
  for (const button of await page.getByRole("button", { name: "Dismiss notification" }).all()) {
    await button.click().catch(() => {});
  }
}

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// detailValue finds the value of a row in a detail list (<dt>label</dt><dd>value</dd>).
function detailValue(label) {
  return page.locator("dt", { hasText: new RegExp(`^${escapeRegExp(label)}$`) }).locator("xpath=following-sibling::dd[1]");
}

function field(label) {
  return page.getByLabel(label, { exact: true });
}

function row(text) {
  return page.locator("tbody tr").filter({ hasText: text });
}

function radio(name) {
  return page.getByRole("radio", { name });
}

function totpCounter() {
  return Math.floor(Date.now() / 1000 / 30);
}

// A TOTP code from a later 30-second window than the code that was used last.
async function freshTotp(secret, usedCounter) {
  while (totpCounter() === usedCounter) await new Promise((resolve) => setTimeout(resolve, 1000));
  return totp(secret);
}

// A second browser context: another user, or a page without a session.
async function newPage() {
  const other = await browser.newContext({ baseURL, ignoreHTTPSErrors: true, viewport: { width: 1400, height: 1000 } });
  const otherPage = await other.newPage();
  otherPage.on("pageerror", (error) => pageErrors.push(String(error)));
  otherPage.on("console", (message) => {
    if (message.type() === "error") pageErrors.push(`console: ${message.text()}`);
  });
  return otherPage;
}

async function screenshotOf(otherPage, name) {
  await otherPage.screenshot({ path: path.join(artifacts, `${String(stepNumber).padStart(2, "0")}-${name}.png`), fullPage: true });
}

function secretCode(target = page) {
  return target.locator(".callout .secret code");
}

await step("login page renders", async () => {
  await page.goto("/");
  await expect(field("Email")).toBeVisible();
  await expect(page.getByLabel(/^Two-factor code/)).toBeVisible();
});

await step("login with password and TOTP", async () => {
  await field("Email").fill(env("CERTHUB_UI_EMAIL"));
  await field("Password").fill(env("CERTHUB_UI_PASSWORD"));
  // The two-factor field is optional; users without 2FA leave it empty.
  await page.getByLabel(/^Two-factor code/).fill(totp(env("CERTHUB_UI_TOTP_SECRET")));
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("link", { name: "Issuers" }).first()).toBeVisible({ timeout: 15000 });
});

await step("overview shows the certificate summary", async () => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Overview", level: 1 })).toBeVisible();
  const tile = page.locator(".kpi").filter({ hasText: "Certificates" }).first();
  await expect(tile.locator(".kpi-value")).toHaveText(/^\d+$/, { timeout: 15000 });
  await expect(page.getByRole("heading", { name: "Needs attention" })).toBeVisible();
  await expect(page.getByRole("img", { name: /certificates expire in the next 12 weeks/ })).toBeVisible();
  // The "Service health" card reads the checks from GET /v1/readiness.
  const health = page.locator("section.card").filter({ has: page.getByRole("heading", { name: "Service health" }) });
  await expect(health.locator(".check-row").first()).toBeVisible({ timeout: 15000 });
  await expect(health.locator(".check-row").filter({ hasText: /postgresql/i })).toHaveCount(1);
  await expect(health.locator(".check-row .tone-text-bad")).toHaveCount(0);
});

await step("certificate list searches domains and sorts by expiry", async () => {
  await page.goto("/certificates");
  await expect(page.getByRole("columnheader", { name: /Expires/ })).toHaveAttribute("aria-sort", "ascending");
  await page.getByLabel("Search domains").fill("e2e-vault");
  // The search is debounced, so wait until only matching rows are left.
  await expect(page.locator("tbody tr").filter({ hasNotText: "e2e-vault" })).toHaveCount(0, { timeout: 15000 });
  await expect(row("e2e-vault").first()).toBeVisible();
  await page.getByLabel("Search domains").fill("");
  // The Application filter is a dropdown; selecting an application filters the rows.
  await page.getByRole("button", { name: /^Application: Any/ }).click();
  await page.getByRole("option", { name: /^E2E Application/ }).click();
  await expect(page.getByRole("button", { name: /^Application: E2E Application/ })).toBeVisible();
  await expect(page.locator("tbody tr").filter({ hasNotText: "E2E Application" })).toHaveCount(0, { timeout: 15000 });
  await page.getByRole("radio", { name: /Needs attention/ }).click();
  await expect(page).toHaveURL(/view=attention/);
});

await step("issuer list shows the endpoint of each issuer type", async () => {
  await page.goto("/issuers");
  await expect(page.getByRole("columnheader", { name: "Endpoint" })).toBeVisible();
  await expect(row(acmeIssuerName)).toContainText("https://acme.certhub-e2e.test/dir");
  await expect(row(vault.issuerName)).toContainText(vault.address);
  await expect(row(vault.issuerName)).toContainText("vault");
});

let credentialsUpdatedBefore = "";
await step("vault issuer detail shows the vault fields and no credentials", async () => {
  await page.goto(`/issuers/${vault.issuerID}`);
  await expect(detailValue("Vault address")).toHaveText(vault.address);
  await expect(detailValue("Vault mount")).toHaveText(vault.mount);
  await expect(detailValue("Vault role")).toHaveText(vault.role);
  await expect(detailValue("Auth mount")).toHaveText("approle");
  credentialsUpdatedBefore = (await detailValue("Credentials updated").locator("time").getAttribute("datetime")) || "";
  if (!credentialsUpdatedBefore.trim()) throw new Error("Credentials updated is empty");
  await expect(page.locator("dt", { hasText: /^Directory URL$/ })).toHaveCount(0);
  await expect(page.locator("dt", { hasText: /^Contact email$/ })).toHaveCount(0);
});

await step("replace credentials needs role ID and secret ID together", async () => {
  await page.getByRole("button", { name: "Edit" }).click();
  await expect(field("Vault address")).toHaveValue(vault.address);
  await expect(field("Role ID")).toHaveAttribute("type", "password");
  await expect(field("Secret ID")).toHaveAttribute("type", "password");
  await expect(field("Role ID")).toHaveValue("");
  // The mount is read-only; the role is editable. A vault issuer is never
  // the default issuer.
  await expect(field("Vault mount")).toHaveCount(0);
  await expect(field("Vault role")).toHaveValue(vault.role);
  await expect(field("Default issuer")).toHaveCount(0);
  await field("Secret ID").fill(vault.replaceSecretID);
  await page.getByRole("button", { name: "Save" }).click();
  await toast("Role ID and Secret ID must be replaced together");
  await dismissToasts();
});

await step("replace credentials with a new secret ID", async () => {
  await field("Role ID").fill(vault.roleID);
  await field("Secret ID").fill(vault.replaceSecretID);
  await page.getByRole("button", { name: "Save" }).click();
  await toast("Issuer saved");
  await expect(page.getByRole("button", { name: "Edit" })).toBeVisible();
  await expect(detailValue("Credentials updated").locator("time")).not.toHaveAttribute("datetime", credentialsUpdatedBefore, { timeout: 15000 });
  await dismissToasts();
});

await step("vault role change is checked and saved", async () => {
  await page.getByRole("button", { name: "Edit" }).click();
  await field("Vault role").fill("leaf/other");
  await page.getByRole("button", { name: "Save" }).click();
  await toast("vault_role must be one Vault path segment");
  await dismissToasts();
  await field("Vault role").fill(vault.roleAlt);
  await page.getByRole("button", { name: "Save" }).click();
  await toast("Issuer saved");
  await expect(detailValue("Vault role")).toHaveText(vault.roleAlt);
  await expect(detailValue("Vault mount")).toHaveText(vault.mount);
  await dismissToasts();
  // Change the role back to the first role.
  await page.getByRole("button", { name: "Edit" }).click();
  await field("Vault role").fill(vault.role);
  await page.getByRole("button", { name: "Save" }).click();
  await toast("Issuer saved");
  await expect(detailValue("Vault role")).toHaveText(vault.role);
  await dismissToasts();
});

await step("create issuer form switches fields for the vault type", async () => {
  await page.goto("/issuers/new");
  await expect(field("Directory URL")).toBeVisible();
  await expect(field("Contact email")).toBeVisible();
  await field("Issuer type").selectOption("vault");
  await expect(field("Directory URL")).toHaveCount(0);
  await expect(field("Contact email")).toHaveCount(0);
  await expect(field("Default issuer")).toHaveCount(0);
  await expect(field("Directory preset")).toHaveCount(0);
  await expect(field("Renewal window (seconds)")).toHaveValue("1296000");
  await expect(field("Auth mount")).toHaveValue("approle");
  await expect(field("Secret ID")).toHaveAttribute("type", "password");
  // Back to ACME and to vault again: the forms switch both ways.
  await field("Issuer type").selectOption("acme");
  await expect(field("Directory URL")).toBeVisible();
  await field("Issuer type").selectOption("vault");
});

await step("create vault issuer refuses a wrong secret ID", async () => {
  await field("Name").fill("vault_ui_e2e");
  await field("Vault address").fill(vault.address);
  await field("Vault mount").fill(vault.mount);
  await field("Vault role").fill(vault.role);
  await field("Role ID").fill(vault.roleID);
  await field("Secret ID").fill("wrong-secret-id");
  await page.getByRole("button", { name: "Create", exact: true }).click();
  await toast("Vault refused the AppRole login");
  await expect(page).toHaveURL(/\/issuers\/new$/);
  await dismissToasts();
});

await step("create vault issuer with valid credentials", async () => {
  await field("Secret ID").fill(vault.createSecretID);
  await page.getByRole("button", { name: "Create", exact: true }).click();
  await toast("Issuer saved");
  await expect(page).toHaveURL(/\/issuers$/);
  await expect(row("vault_ui_e2e")).toContainText(vault.address);
  await dismissToasts();
});

await step("application issuers tab lists, adds, and removes issuers", async () => {
  await page.goto(`/applications/${appID}?tab=issuers`);
  await expect(page.getByRole("tab", { name: /^Issuers/ })).toHaveAttribute("aria-selected", "true");
  await expect(row(acmeIssuerName)).toBeVisible();
  await expect(row(vault.issuerName)).toBeVisible();
  await expect(row("vault_ui_e2e")).toHaveCount(0);
  // "Issuer to add" is a dropdown that lists only the issuers that are not on the list.
  const issuerPicker = page.getByRole("button", { name: /^Issuer to add/ });
  await issuerPicker.click();
  await expect(page.getByRole("option", { name: /^vault_ui_e2e\b/ })).toHaveCount(1);
  await expect(page.getByRole("option", { name: new RegExp(`^${escapeRegExp(vault.issuerName)}\\b`) })).toHaveCount(0);
  await page.getByRole("option", { name: /^vault_ui_e2e\b/ }).click();
  await expect(issuerPicker).toHaveAccessibleName(/vault_ui_e2e/);
  await page.getByRole("button", { name: "Add", exact: true }).click();
  await toast("Issuer added to the allowlist");
  await expect(row("vault_ui_e2e")).toBeVisible();
  await dismissToasts();
  await page.getByRole("button", { name: "Remove vault_ui_e2e" }).click();
  await toast("Issuer removed from the allowlist");
  await expect(row("vault_ui_e2e")).toHaveCount(0);
  await dismissToasts();
});

await step("create certificate offers only allowed issuers and every key type for vault", async () => {
  await page.goto(`/certificates/new?application_id=${appID}`);
  await expect(radio(new RegExp(`^${escapeRegExp(vault.issuerName)}\\b`))).toHaveCount(1);
  await expect(radio(new RegExp(`^${escapeRegExp(acmeIssuerName)}\\b`))).toHaveCount(1);
  await expect(radio(/vault_ui_e2e/)).toHaveCount(0);
  await expect(radio(/^ECDSA P-384/)).toHaveAttribute("aria-checked", "true");
  // The Vault role decides the key types, so an RSA key stays selected.
  await radio(/^RSA 2048/).click();
  await radio(new RegExp(`^${escapeRegExp(vault.issuerName)}\\b`)).click();
  await expect(radio(/^RSA 2048/)).toHaveAttribute("aria-checked", "true");
  await expect(radio(/^RSA 2048/)).toBeEnabled();
  await expect(page.getByText("The Vault role decides which key types it signs")).toBeVisible();
  await radio(new RegExp(`^${escapeRegExp(acmeIssuerName)}\\b`)).click();
  await expect(radio(/^RSA 2048/)).toBeEnabled();
  await expect(page.getByText("The Vault role decides which key types it signs")).toHaveCount(0);
});

await step("create application preselects the default issuer", async () => {
  await page.goto("/applications/new");
  const group = page.getByRole("group", { name: "Allowed issuers" });
  // The issuers are selection cards (role checkbox). The default issuer is preselected.
  const acmeCard = group.getByRole("checkbox", { name: new RegExp(`^${escapeRegExp(acmeIssuerName)}\\b.*Default`) });
  const vaultCard = group.getByRole("checkbox", { name: new RegExp(`^${escapeRegExp(vault.issuerName)}\\b`) });
  await expect(acmeCard).toBeChecked();
  await expect(vaultCard).not.toBeChecked();
  // A click selects a card, and a second click clears it.
  await vaultCard.click();
  await expect(vaultCard).toBeChecked();
  await vaultCard.click();
  await expect(vaultCard).not.toBeChecked();
  await field("Name").fill("ui_app_e2e");
  await field("Display name").fill("UI App E2E");
  await page.getByRole("button", { name: "Create", exact: true }).click();
  await toast("Application created");
  await expect(page).toHaveURL(/\/applications$/);
  await dismissToasts();
  await row("ui_app_e2e").first().click();
  await page.getByRole("tab", { name: /^Issuers/ }).click();
  await expect(row(acmeIssuerName)).toBeVisible();
  await expect(row(vault.issuerName)).toHaveCount(0);
});

await step("vault certificate detail and versions render", async () => {
  await page.goto(`/certificates/${vaultCertID}`);
  await expect(page.getByText(vault.issuerName).first()).toBeVisible();
  await expect(row("Revoked").first()).toBeVisible();
  await expect(row("Valid").first()).toBeVisible();
  await expect(page.getByRole("heading", { name: "Validity" })).toBeVisible();
});

await step("audit filters include the new actions and target type", async () => {
  await page.goto("/audit");
  const actions = [["issuer_credentials_replaced", "Issuer credentials replaced"], ["application_issuer_added", "Application issuer added"], ["application_issuer_removed", "Application issuer removed"]];
  for (const [value, text] of actions) {
    await expect(page.locator("tbody td", { hasText: new RegExp(`^${text}`) }).first(), `audit row ${value}`).toBeVisible();
  }
  // Server labels name the target, for example the issuer.
  await expect(row("Issuer credentials replaced").first()).toContainText(vault.issuerName);
  // The Action filter is a dropdown with a search. The search also finds the API name.
  await page.getByRole("button", { name: /^Action: Any/ }).click();
  const search = page.getByRole("searchbox", { name: "Search action" });
  for (const [value, text] of actions) {
    await search.fill(value);
    await expect(page.getByRole("option", { name: new RegExp(`^${text}`) }), `action option ${value}`).toHaveCount(1);
  }
  await search.fill("credentials replaced");
  await page.getByRole("option", { name: /^Issuer credentials replaced/ }).click();
  await expect(page.getByRole("button", { name: /^Action: Issuer credentials replaced/ })).toBeVisible();
  await expect(page.locator("tbody tr").filter({ hasNotText: "Issuer credentials replaced" })).toHaveCount(0, { timeout: 15000 });
  // The target type filter is in the "More filters" panel.
  await page.getByRole("button", { name: /More filters/ }).click();
  await page.getByRole("button", { name: /^Target type:/ }).click();
  await page.getByRole("searchbox", { name: "Search target type" }).fill("application_issuer");
  await expect(page.getByRole("option", { name: /^Application issuer/ }), "target type option application_issuer").toHaveCount(1);
  await page.keyboard.press("Escape");
  await expect(page.getByRole("listbox")).toHaveCount(0);
});

await step("application overview renders", async () => {
  await page.goto(`/applications/${appID}`);
  await expect(page.getByRole("tab", { name: "Overview" })).toHaveAttribute("aria-selected", "true");
  await expect(detailValue("Name")).toContainText("e2e_app");
});

await step("application tokens tab renders", async () => {
  await page.getByRole("tab", { name: /^Tokens/ }).click();
  await expect(row("e2e-sync")).toBeVisible();
});

await step("audit events filter by the application token", async () => {
  // The application Audit events tab has a Token filter for managers.
  await page.getByRole("tab", { name: /^Audit events/ }).click();
  await page.getByRole("button", { name: /^Token: Any/ }).click();
  await page.getByRole("option", { name: /^e2e-sync/ }).click();
  await expect(page.getByRole("button", { name: /^Token: e2e-sync/ })).toBeVisible();
  // The actor cell names the token that the client used.
  await expect(page.locator("tbody tr").first()).toContainText("Token e2e-sync", { timeout: 15000 });
  await expect(page.locator("tbody tr").filter({ hasNotText: "Token e2e-sync" })).toHaveCount(0, { timeout: 15000 });
  // The audit log shows the Token filter after an application is selected.
  await page.goto("/audit");
  await page.getByRole("button", { name: /More filters/ }).click();
  await expect(page.getByRole("button", { name: /^Token:/ })).toHaveCount(0);
  await page.getByRole("button", { name: /^Application: Any/ }).click();
  await page.getByRole("option", { name: /^E2E Application/ }).click();
  await page.getByRole("button", { name: /^Token: Any/ }).click();
  await page.getByRole("option", { name: /^e2e-sync/ }).click();
  await expect(page.getByRole("button", { name: /^Token: e2e-sync/ })).toBeVisible();
  // The page shows the filter chips when the "More filters" panel is closed.
  await page.getByRole("button", { name: /More filters/ }).click();
  await expect(page.locator("button.chip", { hasText: "Token: e2e-sync" })).toBeVisible();
  await expect(page.locator("tbody tr").first()).toContainText("Token e2e-sync", { timeout: 15000 });
  await expect(page.locator("tbody tr").filter({ hasNotText: "Token e2e-sync" })).toHaveCount(0, { timeout: 15000 });
  // A token belongs to one application: removing the application clears the token.
  await page.locator("button.chip", { hasText: /^Application:/ }).click();
  await expect(page.locator("button.chip", { hasText: "Token: e2e-sync" })).toHaveCount(0);
});

await step("users list renders", async () => {
  await page.goto("/users");
  await expect(row(env("CERTHUB_UI_EMAIL"))).toBeVisible();
});

await step("dns providers list renders", async () => {
  await page.goto("/dns-providers");
  await expect(row("cloudflare_e2e")).toBeVisible();
});

await step("search palette opens a certificate", async () => {
  await page.goto("/");
  // The app renders after it loads its runtime config; wait for the page.
  await expect(page.getByRole("heading", { name: "Overview", level: 1 })).toBeVisible();
  await page.keyboard.press("Control+k");
  const input = page.getByLabel("Search certificates, applications, and pages");
  await input.fill("e2e-vault");
  await expect(page.getByRole("option", { name: /certhub-e2e-vault\.com/ }).first()).toBeVisible({ timeout: 15000 });
  await input.press("Enter");
  await expect(page).toHaveURL(/\/certificates\/[0-9a-f-]{36}$/);
});

await step("version events page shows the issuance timeline", async () => {
  await page.goto(`/certificates/${vaultCertID}`);
  await row("v2").getByRole("link", { name: "Events" }).click();
  await expect(page).toHaveURL(/\/versions\/[0-9a-f-]{36}\/events$/);
  await expect(page.getByRole("heading", { name: "Version 2 events", level: 1 })).toBeVisible();
  await expect(page.locator(".timeline li").first()).toBeVisible({ timeout: 15000 });
  await expect(page.getByRole("button", { name: "Refresh" })).toBeVisible();
});

await step("archive download asks for confirmation and saves the file", async () => {
  await page.goto(`/certificates/${vaultCertID}`);
  await page.getByRole("button", { name: "Download", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Download the certificate archive?" });
  await expect(dialog).toContainText("private key");
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    dialog.getByRole("button", { name: "Download", exact: true }).click()
  ]);
  if (!download.suggestedFilename().endsWith(".tar.gz")) throw new Error(`archive name ${download.suggestedFilename()}`);
  await toast("Archive downloaded");
  await dismissToasts();
});

await step("delete and revoke dialogs need confirmation and can be canceled", async () => {
  await page.getByRole("button", { name: "More certificate actions" }).click();
  await page.getByRole("menuitem", { name: /Delete certificate/ }).click();
  const del = page.getByRole("dialog", { name: "Delete this certificate permanently?" });
  await expect(del.getByRole("button", { name: "Delete permanently" })).toBeDisabled();
  await del.getByRole("checkbox").check();
  await expect(del.getByRole("button", { name: "Delete permanently" })).toBeEnabled();
  await del.getByRole("button", { name: "Cancel" }).click();
  await expect(del).toHaveCount(0);
  await row("v2").getByRole("button", { name: "Actions for version 2" }).click();
  await page.getByRole("menuitem", { name: /Revoke version/ }).click();
  const revoke = page.getByRole("dialog", { name: "Revoke this version?" });
  await expect(revoke.getByRole("button", { name: "Revoke permanently" })).toBeEnabled();
  await revoke.getByRole("button", { name: "Cancel" }).click();
  await expect(revoke).toHaveCount(0);
  await expect(row("v2")).toContainText("Valid");
});

await step("certificate lifecycle can be disabled and enabled", async () => {
  await page.getByRole("button", { name: "More certificate actions" }).click();
  await page.getByRole("menuitem", { name: /Disable lifecycle/ }).click();
  await toast("Certificate lifecycle disabled");
  await expect(page.locator(".page-title")).toContainText("Lifecycle disabled");
  await dismissToasts();
  await page.getByRole("button", { name: "More certificate actions" }).click();
  await page.getByRole("menuitem", { name: /Enable lifecycle/ }).click();
  await toast("Certificate lifecycle enabled");
  await expect(page.locator(".page-title")).toContainText("Auto-renew on");
  await dismissToasts();
});

await step("create a certificate with the vault issuer", async () => {
  await page.goto(`/certificates/new?application_id=${appID}`);
  const domains = field("Domains");
  await domains.fill("api.certhub-e2e-vault.com");
  await domains.press("Enter");
  await expect(page.locator(".chip.ok", { hasText: "api.certhub-e2e-vault.com" })).toBeVisible();
  await radio(new RegExp(`^${escapeRegExp(vault.issuerName)}\\b`)).click();
  await radio(/^ECDSA P-384/).click();
  await page.getByRole("button", { name: "Create certificate" }).click();
  await expect(page).toHaveURL(/\/certificates\/[0-9a-f-]{36}$/, { timeout: 15000 });
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("api.certhub-e2e-vault.com");
  // Vault signs quickly. Refresh until the status is Valid.
  const valid = page.locator(".page-title .badge.ok", { hasText: "Valid" });
  for (let i = 0; i < 30 && !(await valid.count()); i += 1) {
    await page.waitForTimeout(1000);
    await page.getByRole("button", { name: "Refresh" }).click();
  }
  await expect(valid).toBeVisible();
  await dismissToasts();
});

await step("application token create, rotate, and revoke", async () => {
  await page.goto(`/applications/${appID}?tab=tokens`);
  await page.getByRole("button", { name: "Create token" }).click();
  const create = page.getByRole("dialog", { name: "Create application token" });
  await create.getByLabel("Name", { exact: true }).fill("ui-token-e2e");
  await create.getByRole("button", { name: "Create token", exact: true }).click();
  await expect(secretCode()).toHaveText(/\S{20,}/, { timeout: 15000 });
  const first = await secretCode().textContent();
  await page.getByRole("button", { name: "Done", exact: true }).click();
  await expect(secretCode()).toHaveCount(0);
  await expect(row("ui-token-e2e")).toContainText("Active");
  await page.getByRole("button", { name: "Rotate ui-token-e2e" }).click();
  await page.getByRole("dialog", { name: "Rotate the token ui-token-e2e" }).getByRole("button", { name: "Rotate token", exact: true }).click();
  await expect(secretCode()).toHaveText(/\S{20,}/, { timeout: 15000 });
  if ((await secretCode().textContent()) === first) throw new Error("the rotated token value did not change");
  await page.getByRole("button", { name: "Done", exact: true }).click();
  await dismissToasts();
  await page.getByRole("button", { name: "Revoke ui-token-e2e" }).click();
  await page.getByRole("dialog", { name: "Revoke the token ui-token-e2e?" }).getByRole("button", { name: "Revoke token", exact: true }).click();
  await toast("Token ui-token-e2e revoked");
  await expect(row("ui-token-e2e")).toContainText("Revoked");
  await dismissToasts();
});

const newUser = { email: "ui-user-e2e@certhub-e2e.test", password: "ui-user-password-e2e-0123", name: "UI User E2E" };
let newUserSecret = "";
let newUserCounter = 0;
let inviteURL = "";
await step("invite a user", async () => {
  await page.goto("/users/new");
  await field("Email").fill(newUser.email);
  await page.getByRole("button", { name: "Create invite" }).click();
  await toast("Invite created");
  await expect(secretCode()).toContainText("invite=");
  inviteURL = (await secretCode().textContent()) || "";
  // The UI shows a full link, also when the server returns a relative one.
  if (!/^https?:\/\//.test(inviteURL)) throw new Error(`the invite link is not a full URL: ${inviteURL}`);
  await dismissToasts();
});

const other = await newPage();
await step("sign up through the invite link with two-factor setup", async () => {
  const url = new URL(inviteURL, baseURL);
  await other.goto(url.pathname + url.search);
  await expect(other.getByRole("heading", { name: "Join Certhub" })).toBeVisible();
  await other.getByLabel("Display name", { exact: true }).fill(newUser.name);
  await other.getByRole("button", { name: "Next" }).click();
  await other.getByLabel("Password", { exact: true }).fill(newUser.password);
  await other.getByLabel("Confirm password", { exact: true }).fill(newUser.password);
  await other.getByRole("button", { name: "Set up two-factor" }).click();
  const secret = other.locator(".copy-value").first();
  await expect(secret).toHaveText(/^[A-Z2-7]+=*$/, { timeout: 15000 });
  newUserSecret = ((await secret.textContent()) || "").trim();
  newUserCounter = totpCounter();
  await other.getByLabel(/^Two-factor code/).fill(totp(newUserSecret));
  await other.getByRole("button", { name: "Confirm" }).click();
  await expect(other.getByText("Signup is complete")).toBeVisible({ timeout: 15000 });
  await screenshotOf(other, "signup-complete");
});

await step("grant the new user access and change the role", async () => {
  await page.goto(`/applications/${appID}?tab=access`);
  await page.getByRole("button", { name: "Grant access" }).click();
  const dialog = page.getByRole("dialog", { name: "Grant access" });
  await dialog.getByLabel("User email", { exact: true }).fill(newUser.email);
  await dialog.getByRole("radio", { name: /^Viewer/ }).click();
  await dialog.getByRole("button", { name: "Grant access", exact: true }).click();
  await toast("Access granted");
  await expect(row(newUser.email)).toBeVisible();
  await dismissToasts();
  await row(newUser.email).locator("select").selectOption("certificate_reader");
  await toast("Role changed");
  await dismissToasts();
});

await step("a user who is not an admin sees only granted data", async () => {
  await other.getByLabel("Email", { exact: true }).fill(newUser.email);
  await other.getByLabel("Password", { exact: true }).fill(newUser.password);
  await other.getByLabel(/^Two-factor code/).fill(await freshTotp(newUserSecret, newUserCounter));
  await other.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(other.getByRole("heading", { name: "Your applications" })).toBeVisible({ timeout: 15000 });
  await expect(other.getByRole("link", { name: "Issuers" })).toHaveCount(0);
  await expect(other.getByRole("link", { name: "Audit log" })).toHaveCount(0);
  await screenshotOf(other, "non-admin-overview");
  await other.goto("/audit");
  await expect(other).toHaveURL(/\/$/, { timeout: 15000 });
  await other.goto(`/applications/${appID}`);
  await expect(other.getByRole("tab", { name: /^Certificates/ })).toBeVisible();
  await expect(other.getByRole("tab", { name: /^Tokens/ })).toHaveCount(0);
  await other.goto(`/certificates/${vaultCertID}`);
  await expect(other.getByRole("button", { name: "Download", exact: true })).toBeVisible();
  await expect(other.getByRole("button", { name: "Renew" })).toHaveCount(0);
  await screenshotOf(other, "non-admin-certificate");
  await other.context().close();
});

await step("profile shows the two-factor policy", async () => {
  await page.goto("/profile?tab=security");
  await expect(page.getByRole("heading", { name: "Two-factor sign-in" })).toBeVisible();
  await expect(page.getByText("Required by the server policy")).toBeVisible();
});

let resetURL = "";
await step("user detail creates a password reset link", async () => {
  await page.goto("/users");
  await row(newUser.email).click();
  await expect(page.getByRole("heading", { name: newUser.name, level: 1 })).toBeVisible();
  await page.getByRole("button", { name: "Create", exact: true }).click();
  await toast("Password reset link created");
  await expect(secretCode()).toContainText("token=");
  resetURL = (await secretCode().textContent()) || "";
  await dismissToasts();
});

await step("password reset page renders", async () => {
  const resetPage = await newPage();
  const url = new URL(resetURL, baseURL);
  await resetPage.goto(url.pathname + url.search);
  await expect(resetPage.getByRole("heading", { name: "Set a new password" })).toBeVisible();
  await expect(resetPage.locator("dd").first()).toContainText(newUser.email);
  await screenshotOf(resetPage, "reset-page");
  await resetPage.context().close();
});

await step("DNS provider detail edits and refreshes zones", async () => {
  await page.goto("/dns-providers");
  await row("cloudflare_e2e").click();
  await expect(page.getByRole("heading", { name: "cloudflare_e2e", level: 1 })).toBeVisible();
  await page.getByRole("button", { name: "Edit" }).click();
  await expect(field("Zone mode")).toBeVisible();
  await expect(field("New API token")).toHaveAttribute("type", "password");
  await page.getByRole("button", { name: "Cancel" }).click();
  await page.getByRole("button", { name: "Refresh zones" }).click();
  await toast("Zone refresh started");
  await dismissToasts();
  await page.getByRole("tab", { name: /^Discovered zones/ }).click();
  await expect(page.locator("tbody tr").first()).toBeVisible({ timeout: 15000 });
});

await step("create a DNS provider with a manual zone", async () => {
  await page.goto("/dns-providers/new");
  await field("Name").fill("ui_dns_e2e");
  await radio(/^ArvanCloud/).click();
  await field("API key").fill("ui-e2e-not-a-real-key");
  await radio(/^Manual/).click();
  const zones = field("Zones");
  await zones.fill("ui-manual-e2e.test");
  await zones.press("Enter");
  await page.getByRole("button", { name: "Create", exact: true }).click();
  await toast("DNS provider saved");
  await expect(page).toHaveURL(/\/dns-providers$/);
  await expect(row("ui_dns_e2e")).toContainText("1");
  await dismissToasts();
});

await step("application delete dialog deletes an application", async () => {
  await page.goto("/applications/new");
  await field("Name").fill("ui_del_e2e");
  await field("Display name").fill("UI Delete E2E");
  await page.getByRole("button", { name: "Create", exact: true }).click();
  await toast("Application created");
  await dismissToasts();
  await row("ui_del_e2e").first().click();
  await page.getByRole("button", { name: "More application actions" }).click();
  await page.getByRole("menuitem", { name: /Delete application/ }).click();
  const dialog = page.getByRole("dialog", { name: /Delete UI Delete E2E permanently/ });
  await expect(dialog.getByRole("button", { name: "Delete permanently" })).toBeDisabled();
  await dialog.getByLabel("Type ui_del_e2e to confirm").fill("ui_del_e2e");
  await dialog.getByRole("button", { name: "Delete permanently" }).click();
  await toast("Application permanently deleted");
  await expect(page).toHaveURL(/\/applications$/);
  await expect(row("ui_del_e2e")).toHaveCount(0);
  await dismissToasts();
});

await step("dark theme renders the certificate list", async () => {
  await page.emulateMedia({ colorScheme: "dark" });
  await page.goto("/certificates");
  await expect(row("e2e").first()).toBeVisible({ timeout: 15000 });
});

await step("phone width renders the certificate detail", async () => {
  await page.emulateMedia({ colorScheme: "light" });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`/certificates/${vaultCertID}`);
  await expect(page.getByRole("heading", { name: "Validity" })).toBeVisible();
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 0) throw new Error(`the page scrolls sideways by ${overflow}px at phone width`);
});

await step("no page errors and no secrets in the page", async () => {
  await page.setViewportSize({ width: 1400, height: 1000 });
  const errors = pageErrors.filter((text) => !ignoredConsole(text));
  if (errors.length) throw new Error(`page errors: ${errors.join(" | ")}`);
  for (const target of ["/issuers", `/issuers/${vault.issuerID}`]) {
    await page.goto(target);
    await page.waitForLoadState("networkidle");
    const html = await page.content();
    for (const secret of secrets) {
      if (html.includes(secret)) throw new Error(`${target} shows a secret`);
    }
  }
});

await step("sign out", async () => {
  await page.goto("/");
  await page.locator(".user-chip").click();
  await page.getByRole("menuitem", { name: "Sign out" }).click();
  await expect(field("Email")).toBeVisible({ timeout: 15000 });
});

await browser.close();
console.log("UI regression test passed.");
