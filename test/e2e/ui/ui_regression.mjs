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

function kvValue(label) {
  return page.locator(".kv").filter({ has: page.locator("span", { hasText: new RegExp(`^${label}$`) }) }).locator("strong");
}

// select finds a select by the text of its wrapping label. The accessible
// name of a select inside a label also has its selected option text, so an
// exact getByLabel match does not work for selects.
function select(labelText) {
  const escaped = labelText.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return page.locator("label").filter({ has: page.locator(":scope > span", { hasText: new RegExp(`^${escaped}$`) }) }).locator("select");
}

function row(text) {
  return page.locator("tbody tr").filter({ hasText: text });
}

await step("login with password and TOTP", async () => {
  await page.goto("/");
  await page.getByLabel("Email", { exact: true }).fill(env("CERTHUB_UI_EMAIL"));
  await page.getByLabel("Password", { exact: true }).fill(env("CERTHUB_UI_PASSWORD"));
  await page.getByLabel("TOTP code", { exact: true }).fill(totp(env("CERTHUB_UI_TOTP_SECRET")));
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("link", { name: "Issuers" }).or(page.getByRole("button", { name: "Issuers" })).first()).toBeVisible({ timeout: 15000 });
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
  await expect(kvValue("Vault address")).toHaveText(vault.address);
  await expect(kvValue("Vault mount")).toHaveText(vault.mount);
  await expect(kvValue("Vault role")).toHaveText(vault.role);
  await expect(kvValue("Auth mount")).toHaveText("approle");
  credentialsUpdatedBefore = (await kvValue("Credentials updated").textContent()) || "";
  if (!credentialsUpdatedBefore.trim()) throw new Error("Credentials updated is empty");
  await expect(page.locator(".kv span", { hasText: /^Directory URL$/ })).toHaveCount(0);
  await expect(page.locator(".kv span", { hasText: /^Contact email$/ })).toHaveCount(0);
});

await step("replace credentials needs role ID and secret ID together", async () => {
  await page.getByRole("button", { name: "Edit" }).click();
  await expect(page.getByLabel("vault_address", { exact: true })).toHaveValue(vault.address);
  await expect(page.getByLabel("vault_role_id", { exact: true })).toHaveAttribute("type", "password");
  await expect(page.getByLabel("vault_secret_id", { exact: true })).toHaveAttribute("type", "password");
  await expect(page.getByLabel("vault_role_id", { exact: true })).toHaveValue("");
  // Mount and role are read-only.
  await expect(page.getByLabel("vault_mount", { exact: true })).toHaveCount(0);
  await expect(page.getByLabel("default", { exact: true })).toHaveCount(0);
  await page.getByLabel("vault_secret_id", { exact: true }).fill(vault.replaceSecretID);
  await page.getByRole("button", { name: "Save" }).click();
  await toast("Role ID and Secret ID must be replaced together");
  await dismissToasts();
});

await step("replace credentials with a new secret ID", async () => {
  await page.getByLabel("vault_role_id", { exact: true }).fill(vault.roleID);
  await page.getByLabel("vault_secret_id", { exact: true }).fill(vault.replaceSecretID);
  await page.getByRole("button", { name: "Save" }).click();
  await toast("saved");
  await expect(page.getByRole("button", { name: "Edit" })).toBeVisible();
  await expect(kvValue("Credentials updated")).not.toHaveText(credentialsUpdatedBefore, { timeout: 15000 });
  await dismissToasts();
});

await step("create issuer form switches fields for the vault type", async () => {
  await page.goto("/issuers/new");
  await expect(page.getByLabel("directory_url", { exact: true })).toBeVisible();
  await expect(page.getByLabel("contact_email", { exact: true })).toBeVisible();
  await select("type").selectOption("vault");
  await expect(page.getByLabel("directory_url", { exact: true })).toHaveCount(0);
  await expect(page.getByLabel("contact_email", { exact: true })).toHaveCount(0);
  await expect(page.getByLabel("default", { exact: true })).toHaveCount(0);
  await expect(select("directory_preset")).toHaveCount(0);
  await expect(page.getByLabel("renewal_window_seconds", { exact: true })).toHaveValue("1296000");
  await expect(page.getByLabel("vault_auth_mount", { exact: true })).toHaveValue("approle");
  await expect(page.getByLabel("vault_secret_id", { exact: true })).toHaveAttribute("type", "password");
  // Back to ACME and to vault again: the forms switch both ways.
  await select("type").selectOption("acme");
  await expect(page.getByLabel("directory_url", { exact: true })).toBeVisible();
  await select("type").selectOption("vault");
});

await step("create vault issuer refuses a wrong secret ID", async () => {
  await page.getByLabel("name", { exact: true }).fill("vault_ui_e2e");
  await page.getByLabel("vault_address", { exact: true }).fill(vault.address);
  await page.getByLabel("vault_mount", { exact: true }).fill(vault.mount);
  await page.getByLabel("vault_role", { exact: true }).fill(vault.role);
  await page.getByLabel("vault_role_id", { exact: true }).fill(vault.roleID);
  await page.getByLabel("vault_secret_id", { exact: true }).fill("wrong-secret-id");
  await page.getByRole("button", { name: "Create", exact: true }).click();
  await toast("Vault refused the AppRole login");
  await expect(page).toHaveURL(/\/issuers\/new$/);
  await dismissToasts();
});

await step("create vault issuer with valid credentials", async () => {
  await page.getByLabel("vault_secret_id", { exact: true }).fill(vault.createSecretID);
  await page.getByRole("button", { name: "Create", exact: true }).click();
  await toast("saved");
  await expect(page).toHaveURL(/\/issuers$/);
  await expect(row("vault_ui_e2e")).toContainText(vault.address);
  await dismissToasts();
});

await step("application issuers tab lists, adds, and removes issuers", async () => {
  await page.goto(`/applications/${appID}?tab=issuers`);
  await expect(page.getByRole("tab", { name: "Issuers" })).toHaveAttribute("aria-selected", "true");
  await expect(row(acmeIssuerName)).toBeVisible();
  await expect(row(vault.issuerName)).toBeVisible();
  await expect(row("vault_ui_e2e")).toHaveCount(0);
  const issuerSelect = select("issuer");
  await expect(issuerSelect.locator("option", { hasText: "vault_ui_e2e" })).toHaveCount(1);
  await expect(issuerSelect.locator("option", { hasText: vault.issuerName + " (" })).toHaveCount(0);
  await issuerSelect.selectOption({ label: "vault_ui_e2e (vault)" });
  await page.getByRole("button", { name: "Add", exact: true }).click();
  await toast("saved");
  await expect(row("vault_ui_e2e")).toBeVisible();
  await dismissToasts();
  await page.getByRole("button", { name: "Remove vault_ui_e2e" }).click();
  await toast("saved");
  await expect(row("vault_ui_e2e")).toHaveCount(0);
  await dismissToasts();
});

await step("create certificate offers only allowed issuers and warns about RSA for vault", async () => {
  await page.goto(`/certificates/new?application_id=${appID}`);
  const issuer = select("Issuer");
  await expect(issuer.locator("option", { hasText: `${vault.issuerName} (vault)` })).toHaveCount(1);
  await expect(issuer.locator("option", { hasText: `${acmeIssuerName} (acme)` })).toHaveCount(1);
  await expect(issuer.locator("option", { hasText: "vault_ui_e2e" })).toHaveCount(0);
  await issuer.selectOption(vault.issuerName);
  await select("Key type").selectOption("rsa-2048");
  await expect(page.getByText("Vault issuers support only ECDSA keys")).toBeVisible();
  await select("Key type").selectOption("ecdsa-p256");
  await expect(page.getByText("Vault issuers support only ECDSA keys")).toHaveCount(0);
});

await step("create application preselects the default issuer", async () => {
  await page.goto("/applications/new");
  const group = page.locator("fieldset.check-group");
  await expect(group.locator("legend")).toHaveText("allowed_issuers");
  await expect(group.getByLabel(new RegExp(`^${acmeIssuerName} \\(acme, default\\)$`))).toBeChecked();
  await expect(group.getByLabel(new RegExp(`^${vault.issuerName} \\(vault\\)$`))).not.toBeChecked();
  await page.getByLabel("name", { exact: true }).fill("ui_app_e2e");
  await page.getByLabel("display_name", { exact: true }).fill("UI App E2E");
  await page.getByRole("button", { name: "Create", exact: true }).click();
  await toast("saved");
  await expect(page).toHaveURL(/\/applications$/);
  await dismissToasts();
  await row("ui_app_e2e").first().click();
  await page.getByRole("tab", { name: "Issuers" }).click();
  await expect(row(acmeIssuerName)).toBeVisible();
  await expect(row(vault.issuerName)).toHaveCount(0);
});

await step("vault certificate detail and versions render", async () => {
  await page.goto(`/certificates/${vaultCertID}`);
  await expect(page.getByText(vault.issuerName).first()).toBeVisible();
  await expect(row("revoked").first()).toBeVisible();
  await expect(row("valid").first()).toBeVisible();
});

await step("audit filters include the new actions and target type", async () => {
  await page.goto("/audit");
  for (const value of ["issuer_credentials_replaced", "application_issuer_added", "application_issuer_removed"]) {
    await expect(page.locator(`datalist option[value="${value}"]`), `action option ${value}`).toHaveCount(1);
    await expect(page.locator("tbody td", { hasText: new RegExp(`^${value}$`) }).first(), `audit row ${value}`).toBeVisible();
  }
  // The target type filter is in the extra filters panel.
  await page.getByRole("button", { name: "Filters", exact: true }).click();
  await expect(page.locator('datalist option[value="application_issuer"]'), "target type option application_issuer").toHaveCount(1);
});

await step("no page errors and no secrets in the page", async () => {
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

await browser.close();
console.log("UI regression test passed.");
