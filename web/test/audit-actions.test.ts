import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { auditActionFilter, auditActionGroups, auditActions } from "../src/audit-actions.ts";

// The OpenAPI AuditAction enum, from the generated API types.
function openAPIAuditActions(): string[] {
  const types = readFileSync(new URL("../src/api-types.ts", import.meta.url), "utf8");
  const line = types.split("\n").find((text) => /^\s*AuditAction: "/.test(text));
  assert.ok(line, "AuditAction enum not found in src/api-types.ts");
  return [...line.matchAll(/"([a-z0-9_]+)"/g)].map((match) => match[1]);
}

test("the action filter has every action of the OpenAPI AuditAction enum", () => {
  const missing = openAPIAuditActions().filter((action) => !auditActions.includes(action));
  assert.deepEqual(missing, []);
});

test("the action filter has no duplicate actions", () => {
  assert.equal(new Set(auditActions).size, auditActions.length);
});

test("every action group has actions, and each action is a filter option", () => {
  for (const group of auditActionGroups) {
    assert.ok(group.actions.length > 0, group.id);
    for (const action of group.actions) assert.ok(auditActions.includes(action), `${group.id}: ${action}`);
    // The backend accepts at most 60 action values in one request.
    assert.ok(group.actions.length <= 60, group.id);
  }
});

test("a filter value is one action or the actions of a group", () => {
  assert.deepEqual(auditActionFilter(""), []);
  assert.deepEqual(auditActionFilter("private_key_read"), ["private_key_read"]);
  assert.deepEqual(auditActionFilter("group:private_keys"), ["private_key_read"]);
  assert.ok(auditActionFilter("group:certificates").includes("certificate_revoked"));
  assert.deepEqual(auditActionFilter("group:unknown"), []);
});
