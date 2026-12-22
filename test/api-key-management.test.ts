import { SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { shanghaiDateStr } from "../src/tenant-state";

function cookie(response: Response): string {
  return response.headers.get("Set-Cookie")?.split(";", 1)[0] ?? "";
}

async function adminCookie(): Promise<string> {
  const first = await SELF.fetch("https://example.com/api/admin/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ password: "test-bootstrap-password-2026" }),
  });
  const firstCookie = cookie(first);
  const session = await SELF.fetch("https://example.com/api/admin/session", {
    headers: { Cookie: firstCookie },
  });
  const state = await session.json<{ authenticated: boolean; must_change_password: boolean }>();
  if (!state.authenticated || state.must_change_password) {
    await SELF.fetch("https://example.com/api/admin/change-password", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: firstCookie },
      body: JSON.stringify({
        current_password: "test-bootstrap-password-2026",
        new_password: "changed-password-2026",
      }),
    });
    const login = await SELF.fetch("https://example.com/api/admin/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "changed-password-2026" }),
    });
    return cookie(login);
  }
  return firstCookie;
}

async function createKey(admin: string, name: string, days = 30): Promise<string> {
  const created = await SELF.fetch("https://example.com/api/admin/keys", {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: admin },
    body: JSON.stringify({ name, days }),
  });
  expect(created.status).toBe(201);
  return (await created.json<{ key: string }>()).key;
}

async function listKeys(admin: string): Promise<Array<Record<string, unknown>>> {
  const response = await SELF.fetch("https://example.com/api/admin/keys", {
    headers: { Cookie: admin },
  });
  expect(response.status).toBe(200);
  return (await response.json<{ keys: Array<Record<string, unknown>> }>()).keys;
}

async function patchKey(admin: string, body: Record<string, unknown>): Promise<Response> {
  return SELF.fetch("https://example.com/api/admin/keys", {
    method: "PATCH",
    headers: { "Content-Type": "application/json", Cookie: admin },
    body: JSON.stringify(body),
  });
}

describe("API key pause and management", () => {
  it("buckets usage by Asia/Shanghai calendar day", () => {
    // 2026-01-01T16:30Z is already 2026-01-02 00:30 in Shanghai.
    expect(shanghaiDateStr(Date.UTC(2026, 0, 1, 16, 30))).toBe("2026-01-02");
    expect(shanghaiDateStr(Date.UTC(2026, 0, 1, 15, 59))).toBe("2026-01-01");
  });

  it("pauses with a reason, rejects with 403 api_key_paused, and resumes", async () => {
    const admin = await adminCookie();
    const apiKey = await createKey(admin, "pause-me");
    const listed = (await listKeys(admin)).find((key) => key.name === "pause-me");
    expect(listed).toMatchObject({ status: "active", paused: false });
    const id = String(listed?.id);
    const expiresAt = listed?.expiresAt;

    // Partial PATCH must not reset the expiry (regression: B1).
    expect((await patchKey(admin, { id, rateLimitRpm: 5 })).status).toBe(200);
    const afterRate = (await listKeys(admin)).find((key) => key.id === id);
    expect(afterRate?.expiresAt).toBe(expiresAt);
    expect(afterRate?.rateLimitRpm).toBe(5);
    await patchKey(admin, { id, rateLimitRpm: 0 });

    expect((await patchKey(admin, { id, paused: true, pauseReason: "怀疑泄露" })).status).toBe(200);
    const paused = (await listKeys(admin)).find((key) => key.id === id);
    expect(paused).toMatchObject({ status: "paused", paused: true, pauseReason: "怀疑泄露" });
    expect(paused?.pausedAt).toBeTruthy();

    const rejected = await SELF.fetch("https://example.com/v1/models", {
      headers: { Authorization: `Bearer ${apiKey}` },
    });
    expect(rejected.status).toBe(403);
    expect(rejected.headers.get("X-M365-Error-Code")).toBe("api_key_paused");

    const anthropicRejected = await SELF.fetch("https://example.com/v1/messages", {
      method: "POST",
      headers: { "x-api-key": apiKey, "Content-Type": "application/json" },
      body: JSON.stringify({ model: "claude-sonnet", max_tokens: 1, messages: [] }),
    });
    expect(anthropicRejected.status).toBe(403);
    await expect(anthropicRejected.json()).resolves.toMatchObject({
      error: { type: "permission_error" },
    });

    expect((await patchKey(admin, { id, paused: false })).status).toBe(200);
    const resumed = await SELF.fetch("https://example.com/v1/models", {
      headers: { Authorization: `Bearer ${apiKey}` },
    });
    expect(resumed.status).toBe(200);
  });

  it("renames, annotates, bulk-pauses and writes an audit trail", async () => {
    const admin = await adminCookie();
    await createKey(admin, "bulk-a");
    await createKey(admin, "bulk-b");
    const keys = await listKeys(admin);
    const a = keys.find((key) => key.name === "bulk-a");
    const b = keys.find((key) => key.name === "bulk-b");

    expect((await patchKey(admin, { id: a?.id, name: "bulk-a-renamed", note: "给测试用" })).status).toBe(200);
    const renamed = (await listKeys(admin)).find((key) => key.id === a?.id);
    expect(renamed).toMatchObject({ name: "bulk-a-renamed", note: "给测试用" });

    const bulk = await SELF.fetch("https://example.com/api/admin/keys/bulk", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: admin },
      body: JSON.stringify({ ids: [a?.id, b?.id], action: "pause", reason: "批量测试" }),
    });
    expect(bulk.status).toBe(200);
    await expect(bulk.json()).resolves.toMatchObject({ updated: 2, failed: [] });
    const pausedKeys = (await listKeys(admin)).filter(
      (key) => key.id === a?.id || key.id === b?.id,
    );
    expect(pausedKeys.every((key) => key.status === "paused")).toBe(true);

    const auditResponse = await SELF.fetch("https://example.com/api/admin/keys/audit?limit=50", {
      headers: { Cookie: admin },
    });
    const audit = (await auditResponse.json<{ audit: Array<Record<string, unknown>> }>()).audit;
    expect(audit.some((entry) => entry.action === "pause")).toBe(true);
    expect(audit.some((entry) => entry.action === "create")).toBe(true);

    const resume = await SELF.fetch("https://example.com/api/admin/keys/bulk", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: admin },
      body: JSON.stringify({ ids: [a?.id, b?.id], action: "resume" }),
    });
    await expect(resume.json()).resolves.toMatchObject({ updated: 2 });
  });

  it("rate limits with Retry-After and exempts model discovery", async () => {
    const admin = await adminCookie();
    const apiKey = await createKey(admin, "rate-limited");
    const listed = (await listKeys(admin)).find((key) => key.name === "rate-limited");
    await patchKey(admin, { id: listed?.id, rateLimitRpm: 1 });

    for (let index = 0; index < 3; index += 1) {
      const models = await SELF.fetch("https://example.com/v1/models", {
        headers: { Authorization: `Bearer ${apiKey}` },
      });
      expect(models.status).toBe(200);
    }
    const first = await SELF.fetch("https://example.com/v1/models", {
      method: "POST",
      headers: { Authorization: `Bearer ${apiKey}` },
    });
    expect(first.status).toBe(405);
    const second = await SELF.fetch("https://example.com/v1/models", {
      method: "POST",
      headers: { Authorization: `Bearer ${apiKey}` },
    });
    expect(second.status).toBe(429);
    expect(Number(second.headers.get("Retry-After"))).toBeGreaterThan(0);
  });

  it("hard-deletes a key and keeps only the audit record", async () => {
    const admin = await adminCookie();
    await createKey(admin, "delete-me");
    const listed = (await listKeys(admin)).find((key) => key.name === "delete-me");
    const deleted = await SELF.fetch(
      `https://example.com/api/admin/keys?id=${encodeURIComponent(String(listed?.id))}&hard=true`,
      { method: "DELETE", headers: { Cookie: admin } },
    );
    expect(deleted.status).toBe(200);
    expect((await listKeys(admin)).some((key) => key.id === listed?.id)).toBe(false);
    const auditResponse = await SELF.fetch("https://example.com/api/admin/keys/audit?limit=50", {
      headers: { Cookie: admin },
    });
    const audit = (await auditResponse.json<{ audit: Array<Record<string, unknown>> }>()).audit;
    expect(audit.some((entry) => entry.action === "delete" && entry.keyName === "delete-me")).toBe(true);
  });
});
