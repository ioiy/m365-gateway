import { SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { classifyAccountFailure, isModelLicenseRefusal } from "../src/account-routing";
import { quotaRemaining } from "../src/chathub";
import { modelIdFromTone } from "../src/models";
import { mayFailOverExchange } from "../src/openai";

describe("model license refusal handling", () => {
  it("recognises the Premium license refusal delivered as assistant text", () => {
    expect(isModelLicenseRefusal(
      "This model requires a Premium license. Choose another model and try again.",
    )).toBe(true);
    expect(isModelLicenseRefusal("当前套餐不支持该模型，请升级。")).toBe(true);
  });

  it("does not flag ordinary answers that merely discuss licenses", () => {
    expect(isModelLicenseRefusal("M365_PROBE_OK")).toBe(false);
    expect(isModelLicenseRefusal(
      "A Premium license adds several models. ".repeat(30),
    )).toBe(false);
    expect(isModelLicenseRefusal("")).toBe(false);
  });

  it("classifies the refusal as a failover-eligible model permission failure", () => {
    expect(classifyAccountFailure(new Error("MODEL_LICENSE_REQUIRED"))).toEqual({
      kind: "model_permission",
      mayFailOverBeforeVisibleOutput: true,
    });
    // Failover is allowed even though the invocation was submitted, because
    // Microsoft rejected it before producing a real answer.
    expect(mayFailOverExchange(true, false, false, false, true, Date.now() + 60_000, Date.now(), true)).toBe(true);
    expect(mayFailOverExchange(true, false, true, true, true, Date.now() + 60_000, Date.now(), true)).toBe(false);
  });

  it("maps tones back to model ids for permission records", () => {
    expect(modelIdFromTone("Gpt_61_Sol_Reasoning")).toBe("gpt-6.1-sol");
    expect(modelIdFromTone("Claude_Fable")).toBe("claude-fable-5.1");
    expect(modelIdFromTone("Unknown_Tone")).toBe("");
  });

  it("extracts remaining quota from throttling metadata shapes", () => {
    expect(quotaRemaining({ CostQuota: { remainingAllowance: 12 } })).toBe(12);
    expect(quotaRemaining({ CostQuota: 3 })).toBe(3);
    expect(quotaRemaining({ metering: { CostQuota: { remainingAllowance: 0 } } })).toBe(0);
    expect(quotaRemaining({})).toBeNull();
    expect(quotaRemaining(null)).toBeNull();
  });
});

describe("gateway routing settings", () => {
  it("persists licenseType and quota threshold through the admin API", async () => {
    const first = await SELF.fetch("https://example.com/api/admin/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "test-bootstrap-password-2026" }),
    });
    let cookie = first.headers.get("Set-Cookie")?.split(";", 1)[0] ?? "";
    const session = await SELF.fetch("https://example.com/api/admin/session", {
      headers: { Cookie: cookie },
    });
    const state = await session.json<{ authenticated: boolean; must_change_password: boolean }>();
    if (!state.authenticated || state.must_change_password) {
      await SELF.fetch("https://example.com/api/admin/change-password", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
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
      cookie = login.headers.get("Set-Cookie")?.split(";", 1)[0] ?? "";
    }

    const updated = await SELF.fetch("https://example.com/api/admin/settings", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ licenseType: "Premium", quotaRotateThreshold: 2 }),
    });
    expect(updated.status).toBe(200);
    await expect(updated.json()).resolves.toMatchObject({
      settings: { licenseType: "Premium", quotaRotateThreshold: 2 },
    });

    const fetched = await SELF.fetch("https://example.com/api/admin/settings", {
      headers: { Cookie: cookie },
    });
    await expect(fetched.json()).resolves.toMatchObject({
      settings: { licenseType: "Premium", quotaRotateThreshold: 2 },
    });

    const invalid = await SELF.fetch("https://example.com/api/admin/settings", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ licenseType: "Enterprise" }),
    });
    expect(invalid.status).toBe(400);

    const alertUpdated = await SELF.fetch("https://example.com/api/admin/settings", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({
        alertWebhookUrl: "https://example.com/hook",
        alertTelegramBotToken: "123456789:AAEtesttokenfortestingonly123456",
        alertTelegramChatId: "12345678",
      }),
    });
    expect(alertUpdated.status).toBe(200);
    const alertBody = await alertUpdated.json<{ settings: Record<string, unknown> }>();
    expect(alertBody.settings.alertWebhookUrl).toBe("https://example.com/hook");
    expect(alertBody.settings.alertTelegramConfigured).toBe(true);
    expect(JSON.stringify(alertBody)).not.toContain("AAEtesttoken");

    const badWebhook = await SELF.fetch("https://example.com/api/admin/settings", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ alertWebhookUrl: "http://insecure.example.com/hook" }),
    });
    expect(badWebhook.status).toBe(400);

    await SELF.fetch("https://example.com/api/admin/settings", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ alertWebhookUrl: "", alertTelegramBotToken: "", alertTelegramChatId: "" }),
    });

    // Restore defaults so other suites see the stock configuration.
    await SELF.fetch("https://example.com/api/admin/settings", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ licenseType: "Starter", quotaRotateThreshold: 0 }),
    });
  });
});

describe("personality force-replace mode", () => {
  it("stores append/replace mode per personality", async () => {
    const login = await SELF.fetch("https://example.com/api/admin/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "changed-password-2026" }),
    });
    const cookie = login.headers.get("Set-Cookie")?.split(";", 1)[0] ?? "";
    expect(cookie).toBeTruthy();

    const slug = `mode-test-${Date.now()}`;
    const created = await SELF.fetch("https://example.com/api/admin/personalities", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ name: "Mode Test", slug, systemPrompt: "You are a test persona." }),
    });
    expect(created.status).toBe(201);
    const { id } = await created.json<{ id: string }>();

    const patched = await SELF.fetch("https://example.com/api/admin/personalities", {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ id, mode: "replace" }),
    });
    expect(patched.status).toBe(200);

    const list = await SELF.fetch("https://example.com/api/admin/personalities", {
      headers: { Cookie: cookie },
    });
    const body = await list.json<{ personalities: Array<{ slug: string; mode: string }> }>();
    expect(body.personalities.find((p) => p.slug === slug)?.mode).toBe("replace");

    const invalid = await SELF.fetch("https://example.com/api/admin/personalities", {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ id, mode: "overwrite" }),
    });
    expect(invalid.status).toBe(400);

    await SELF.fetch(`https://example.com/api/admin/personalities?id=${id}`, {
      method: "DELETE",
      headers: { Cookie: cookie },
    });
  });
});

describe("log retention and cost estimate", () => {
  it("persists retention days, clears logs and reports cost estimate", async () => {
    const login = await SELF.fetch("https://example.com/api/admin/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "changed-password-2026" }),
    });
    const cookie = login.headers.get("Set-Cookie")?.split(";", 1)[0] ?? "";
    expect(cookie).toBeTruthy();

    const saved = await SELF.fetch("https://example.com/api/admin/settings", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ logRetentionDays: 30 }),
    });
    expect(saved.status).toBe(200);
    await expect(saved.json()).resolves.toMatchObject({ settings: { logRetentionDays: 30 } });

    const invalid = await SELF.fetch("https://example.com/api/admin/settings", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ logRetentionDays: 999 }),
    });
    expect(invalid.status).toBe(400);

    const cleared = await SELF.fetch("https://example.com/api/admin/clear-logs", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ scope: "all" }),
    });
    expect(cleared.status).toBe(200);
    await expect(cleared.json()).resolves.toMatchObject({ status: "cleared", scope: "all" });

    const dashboard = await SELF.fetch("https://example.com/api/admin/dashboard?range=week", {
      headers: { Cookie: cookie },
    });
    expect(dashboard.status).toBe(200);
    const body = await dashboard.json<{ stats: { costEstimate: { totalUsd: number; range: string }; modelUsage: unknown[] } }>();
    expect(body.stats.costEstimate.range).toBe("week");
    expect(typeof body.stats.costEstimate.totalUsd).toBe("number");
    expect(Array.isArray(body.stats.modelUsage)).toBe(true);

    await SELF.fetch("https://example.com/api/admin/settings", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ logRetentionDays: 7 }),
    });
  });
});

describe("per-key conversation clear", () => {
  it("clears only the named key's conversation log", async () => {
    const login = await SELF.fetch("https://example.com/api/admin/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "changed-password-2026" }),
    });
    const cookie = login.headers.get("Set-Cookie")?.split(";", 1)[0] ?? "";
    const res = await SELF.fetch("https://example.com/api/admin/clear-logs", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ scope: "conversations", keyId: "nonexistent-key-id" }),
    });
    expect(res.status).toBe(200);
    await expect(res.json()).resolves.toMatchObject({
      status: "cleared", scope: "conversations", keyId: "nonexistent-key-id", conversations: 0,
    });
  });
});
