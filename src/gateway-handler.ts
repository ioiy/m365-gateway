import { anthropicErrorResponse, anthropicRequest } from "./anthropic";
import { authorizationURL, exchangeCode } from "./oauth";
import { openAIRequest } from "./openai";
import { codexModelCatalog, modelCatalog } from "./models";
import {
  ACCOUNT_MIGRATION_PATH,
  MigrationRequestError,
  verifyAccountMigration,
} from "./migration";
import { readJSONLimited } from "./request-body";
import { RequestMetricTracker, shouldRetainRequestObservation, trackBufferedResponse, trackStreamingResponse } from "./request-metrics";
import { MAX_API_KEY_NAME_CHARACTERS, MAX_API_KEY_VALIDITY_DAYS, TenantState } from "./tenant-state";
import type { Env, RequestMetricInput } from "./types";


const SESSION_COOKIE = "m365_admin_session";
const MAX_JSON_BYTES = 1024 * 1024;
const CREDENTIAL_STORAGE_DESCRIPTION = "AES-256-GCM ciphertext in Durable Object SQLite (authoritative) with an encrypted Cloudflare KV mirror";
const CAPABILITY_MATRIX = Object.freeze({
  oauthPkce: true,
  multipleAccounts: true,
  orderedAccountRotation: true,
  accountIsolation: true,
  apiKeyManagement: true,
  persistentUsageStats: true,
  boundedDiagnostics: true,
  strongAccountSessionCleanup: false,
  runtimeSettingsWrite: false,
  perAccountProxy: false,
  filesystemPaths: false,
  localProcessLaunch: false,
});

function tenant(env: Env): DurableObjectStub<TenantState> {
  return env.TENANTS.getByName(env.TENANT_NAME || "default");
}

function cookie(request: Request, name: string): string {
  const raw = request.headers.get("Cookie") ?? "";
  for (const item of raw.split(";")) {
    const [key, ...parts] = item.trim().split("=");
    if (key === name) return decodeURIComponent(parts.join("="));
  }
  return "";
}

function sessionCookie(request: Request, value: string, maxAge: number): string {
  const forwardedProto = request.headers.get("x-forwarded-proto")?.split(",", 1)[0]?.trim().toLowerCase();
  const secure = forwardedProto === "https" || new URL(request.url).protocol === "https:";
  return `${SESSION_COOKIE}=${encodeURIComponent(value)}; Path=/; HttpOnly;${secure ? " Secure;" : ""} SameSite=Lax; Max-Age=${maxAge}`;
}

function json(value: unknown, status = 200, headers?: HeadersInit): Response {
  return Response.json(value, { status, headers: { "Cache-Control": "no-store", ...headers } });
}

function error(status: number, code: string, message: string, headers?: HeadersInit): Response {
  return json(
    { error: { type: "cloudflare_native_error", code, message } },
    status,
    { "X-M365-Error-Code": code, ...Object.fromEntries(new Headers(headers)) },
  );
}

function isJSONObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function apiKeyInputError(cause: unknown): Response | null {
  const code = cause instanceof Error ? cause.message : "";
  if (code === "INVALID_API_KEY_NAME") {
    return error(400, "invalid_api_key_name", `API Key name must contain 1 to ${MAX_API_KEY_NAME_CHARACTERS} characters`);
  }
  if (code === "INVALID_API_KEY_DAYS") {
    return error(400, "invalid_api_key_days", `API Key validity must be a whole number from 0 to ${MAX_API_KEY_VALIDITY_DAYS} days`);
  }
  if (code === "INVALID_API_KEY_PERSONALITY") {
    return error(400, "invalid_api_key_personality", "bound personality does not exist");
  }
  if (code === "INVALID_API_KEY_RATE_LIMIT") {
    return error(400, "invalid_api_key_rate_limit", "rate limit must be a number");
  }
  if (code === "INVALID_API_KEY_STATE") {
    return error(409, "invalid_api_key_state", "a revoked API key can only be renamed, annotated or deleted");
  }
  return null;
}

function redirect(requestURL: URL, pathname: string): Response {
  const target = new URL(pathname, requestURL);
  return new Response(null, { status: 307, headers: { Location: target.toString(), "Cache-Control": "no-store" } });
}

async function managementPage(request: Request, env: Env, url: URL): Promise<Response> {
  const current = await tenant(env).session(cookie(request, SESSION_COOKIE));
  if (url.pathname === "/login.html") return redirect(url, "/login");
  if (url.pathname === "/login") {
    if (current.authenticated && !current.mustChangePassword) return redirect(url, "/");
    const assetURL = new URL("/login.html", url);
    const response = await env.ASSETS.fetch(new Request(assetURL, request));
    const headers = new Headers(response.headers);
    headers.set("Cache-Control", "no-store");
    return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
  }
  if (!current.authenticated || current.mustChangePassword) return redirect(url, "/login");
  const assetURL = new URL(url.pathname === "/" ? "/index.html" : url.pathname, url);
  const response = await env.ASSETS.fetch(new Request(assetURL, request));
  const headers = new Headers(response.headers);
  headers.set("Cache-Control", "no-store");
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

async function jsonBody<T>(request: Request): Promise<T> {
  return readJSONLimited<T>(request, MAX_JSON_BYTES);
}

async function admin(request: Request, env: Env, allowMustChange = false): Promise<{ ok: true } | { ok: false; response: Response }> {
  const current = await tenant(env).session(cookie(request, SESSION_COOKIE));
  if (!current.authenticated) return { ok: false, response: error(401, "auth_error", "administrator login required") };
  if (current.mustChangePassword && !allowMustChange) {
    return { ok: false, response: error(403, "password_change_required", "administrator password must be changed first") };
  }
  return { ok: true };
}

async function adminRoute(request: Request, env: Env, url: URL): Promise<Response> {
  const state = tenant(env);
  if (url.pathname === "/api/admin/login" && request.method === "POST") {
    const body = await jsonBody<{ password?: string }>(request);
    const result = await state.login(body.password ?? "", request.headers.get("CF-Connecting-IP") ?? "unknown");
    if (!result.ok) {
      if (result.error === "LOGIN_RATE_LIMITED") return error(429, "rate_limit_error", "too many failed login attempts");
      return error(401, "auth_error", "invalid administrator password");
    }
    return json(
      { status: "authenticated", must_change_password: result.mustChangePassword },
      200,
      { "Set-Cookie": sessionCookie(request, result.token, 86_400) },
    );
  }
  if (url.pathname === "/api/admin/session" && request.method === "GET") {
    const result = await state.session(cookie(request, SESSION_COOKIE));
    return json({ authenticated: result.authenticated, must_change_password: result.mustChangePassword });
  }
  if (url.pathname === "/api/admin/logout" && request.method === "POST") {
    await state.logout(cookie(request, SESSION_COOKIE));
    return json({ status: "logged_out" }, 200, { "Set-Cookie": sessionCookie(request, "", 0) });
  }
  if (url.pathname === "/api/admin/change-password" && request.method === "POST") {
    // The one-time bootstrap password is only a login credential. Even during
    // first-run replacement, a caller must first prove it completed login and
    // received the HttpOnly administrator session cookie.
    const passwordAccess = await admin(request, env, true);
    if (!passwordAccess.ok) return passwordAccess.response;
    const body = await jsonBody<{ current_password?: string; new_password?: string }>(request);
    const changed = await state.changePassword(
      cookie(request, SESSION_COOKIE),
      body.current_password ?? "",
      body.new_password ?? "",
    );
    if (!changed.ok) {
      if (changed.error === "PASSWORD_TOO_SHORT") return error(400, "password_too_short", "新密码至少需要 8 个字符");
      if (changed.error === "INVALID_ADMIN_PASSWORD") return error(401, "invalid_admin_password", "当前密码错误");
      return error(401, "admin_session_required", "请先登录管理员账号");
    }
    return json({ status: "password_changed" }, 200, { "Set-Cookie": sessionCookie(request, "", 0) });
  }

  const access = await admin(request, env);
  if (!access.ok) return access.response;
  if (url.pathname === "/api/admin/keys") {
    if (request.method === "GET") {
      const keys = await state.listAPIKeys();
      const now = Date.now();
      return json({ keys: keys.map((key) => ({
        id: key.id,
        name: key.name,
        note: key.note || "",
        prefix: key.prefix,
        createdAt: new Date(key.created_at).toISOString(),
        lastUsedAt: key.last_used_at ? new Date(key.last_used_at).toISOString() : null,
        expiresAt: key.expires_at ? new Date(key.expires_at).toISOString() : null,
        revoked: Boolean(key.revoked),
        paused: Boolean(key.paused),
        pausedAt: key.paused_at ? new Date(key.paused_at).toISOString() : null,
        pauseReason: key.pause_reason || "",
        status: key.revoked ? "revoked"
          : key.expires_at && key.expires_at <= now ? "expired"
          : key.paused ? "paused" : "active",
        personalitySlug: key.personality_slug || "",
        rateLimitRpm: key.rate_limit_rpm || 0,
        usageToday: {
          requests: key.today_requests || 0,
          tokenIn: key.today_token_in || 0,
          tokenOut: key.today_token_out || 0,
          errors: key.today_errors || 0,
        },
        usageWeek: {
          requests: key.week_requests || 0,
          tokenIn: key.week_token_in || 0,
          tokenOut: key.week_token_out || 0,
          errors: key.week_errors || 0,
        },
        lastErrorAt: key.last_error_at ? new Date(key.last_error_at).toISOString() : null,
        lastErrorCode: key.last_error_code || "",
        anomaly: key.anomaly || "",
      })) });
    }
    if (request.method === "POST") {
      const body = await jsonBody<unknown>(request);
      if (!isJSONObject(body)) return error(400, "invalid_api_key_request", "API Key request body must be a JSON object");
      if (body.name !== undefined && typeof body.name !== "string") {
        return error(400, "invalid_api_key_name", `API Key name must contain 1 to ${MAX_API_KEY_NAME_CHARACTERS} characters`);
      }
      if (body.days !== undefined && typeof body.days !== "number") {
        return error(400, "invalid_api_key_days", `API Key validity must be a whole number from 0 to ${MAX_API_KEY_VALIDITY_DAYS} days`);
      }
      const name = body.name ?? "default";
      const days = body.days ?? 0;
      if (!name.trim() || name.trim().length > MAX_API_KEY_NAME_CHARACTERS) {
        return error(400, "invalid_api_key_name", `API Key name must contain 1 to ${MAX_API_KEY_NAME_CHARACTERS} characters`);
      }
      if (!Number.isInteger(days) || days < 0 || days > MAX_API_KEY_VALIDITY_DAYS) {
        return error(400, "invalid_api_key_days", `API Key validity must be a whole number from 0 to ${MAX_API_KEY_VALIDITY_DAYS} days`);
      }
      try {
        const created = await state.createAPIKey(name, days);
        return json({ key: created.key, record: created.record }, 201);
      } catch (cause) {
        const validation = apiKeyInputError(cause);
        if (validation) return validation;
        throw cause;
      }
    }
    if (request.method === "DELETE") {
      const keyId = url.searchParams.get("id") ?? "";
      if (url.searchParams.get("hard") === "true") {
        return json({ status: await state.deleteAPIKey(keyId) ? "deleted" : "not_found" });
      }
      return json({ status: await state.revokeAPIKey(keyId) ? "revoked" : "not_found" });
    }
    if (request.method === "PATCH") {
      const body = await jsonBody<unknown>(request);
      if (!isJSONObject(body)) return error(400, "invalid_api_key_request", "API Key request body must be a JSON object");
      if (typeof body.id !== "string" || !body.id) {
        return error(400, "invalid_api_key_id", "API Key id must be a non-empty string");
      }
      // Partial update: only fields actually present are changed, so editing
      // the personality or rate limit no longer resets the expiry.
      const patch: {
        name?: string; note?: string; days?: number;
        personalitySlug?: string; rateLimitRpm?: number;
        paused?: boolean; pauseReason?: string;
      } = {};
      if (body.name !== undefined) {
        if (typeof body.name !== "string") return error(400, "invalid_api_key_name", "API Key name must be a string");
        patch.name = body.name;
      }
      if (body.note !== undefined) {
        if (typeof body.note !== "string") return error(400, "invalid_api_key_note", "API Key note must be a string");
        patch.note = body.note;
      }
      if (body.days !== undefined) {
        if (typeof body.days !== "number" || !Number.isInteger(body.days) || body.days < 0 || body.days > MAX_API_KEY_VALIDITY_DAYS) {
          return error(400, "invalid_api_key_days", `API Key validity must be a whole number from 0 to ${MAX_API_KEY_VALIDITY_DAYS} days`);
        }
        patch.days = body.days;
      }
      if (body.personalitySlug !== undefined) {
        if (typeof body.personalitySlug !== "string") return error(400, "invalid_api_key_personality", "personalitySlug must be a string");
        patch.personalitySlug = body.personalitySlug;
      }
      if (body.rateLimitRpm !== undefined) {
        if (typeof body.rateLimitRpm !== "number" || !Number.isFinite(body.rateLimitRpm)) {
          return error(400, "invalid_api_key_rate_limit", "rateLimitRpm must be a number");
        }
        patch.rateLimitRpm = body.rateLimitRpm;
      }
      if (body.paused !== undefined) {
        if (typeof body.paused !== "boolean") return error(400, "invalid_api_key_paused", "paused must be a boolean");
        patch.paused = body.paused;
      }
      if (body.pauseReason !== undefined) {
        if (typeof body.pauseReason !== "string") return error(400, "invalid_api_key_pause_reason", "pauseReason must be a string");
        patch.pauseReason = body.pauseReason;
      }
      try {
        const updated = await state.updateAPIKey(body.id, patch);
        return json({ status: updated ? "updated" : "not_found" }, updated ? 200 : 404);
      } catch (cause) {
        const validation = apiKeyInputError(cause);
        if (validation) return validation;
        throw cause;
      }
    }
  }
  if (url.pathname === "/api/admin/dashboard" && request.method === "GET") {
    const rangeParam = url.searchParams.get("range") ?? "day";
    const range = rangeParam === "week" || rangeParam === "month" ? rangeParam : "day";
    const stats = await state.getDashboardStats(range);
    return json({ stats });
  }
  if (url.pathname === "/api/admin/keys/usage") {
    if (request.method === "GET") {
      const days = Math.max(1, Math.min(90, Number(url.searchParams.get("days") ?? "7") || 7));
      const usage = await state.getAPIKeyUsage(days);
      return json({ usage, days });
    }
  }
  if (url.pathname === "/api/admin/keys/bulk" && request.method === "POST") {
    const body = await jsonBody<unknown>(request);
    if (!isJSONObject(body) || !Array.isArray(body.ids) || body.ids.some((id) => typeof id !== "string")) {
      return error(400, "invalid_api_key_bulk", "ids must be an array of API Key id strings");
    }
    if (body.action !== "pause" && body.action !== "resume" && body.action !== "revoke") {
      return error(400, "invalid_api_key_bulk", "action must be pause, resume or revoke");
    }
    const reason = typeof body.reason === "string" ? body.reason : "";
    const result = await state.bulkAPIKeys(body.ids as string[], body.action, reason);
    return json({ status: "done", ...result });
  }
  if (url.pathname === "/api/admin/keys/audit" && request.method === "GET") {
    const limit = Math.max(1, Math.min(500, Number(url.searchParams.get("limit") ?? "100") || 100));
    const audit = await state.listAPIKeyAudit(limit);
    return json({
      audit: audit.map((entry) => ({
        ...entry,
        createdAt: new Date(entry.createdAt).toISOString(),
      })),
    });
  }
  if (url.pathname === "/api/admin/personalities") {
    if (request.method === "GET") {
      const list = await state.listPersonalities();
      return json({ personalities: list.map((p) => ({
        id: p.id,
        name: p.name,
        slug: p.slug,
        systemPrompt: p.systemPrompt,
        mode: p.mode,
        isActive: p.isActive,
        createdAt: new Date(p.createdAt).toISOString(),
        updatedAt: new Date(p.updatedAt).toISOString(),
      })) });
    }
    if (request.method === "POST") {
      const body = await jsonBody<unknown>(request);
      if (!isJSONObject(body)) return error(400, "invalid_personality_request", "Request body must be a JSON object");
      if (typeof body.name !== "string" || !body.name.trim()) return error(400, "invalid_personality_name", "Name is required (1-100 characters)");
      if (typeof body.slug !== "string" || !body.slug.trim()) return error(400, "invalid_personality_slug", "Slug is required (lowercase letters, digits, hyphen, underscore; max 64)");
      if (typeof body.systemPrompt !== "string" || !body.systemPrompt.trim()) return error(400, "invalid_personality_prompt", "System prompt is required");
      try {
        const created = await state.createPersonality(body.name, body.slug, body.systemPrompt);
        return json({ id: created.id, name: created.name, slug: created.slug, createdAt: new Date(created.createdAt).toISOString() }, 201);
      } catch (cause) {
        if (cause instanceof Error && cause.message === "INVALID_PERSONALITY_SLUG") return error(400, "invalid_personality_slug", "Slug must be 1-64 chars: lowercase letters, digits, hyphen, underscore");
        if (cause instanceof Error && cause.message.startsWith("INVALID_PERSONALITY")) return error(400, "invalid_personality", cause.message);
        throw cause;
      }
    }
    if (request.method === "DELETE") {
      const deleted = await state.deletePersonality(url.searchParams.get("id") ?? "");
      return json({ status: deleted ? "deleted" : "not_found" });
    }
    if (request.method === "PATCH") {
      const body = await jsonBody<unknown>(request);
      if (!isJSONObject(body)) return error(400, "invalid_request", "Body must be a JSON object");
      const id = typeof body.id === "string" ? body.id : "";
      if (body.mode !== undefined) {
        if (body.mode !== "append" && body.mode !== "replace") {
          return error(400, "invalid_personality_mode", "mode must be append or replace");
        }
        const ok = await state.setPersonalityMode(id, body.mode);
        return json({ status: ok ? "ok" : "not_found", mode: body.mode });
      }
      const ok = await state.setActivePersonality(id);
      return json({ status: ok ? "ok" : "not_found" });
    }
  }
  if (url.pathname === "/api/admin/personalities/seed") {
    if (request.method === "POST") {
      const result = await state.seedBuiltinPersonalities();
      return json(result);
    }
  }
  // Model registry management
  if (url.pathname === "/api/admin/models" && request.method === "GET") {
    const registry = await state.getModelRegistry();
    return json({ models: registry });
  }
  if (url.pathname === "/api/admin/models" && request.method === "POST") {
    const body = await jsonBody<{
      id?: string; owner?: string; contextWindow?: number; maxOutputTokens?: number;
      reasoning?: boolean; availability?: string; tone?: string;
    }>(request);
    if (!body.id || !body.owner || !body.contextWindow || !body.maxOutputTokens) {
      return error(400, "invalid_request", "id, owner, contextWindow, maxOutputTokens are required");
    }
    try {
      await state.addModelToRegistry({
        id: body.id, owner: body.owner, contextWindow: body.contextWindow,
        maxOutputTokens: body.maxOutputTokens, reasoning: body.reasoning ?? true,
        availability: body.availability, tone: body.tone,
      });
      return json({ status: "added" });
    } catch (cause) {
      return error(400, "add_failed", cause instanceof Error ? cause.message : "unknown error");
    }
  }
  if (url.pathname === "/api/admin/models/delete" && request.method === "POST") {
    const body = await jsonBody<{ id?: string }>(request);
    if (!body.id) return error(400, "invalid_request", "model id is required");
    const removed = await state.removeModelFromRegistry(body.id);
    return json({ status: removed ? "removed" : "not_found" });
  }
  // Probe available models using the active account
  if (url.pathname === "/api/admin/models/probe" && request.method === "POST") {
    try {
      const accounts = await state.accountsSnapshot();
      const activeAccount = accounts.accounts.find((a) => a.active);
      if (!activeAccount) return error(409, "no_active_account", "no active account available for probing");
      const results = await state.probeAccountModels(activeAccount.id);
      return json({ results, accountId: activeAccount.id });
    } catch (cause) {
      const code = cause instanceof Error ? cause.message : "PROBE_FAILED";
      return error(502, "probe_failed", `model probe failed: ${code}`);
    }
  }
  if (url.pathname === "/api/admin/settings") {
    if (request.method === "GET") {
      const gateway = await state.gatewaySettings();
      return json({ settings: {
        platform: "cloudflare-native",
        maxAccounts: Number(env.MAX_ACCOUNTS),
        environment: env.ENVIRONMENT,
        credentialStorage: CREDENTIAL_STORAGE_DESCRIPTION,
        sessionTTL: "24 hours",
        adminSessionTTL: "24 hours",
        chatSessionTTL: "30 days",
        licenseType: gateway.licenseType,
        quotaRotateThreshold: gateway.quotaRotateThreshold,
        alertWebhookUrl: gateway.alertWebhookUrl,
        alertTelegramConfigured: gateway.alertTelegramConfigured,
        alertTelegramChatId: gateway.alertTelegramChatId,
        logRetentionDays: gateway.logRetentionDays,
        capabilities: CAPABILITY_MATRIX,
      } });
    }
    if (request.method === "POST") {
      const body = await jsonBody<unknown>(request);
      if (!isJSONObject(body)) return error(400, "invalid_settings", "settings body must be a JSON object");
      try {
        const updated = await state.updateGatewaySettings({
          licenseType: typeof body.licenseType === "string" ? body.licenseType : undefined,
          quotaRotateThreshold: typeof body.quotaRotateThreshold === "number" ? body.quotaRotateThreshold : undefined,
          alertWebhookUrl: typeof body.alertWebhookUrl === "string" ? body.alertWebhookUrl : undefined,
          alertTelegramBotToken: typeof body.alertTelegramBotToken === "string" ? body.alertTelegramBotToken : undefined,
          alertTelegramChatId: typeof body.alertTelegramChatId === "string" ? body.alertTelegramChatId : undefined,
          logRetentionDays: typeof body.logRetentionDays === "number" ? body.logRetentionDays : undefined,
        });
        return json({ status: "updated", settings: updated });
      } catch (cause) {
        const code = cause instanceof Error ? cause.message : "";
        if (code === "INVALID_LICENSE_TYPE") return error(400, "invalid_license_type", "licenseType must be Starter or Premium");
        if (code === "INVALID_QUOTA_THRESHOLD") return error(400, "invalid_quota_threshold", "quotaRotateThreshold must be a non-negative number");
        if (code === "INVALID_ALERT_WEBHOOK_URL") return error(400, "invalid_alert_webhook_url", "alertWebhookUrl must be an https URL");
        if (code === "INVALID_ALERT_TELEGRAM_TOKEN") return error(400, "invalid_alert_telegram_token", "Telegram bot token format is invalid");
        if (code === "INVALID_ALERT_TELEGRAM_CHAT_ID") return error(400, "invalid_alert_telegram_chat_id", "Telegram chat id must be numeric");
        if (code === "INVALID_LOG_RETENTION_DAYS") return error(400, "invalid_log_retention_days", "logRetentionDays must be an integer between 0 and 365");
        throw cause;
      }
    }
    return error(405, "method_not_allowed", "GET or POST is required for /api/admin/settings");
  }
  if (url.pathname === "/api/admin/clear-logs" && request.method === "POST") {
    const body = await jsonBody<unknown>(request);
    const scope = isJSONObject(body) && typeof body.scope === "string" ? body.scope : "all";
    if (!["conversations", "diagnostics", "all"].includes(scope)) {
      return error(400, "invalid_log_scope", "scope must be conversations, diagnostics or all");
    }
    const keyId = isJSONObject(body) && typeof body.keyId === "string" ? body.keyId : "";
    const cleared = await state.clearLogs(scope, keyId);
    return json({ status: "cleared", scope, keyId: keyId || undefined, ...cleared });
  }
  if (url.pathname === "/api/admin/alerts/test" && request.method === "POST") {
    const result = await state.notifyAlert("test", "告警测试", "如果你收到这条消息，说明 M365 Gateway 告警通道已打通。");
    return json({ status: result.sent.length ? "sent" : "not_sent", sent: result.sent, skipped: result.skipped });
  }
  if (url.pathname === "/api/admin/debug/logs" && request.method === "GET") {
    const limit = Number.parseInt(url.searchParams.get("limit") ?? "100", 10);
    return json({ records: await state.listDiagnostics(limit), maxRecords: 200 });
  }
  if (url.pathname === "/api/admin/reset-stats" && request.method === "POST") {
    return json({ status: "reset", ...(await state.resetRequestStats()) });
  }
  // Conversation log: list recent conversations for a specific API key
  if (url.pathname.startsWith("/api/admin/keys/") && url.pathname.endsWith("/conversations") && request.method === "GET") {
    const parts = url.pathname.split("/");
    const keyId = parts[parts.length - 2];
    if (!keyId) return error(400, "invalid_request", "key id is required");
    const limit = Number.parseInt(url.searchParams.get("limit") ?? "50", 10);
    const filter = {
      search: url.searchParams.get("search") || undefined,
      status: url.searchParams.get("status") || undefined,
      model: url.searchParams.get("model") || undefined,
      timeRange: url.searchParams.get("timeRange") || undefined,
    };
    const conversations = await state.listConversations(keyId, limit, filter);
    return json({ conversations });
  }
  // Conversation log: get a single conversation detail
  if (url.pathname.startsWith("/api/admin/conversations/") && request.method === "GET") {
    const conversationId = url.pathname.slice("/api/admin/conversations/".length);
    if (!conversationId) return error(400, "invalid_request", "conversation id is required");
    const detail = await state.getConversationDetail(conversationId);
    if (!detail) return error(404, "not_found", "conversation not found");
    return json({ conversation: detail });
  }
  // Conversation log: batch delete conversations
  if (url.pathname === "/api/admin/conversations/delete" && request.method === "POST") {
    const body = await jsonBody<{ ids?: string[] }>(request);
    const ids = Array.isArray(body.ids) ? body.ids.filter((id) => typeof id === "string" && id.length > 0) : [];
    if (ids.length === 0) return error(400, "invalid_request", "no conversation ids provided");
    const deleted = await state.deleteConversations(ids);
    return json({ status: "deleted", count: deleted });
  }
  if (url.pathname.includes("proxy")) return error(400, "proxy_unsupported", "Cloudflare-native accounts do not use server-side proxies");
  return error(404, "not_found", "management endpoint not found");
}

async function accountRoute(request: Request, env: Env, url: URL): Promise<Response> {
  const access = await admin(request, env);
  if (!access.ok) return access.response;
  const state = tenant(env);
  if (url.pathname === "/api/accounts" && request.method === "GET") {
    const snapshot = await state.accountsSnapshot();
    return json({ accounts: snapshot.accounts, ...snapshot.totals, accountLimit: Number(env.MAX_ACCOUNTS) });
  }
  if (url.pathname === "/api/accounts/delete" && request.method === "POST") {
    const body = await jsonBody<{ id?: string }>(request);
    const deleted = await state.deleteAccount(body.id ?? "");
    return json({
      status: deleted ? "deleted" : "not_found",
      // Chat sessions live in separately named Durable Objects. Stable Chat
      // objects are not currently registered by account and Cloudflare does
      // not expose namespace enumeration, so claiming a numeric deletion count
      // would be false. Deleted credentials cannot be selected for new work;
      // session objects continue to expire under their bounded TTLs.
      sessionsRemoved: null,
      sessionCleanup: {
        status: "not_performed",
        reason: "authoritative_account_session_registry_unavailable",
      },
    });
  }
  if (url.pathname === "/api/accounts/refresh" && request.method === "POST") {
    try {
      const body = await jsonBody<{ id?: string }>(request);
      const account = await state.refreshActiveAccount(body.id ?? "");
      if (!account) return error(404, "account_not_found", "account not found");
      return json({ status: "refreshed", account });
    } catch (cause) {
      if (cause instanceof Error && cause.message === "ACCOUNT_NOT_ACTIVE") {
        return error(409, "account_not_active", "only the active account can be refreshed");
      }
      const code = cause instanceof Error ? cause.message : "TOKEN_REFRESH_FAILED";
      if (["MICROSOFT_REFRESH_TOKEN_MISSING", "MICROSOFT_REFRESH_TOKEN_REJECTED", "MICROSOFT_TOKEN_EXCHANGE_FAILED"].includes(code)) {
        return error(409, "token_refresh_authorization_failed", "Microsoft authorization must be renewed for this account");
      }
      if (code === "MICROSOFT_TOKEN_RATE_LIMITED") return error(429, "token_refresh_rate_limited", "Microsoft temporarily rate-limited token refresh");
      if (code === "MICROSOFT_TOKEN_SERVICE_UNAVAILABLE") return error(503, "token_refresh_unavailable", "Microsoft token service is temporarily unavailable");
      if (["ACCOUNT_CREDENTIAL_MISSING", "ACCOUNT_CREDENTIAL_CORRUPT", "ACCOUNT_CREDENTIAL_MIRROR_UNAVAILABLE"].includes(code)) {
        return error(500, "account_credential_error", "the encrypted account credential is unavailable");
      }
      return error(502, "token_refresh_failed", "Microsoft token refresh failed");
    }
  }
  if (url.pathname === "/api/accounts/activate" && request.method === "POST") {
    const body = await jsonBody<{ id?: string }>(request);
    const activated = await state.activateAccount(body.id ?? "");
    if (!activated) return error(404, "account_not_found", "account not found or unavailable");
    return json({ status: "activated" });
  }
  if (url.pathname === "/api/accounts/deactivate" && request.method === "POST") {
    const changed = await state.deactivateAccount();
    return json({ status: changed ? "deactivated" : "already_deactivated" });
  }
  // Probe account model permissions
  if (url.pathname.startsWith("/api/accounts/") && url.pathname.endsWith("/probe-models") && request.method === "POST") {
    const parts = url.pathname.split("/");
    const accountId = parts[parts.length - 2];
    if (!accountId) return error(400, "invalid_request", "account id is required");
    try {
      const results = await state.probeAccountModels(accountId);
      return json({ results });
    } catch (cause) {
      const code = cause instanceof Error ? cause.message : "PROBE_FAILED";
      if (code === "ACCOUNT_NOT_FOUND") return error(404, "account_not_found", "account not found");
      return error(502, "probe_failed", `model permission probe failed: ${code}`);
    }
  }
  // Per-account single-model probe
  if (url.pathname.startsWith("/api/accounts/") && url.pathname.endsWith("/probe-model") && request.method === "POST") {
    const parts = url.pathname.split("/");
    const accountId = parts[parts.length - 2];
    if (!accountId) return error(400, "invalid_request", "account id is required");
    const body = await jsonBody<{ modelId?: string }>(request);
    if (!body.modelId) return error(400, "invalid_request", "modelId is required");
    try {
      const results = await state.probeAccountModels(accountId, body.modelId);
      return json({ results });
    } catch (cause) {
      const code = cause instanceof Error ? cause.message : "PROBE_FAILED";
      if (code === "ACCOUNT_NOT_FOUND") return error(404, "account_not_found", "account not found");
      return error(502, "probe_failed", `model permission probe failed: ${code}`);
    }
  }
  // Per-account model usage stats
  if (url.pathname.startsWith("/api/accounts/") && url.pathname.endsWith("/models") && request.method === "GET") {
    const parts = url.pathname.split("/");
    const accountId = parts[parts.length - 2];
    if (!accountId) return error(400, "invalid_request", "account id is required");
    const usage = await state.getAccountModelStats(accountId);
    const permissions = await state.getAccountModelPermissions(accountId);
    const catalog = modelCatalog();
    return json({ catalog, usage, permissions });
  }
  return error(404, "not_found", "account endpoint not found");
}

async function oauthRoute(request: Request, env: Env, url: URL): Promise<Response> {
  const access = await admin(request, env);
  if (!access.ok) return access.response;
  const state = tenant(env);
  if (url.pathname === "/api/auth/start" && request.method === "GET") {
    const pending = await state.createOAuthState();
    return json({ state: pending.state, url: authorizationURL(env, pending.state, pending.challenge), mode: "paste_callback" });
  }
  if (url.pathname === "/api/auth/callback" && request.method === "GET") {
    let code = url.searchParams.get("code") ?? "";
    let oauthState = url.searchParams.get("state") ?? "";
    const pasted = url.searchParams.get("url");
    if (pasted) {
      try {
        const callback = new URL(pasted);
        code ||= callback.searchParams.get("code") ?? "";
        oauthState ||= callback.searchParams.get("state") ?? "";
      } catch {
        return error(400, "invalid_callback_url", "invalid callback URL");
      }
    }
    if (!code || !oauthState) return error(400, "missing_oauth_fields", "OAuth code and state are required");
    try {
      const verifier = await state.consumeOAuthState(oauthState);
      const account = await state.upsertAccount(await exchangeCode(env, code, verifier));
      await state.activateAccount(account.id);
      return json({ status: "authenticated", account });
    } catch (cause) {
      const codeValue = cause instanceof Error ? cause.message : "OAUTH_FAILED";
      if (codeValue === "ACCOUNT_LIMIT_REACHED") return error(409, "account_limit_reached", `this Cloudflare deployment allows up to ${Number(env.MAX_ACCOUNTS) || 1} accounts`);
      return error(400, "oauth_failed", "Microsoft authorization could not be completed");
    }
  }
  return error(404, "not_found", "OAuth endpoint not found");
}

async function migrationRoute(request: Request, env: Env): Promise<Response> {
  try {
    const verified = await verifyAccountMigration(request, env);
    const result = await tenant(env).importAccountMigration(
      verified.input.migrationId,
      verified.bodyHash,
      verified.nonceHash,
      verified.input.activeSequence,
      verified.input.accounts,
    );
    return json({
      status: result.replayed ? "already_imported" : "imported",
      migrationId: result.migrationId,
      importedCount: result.importedCount,
      activeSequence: result.activeSequence,
      replayed: result.replayed,
    }, result.replayed ? 200 : 201);
  } catch (cause) {
    if (cause instanceof MigrationRequestError) return error(cause.status, cause.code, cause.message);
    const code = cause instanceof Error ? cause.message : "";
    if (code === "MIGRATION_REPLAY") return error(409, "migration_replay", "migration nonce has already been consumed");
    if (code === "MIGRATION_ID_CONFLICT") return error(409, "migration_id_conflict", "migration id was already used for different content");
    if (code === "DUPLICATE_MIGRATION_ACCOUNT") return error(409, "duplicate_migration_account", "migration contains conflicting account identities");
    if (code === "ACCOUNT_LIMIT_REACHED") return error(409, "account_limit_reached", "migration exceeds this candidate's account limit");
    // Keep candidate diagnostics actionable without ever echoing token/body data.
    // The stable prefix makes the failure visible to the migration client while
    // avoiding a generic upstream 500 that cannot be investigated remotely.
    if (code) return error(500, "migration_internal_error", code.slice(0, 120));
    throw cause;
  }
}

async function openAI(
  request: Request,
  env: Env,
  url: URL,
  metrics: RequestMetricTracker,
): Promise<Response> {
  const raw = request.headers.get("X-API-Key")?.trim()
    || request.headers.get("Authorization")?.replace(/^Bearer\s+/iu, "").trim()
    || "";
  const keyInfo = await tenant(env).authenticateAPIKey(raw);
  if (!keyInfo) {
    if (url.pathname === "/v1/messages") return anthropicErrorResponse(401, "authentication_error", "valid API key required");
    return error(401, "auth_error", "valid API key required");
  }
  if (keyInfo.paused) {
    if (url.pathname === "/v1/messages") {
      return anthropicErrorResponse(403, "permission_error", "this API key is paused by the administrator", "api_key_paused");
    }
    return error(403, "api_key_paused", "this API key is paused by the administrator");
  }
  // Per-key rate limiting. Model discovery is a read-only probe and does not
  // consume the inference rate budget.
  const catalogRead = url.pathname === "/v1/models" && request.method === "GET";
  if (!catalogRead && keyInfo.rateLimitRpm > 0) {
    const limit = await tenant(env).checkRateLimitDetailed(keyInfo.id, keyInfo.rateLimitRpm);
    if (!limit.allowed) {
      const retryAfter = String(limit.retryAfterSeconds);
      if (url.pathname === "/v1/messages") {
        return anthropicErrorResponse(
          429, "rate_limit_error", "per-key rate limit exceeded; retry later", "rate_limit_error",
          { "Retry-After": retryAfter },
        );
      }
      return error(429, "rate_limit_error", "per-key rate limit exceeded; retry later", { "Retry-After": retryAfter });
    }
  }
  // Pass key-bound personality to downstream via request property (lower priority than header)
  if (keyInfo.personalitySlug) {
    (request as unknown as { __personality?: string }).__personality = keyInfo.personalitySlug;
    (request as unknown as { __apiKeyId?: string }).__apiKeyId = keyInfo.id;
  } else {
    (request as unknown as { __apiKeyId?: string }).__apiKeyId = keyInfo.id;
  }
  if (url.pathname === "/v1/models" && request.method === "GET") {
    if (url.searchParams.has("client_version")) {
      return json(codexModelCatalog(url.searchParams.get("client_version") ?? ""));
    }
    return json({ object: "list", data: modelCatalog() });
  }
  if (url.pathname === "/v1/models") return error(405, "method_not_allowed", "GET is required for /v1/models");
  if (url.pathname === "/v1/messages") return anthropicRequest(request, env, openAIRequest, metrics);
  return openAIRequest(request, env, url, metrics);
}

function secure(response: Response, api: boolean): Response {
  const headers = new Headers(response.headers);
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()");
  if (api) headers.set("Cache-Control", "no-store");
  else headers.set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'; form-action 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'");
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

export default {
  async fetch(request: Request, env: Env, ctx: Pick<ExecutionContext, "waitUntil">): Promise<Response> {
    const url = new URL(request.url);
    const requestId = crypto.randomUUID();
    const startedAt = Date.now();
    // Model discovery is a read-only compatibility probe that Codex,
    // OpenCode and Hermes commonly repeat during startup/reconnect.  It does
    // not represent an inference request, so do not fan each successful
    // catalog read into TenantState metrics.  Authentication failures and
    // method errors still use the normal diagnostic path below.
    const catalogRead = url.pathname === "/v1/models" && request.method === "GET";
    const metrics = url.pathname.startsWith("/v1/") && !catalogRead ? new RequestMetricTracker({
      requestId,
      startedAt,
      sink: {
        recordRequest: async (input: RequestMetricInput): Promise<void> => {
          const state = tenant(env);
          // Successful terminal metrics are already persisted in TenantState;
          // emitting a console event for every one would consume the Workers
          // Logs free quota twice (invocation + application log). Keep the
          // searchable stream for errors/cancellations only. TenantState keeps
          // exact aggregate counters and a bounded, sampled detail trail.
          if (input.semanticStatus !== "complete" || input.status >= 400) {
            console.warn(JSON.stringify({
              event: "request_terminal",
              request_id: requestId,
              method: request.method,
              path: url.pathname,
              status: input.status,
              semantic_status: input.semanticStatus,
              error_code: input.code ?? "",
              duration_ms: input.durationMs ?? 0,
            }));
          }
          if (shouldRetainRequestObservation(requestId, input)) {
            // Error, cancellation, slow and sampled-success detail remains
            // idempotent and is written sequentially in one TenantState RPC.
            await state.recordRequestWithDiagnostic(input, {
              requestId,
              method: request.method,
              // Only pathname is retained. URL query and fragments never enter
              // terminal metrics or diagnostics.
              path: url.pathname,
              status: input.status,
              durationMs: input.durationMs ?? 0,
              code: `terminal_${input.semanticStatus ?? (input.status >= 400 ? "error" : "complete")}${input.code ? `_${input.code}` : ""}`,
            });
          } else {
            // Ordinary successes update exact global/account aggregates only;
            // do not create metric+diagnostic ring rows for every request.
            await state.recordRequestAggregate(input);
          }
        },
      },
      waitUntil: (promise) => ctx.waitUntil(promise),
      onRecordError: () => console.error(JSON.stringify({ event: "terminal_metric_write_failed" })),
    }) : undefined;
    const finish = (response: Response, api: boolean): Response => {
      const headers = new Headers(response.headers);
      headers.set("X-Request-Id", requestId);
      if (env.CF_VERSION_METADATA?.id) headers.set("X-M365-Worker-Version", env.CF_VERSION_METADATA.id);
      let identified = new Response(response.body, { status: response.status, statusText: response.statusText, headers });
      // Read-only probes and successful management reads do not need an
      // application log line; errors are still logged and retained below.
      if (!metrics && response.status >= 400) {
        console.warn(JSON.stringify({ event: "request", request_id: requestId, method: request.method, path: url.pathname, status: response.status }));
      }
      if (metrics) {
        metrics.setFailureCode(identified.headers.get("X-M365-Error-Code"));
        identified = identified.headers.get("Content-Type")?.toLowerCase().startsWith("text/event-stream")
          ? trackStreamingResponse(identified, metrics)
          : trackBufferedResponse(identified, metrics);
      } else if (api && !(catalogRead && response.ok)
        && !(url.pathname === "/api/health" && request.method === "GET" && response.ok)) {
        // Control-plane routes are fully buffered at this point. Long-running
        // /v1 streams use RequestMetricTracker above and are recorded only at
        // their real complete/error/cancel terminal event.
        const diagnostic = {
          requestId,
          method: request.method,
          path: url.pathname,
          status: response.status,
          durationMs: Date.now() - startedAt,
          code: response.headers.get("X-M365-Error-Code") ?? "",
        };
        const retainDiagnostic = shouldRetainRequestObservation(requestId, {
          status: diagnostic.status,
          semanticStatus: response.ok ? "complete" : "error",
          durationMs: diagnostic.durationMs,
        });
        if (retainDiagnostic) ctx.waitUntil(tenant(env).recordDiagnostic(diagnostic).catch(() => {
          // A diagnostic write must never fail the user request. Keep this
          // fallback constant so storage exceptions cannot disclose secrets.
          console.error(JSON.stringify({ event: "diagnostic_write_failed" }));
        }));
      }
      return secure(identified, api);
    };
    try {
      let response: Response;
      if (url.pathname === "/api/health") response = request.method === "GET"
        ? json({
            status: "ok",
             platform: "cloudflare-native",
             version: env.CF_VERSION_METADATA?.id ?? "local",
             metadataStorage: "durable-object-sqlite",
            credentialStorage: CREDENTIAL_STORAGE_DESCRIPTION,
          })
        : error(405, "method_not_allowed", "GET is required for /api/health");
      else if (url.pathname === ACCOUNT_MIGRATION_PATH) response = await migrationRoute(request, env);
      else if (url.pathname.startsWith("/api/admin/")) response = await adminRoute(request, env, url);
      else if (url.pathname.startsWith("/api/accounts")) response = await accountRoute(request, env, url);
      else if (url.pathname.startsWith("/api/auth/")) response = await oauthRoute(request, env, url);
      else if (url.pathname.startsWith("/api/")) response = error(404, "not_found", "API endpoint not found");
      else if (url.pathname.startsWith("/v1/")) response = await openAI(request, env, url, metrics!);
      else if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html" || url.pathname === "/login" || url.pathname === "/login.html")) response = await managementPage(request, env, url);
      else response = await env.ASSETS.fetch(request);
      return finish(response, url.pathname.startsWith("/api/") || url.pathname.startsWith("/v1/"));
    } catch (cause) {
      if (cause instanceof Error && cause.message === "REQUEST_TOO_LARGE") {
        return finish(error(413, "request_too_large", "request body exceeds the 1 MiB management API limit"), true);
      }
      if (cause instanceof SyntaxError || (cause instanceof Error && cause.message === "INVALID_JSON")) {
        return finish(error(400, "invalid_json", "request body is not valid JSON"), true);
      }
      // Never log arbitrary exception messages here. Fetch, crypto and OAuth
      // errors may embed URLs, authorization codes or credential material.
      console.error(JSON.stringify({
        event: "request_failed",
        request_id: requestId,
        path: url.pathname,
        error_class: cause instanceof Error ? cause.name : "UnknownError",
      }));
      return finish(error(500, "internal_error", "Cloudflare-native gateway request failed"), true);
    }
  },
} satisfies ExportedHandler<Env>;
