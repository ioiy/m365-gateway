import { DurableObject } from "cloudflare:workers";
import { classifyAccountFailure, isModelLicenseRefusal } from "./account-routing";
import { decryptJSON, encryptJSON, passwordRecord, randomToken, sha256, verifyPassword } from "./crypto";
import { refreshToken } from "./oauth";
import { chatHub } from "./chathub";
import { modelCatalog, modelTone, updateModelRegistry, type ModelSpec } from "./models";
import type { MigratedAccountInput } from "./migration";
import builtinPersonalities from "./builtin-personalities.json";
import type {
  AccountEgress,
  DiagnosticInput,
  DiagnosticRecord,
  Env,
  GatewayStats,
  OAuthTokenSet,
  PublicAccount,
  RequestMetricInput,
  RequestMetricRecord,
  RequestSemanticStatus,
} from "./types";

interface AccountRow {
  [key: string]: SqlStorageValue;
  id: string;
  email: string;
  display_name: string;
  expires_at: number;
  updated_at: number;
  token_cipher: string;
  credential_revision: number;
  credential_kv_key: string;
  sequence_no: number;
  egress_type: string;
  health_state: string;
  cooldown_until: number;
  failure_kind: string;
  request_count: number;
  error_count: number;
  token_in: number;
  token_out: number;
  last_request_at: number;
}

interface CredentialMirrorRow {
  [key: string]: SqlStorageValue;
  account_id: string;
  kv_key: string;
  revision: number;
  token_cipher: string;
  attempt_count: number;
  next_attempt_at: number;
}

interface CredentialDeletionRow {
  [key: string]: SqlStorageValue;
  account_id: string;
  kv_key: string;
  attempt_count: number;
  next_attempt_at: number;
}

interface GatewayStatsRow {
  [key: string]: SqlStorageValue;
  request_count: number;
  error_count: number;
  token_in: number;
  token_out: number;
  last_request_at: number;
}

interface DiagnosticRow {
  [key: string]: SqlStorageValue;
  request_id: string;
  at: number;
  level: string;
  method: string;
  path: string;
  status: number;
  duration_ms: number;
  code: string;
}

interface RequestMetricRow {
  [key: string]: SqlStorageValue;
  recorded_at: number;
  account_ref: string;
  http_status: number;
  semantic_status: string;
  duration_ms: number;
  token_in: number;
  token_out: number;
}

interface APIKeyRow {
  [key: string]: SqlStorageValue;
  id: string;
  name: string;
  prefix: string;
  created_at: number;
  last_used_at: number;
  expires_at: number;
  revoked: number;
  paused: number;
  paused_at: number;
  pause_reason: string;
  note: string;
  last_error_at: number;
  last_error_code: string;
}

export interface APIKeyListRow extends APIKeyRow {
  personality_slug: string;
  rate_limit_rpm: number;
  today_requests: number;
  today_token_in: number;
  today_token_out: number;
  today_errors: number;
  week_requests: number;
  week_token_in: number;
  week_token_out: number;
  week_errors: number;
  prev_week_requests: number;
  prev_month_requests: number;
  anomaly: string;
}

export interface APIKeyPatch {
  name?: string;
  note?: string;
  days?: number;
  personalitySlug?: string;
  rateLimitRpm?: number;
  paused?: boolean;
  pauseReason?: string;
}

export const MAX_API_KEY_NAME_CHARACTERS = 100;
export const MAX_API_KEY_VALIDITY_DAYS = 3_650;
export const MAX_API_KEY_NOTE_CHARACTERS = 500;
const API_KEY_LAST_USED_WRITE_INTERVAL_MS = 60_000;
// Usage statistics are bucketed by Asia/Shanghai calendar days (UTC+8, no DST)
// so the admin dashboard matches the operator's local day instead of UTC.
const SHANGHAI_OFFSET_MS = 8 * 3_600_000;
export function shanghaiDateStr(timestampMs: number): string {
  return new Date(timestampMs + SHANGHAI_OFFSET_MS).toISOString().slice(0, 10);
}
function shanghaiDayStartMs(timestampMs: number): number {
  return Date.parse(`${shanghaiDateStr(timestampMs)}T00:00:00.000Z`) - SHANGHAI_OFFSET_MS;
}

export interface UpstreamLease {
  ok: boolean;
  leaseId: string;
  retryAfterMs: number;
  /** Expected routing fences are data, not Durable Object RPC exceptions. */
  code?: "ACCOUNT_NOT_ACTIVE" | "ACCOUNT_MISSING";
}

export type AccountFailureKind = "rate_limit" | "transient" | "auth" | "permanent" | "model_permission";

export type ModelPermissionState = "granted" | "denied" | "unknown";

export interface AccountSelection {
  accountId: string;
  sequence: number;
  egress: AccountEgress;
  licenseType: string;
  /** Persisted routing generation. Useful to reject stale failure reports. */
  routeEpoch: number;
  token: OAuthTokenSet;
}

interface ActiveAccountRoute {
  accountId: string;
  epoch: number;
}

export interface AccountMigrationResult {
  migrationId: string;
  importedCount: number;
  activeSequence: number;
  replayed: boolean;
}

/** Expected administrator input failures are returned as data across the
 * Durable Object RPC boundary.  Throwing these ordinary validation outcomes
 * makes the Workers test/runtime report an uncaught RPC rejection even when
 * the HTTP adapter catches it, which looks like a red runtime failure to
 * operators.  Unexpected storage/crypto failures still throw normally. */
export type ChangePasswordResult =
  | { ok: true }
  | { ok: false; error: "ADMIN_SESSION_REQUIRED" | "PASSWORD_TOO_SHORT" | "INVALID_ADMIN_PASSWORD" };

export interface AccountAvailability {
  available: boolean;
  retryAfterMs: number;
  isolated: boolean;
}

export interface AccountPoolStatus {
  total: number;
  available: number;
  cooling: number;
  isolated: number;
  retryAfterMs: number;
}

const UPSTREAM_LEASE_MS = 11 * 60_000;
const UPSTREAM_MIN_INTERVAL_MS = 1_000;
// The Worker polls an occupied gate at least every five seconds. Keep enough
// slack for transient RPC latency, but expire an abandoned FIFO head well
// before the Worker's independent two-minute account-queue deadline.
const UPSTREAM_WAITER_TTL_MS = 15_000;
const MAX_DIAGNOSTIC_RECORDS = 500;
const MAX_RECORDED_REQUEST_IDS = 4_096;
// Pruning the bounded audit rings on every request makes SQLite walk the
// entire ring for every terminal turn.  Batch the same exact pruning query;
// after a restart the ring may temporarily exceed its public bound by fewer
// than these values, but list methods still cap what is exposed.
const METRIC_PRUNE_INTERVAL = 64;
const DIAGNOSTIC_PRUNE_INTERVAL = 32;
const MAX_METRIC_TOKENS = 1_000_000_000;
const MAX_DIAGNOSTIC_DURATION_MS = 60 * 60_000;
const CREDENTIAL_MIRROR_BATCH_SIZE = 32;
const CREDENTIAL_MIRROR_RETRY_MIN_MS = 1_000;
const CREDENTIAL_MIRROR_RETRY_MAX_MS = 10 * 60_000;
/** Refresh early enough that normal request latency never depends on an already-expired access token. */
export const ACTIVE_TOKEN_REFRESH_ADVANCE_MS = 8 * 60_000;
const TOKEN_REFRESH_RETRY_MIN_MS = 30_000;
const TOKEN_REFRESH_RETRY_MAX_MS = 10 * 60_000;

function boundedInteger(value: unknown, maximum: number): number {
  if (typeof value !== "number" || !Number.isFinite(value)) return 0;
  return Math.max(0, Math.min(maximum, Math.trunc(value)));
}

function safeSemanticStatus(value: unknown, httpStatus: number): RequestSemanticStatus {
  if (value === "complete" || value === "error" || value === "cancel") return value;
  return httpStatus >= 400 ? "error" : "complete";
}

function safeDiagnosticMethod(value: string): string {
  const method = value.trim().toUpperCase();
  return /^(?:GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)$/u.test(method) ? method : "OTHER";
}

function safeDiagnosticPath(value: string): string {
  const pathname = value.split(/[?#]/u, 1)[0].slice(0, 160);
  if (!pathname.startsWith("/") || !/^\/[A-Za-z0-9_./:{}-]*$/u.test(pathname)) return "/redacted";
  return pathname || "/";
}

function safeDiagnosticIdentifier(value: string, maximum: number, fallback = "redacted"): string {
  const identifier = value.trim().slice(0, maximum);
  return identifier && /^[A-Za-z0-9_.:-]+$/u.test(identifier) ? identifier : fallback;
}

export class TenantState extends DurableObject<Env> {
  private metricWritesSincePrune = 0;
  private diagnosticWritesSincePrune = 0;
  private readonly refreshInFlight = new Map<string, Promise<OAuthTokenSet>>();
  private readonly credentialMirrorInFlight = new Map<string, Promise<void>>();
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => this.migrate());
  }

  private async migrate(): Promise<void> {
    // Secondary indexes are deliberately not created during activation.
    // Building a missing index writes one entry per existing row and can
    // exceed the Durable Objects Free per-invocation write allowance,
    // preventing every RPC from starting. Existing indexes remain intact.
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS admin_sessions (
        token_hash TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS login_failures (
        address TEXT PRIMARY KEY,
        failures INTEGER NOT NULL,
        blocked_until INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS oauth_states (
        state_hash TEXT PRIMARY KEY,
        verifier_cipher TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS accounts (
        id TEXT PRIMARY KEY,
        email TEXT NOT NULL,
        display_name TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        token_cipher TEXT NOT NULL,
        credential_revision INTEGER NOT NULL DEFAULT 0,
        credential_kv_key TEXT NOT NULL DEFAULT '',
        sequence_no INTEGER NOT NULL DEFAULT 0,
        egress_type TEXT NOT NULL DEFAULT 'direct'
      );
      CREATE TABLE IF NOT EXISTS credential_mirror_queue (
        account_id TEXT PRIMARY KEY,
        kv_key TEXT NOT NULL,
        revision INTEGER NOT NULL,
        attempt_count INTEGER NOT NULL DEFAULT 0,
        next_attempt_at INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS credential_mirror_deletions (
        account_id TEXT PRIMARY KEY,
        kv_key TEXT NOT NULL,
        attempt_count INTEGER NOT NULL DEFAULT 0,
        next_attempt_at INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS account_migration_nonces (
        nonce_hash TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS account_migration_receipts (
        migration_id TEXT PRIMARY KEY,
        body_hash TEXT NOT NULL,
        imported_count INTEGER NOT NULL,
        active_sequence INTEGER NOT NULL,
        completed_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS api_keys (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        prefix TEXT NOT NULL,
        key_hash TEXT NOT NULL UNIQUE,
        created_at INTEGER NOT NULL,
        last_used_at INTEGER NOT NULL DEFAULT 0,
        expires_at INTEGER NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS personalities (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        slug TEXT NOT NULL UNIQUE,
        system_prompt TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS api_key_usage (
        key_id TEXT NOT NULL,
        date_str TEXT NOT NULL,
        request_count INTEGER NOT NULL DEFAULT 0,
        token_in INTEGER NOT NULL DEFAULT 0,
        token_out INTEGER NOT NULL DEFAULT 0,
        error_count INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (key_id, date_str)
      );
      CREATE TABLE IF NOT EXISTS api_key_rate_windows (
        key_id TEXT NOT NULL,
        window_start INTEGER NOT NULL,
        count INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (key_id, window_start)
      );
      CREATE TABLE IF NOT EXISTS api_key_audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        key_id TEXT NOT NULL,
        key_name TEXT NOT NULL DEFAULT '',
        action TEXT NOT NULL,
        detail TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS api_key_audit_time ON api_key_audit(created_at DESC);
      CREATE TABLE IF NOT EXISTS request_dedup (
        fingerprint TEXT PRIMARY KEY,
        key_id TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS upstream_gates (
        account_id TEXT PRIMARY KEY,
        lease_id TEXT NOT NULL,
        lease_until INTEGER NOT NULL,
        next_allowed_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS upstream_gate_waiters (
        sequence INTEGER PRIMARY KEY AUTOINCREMENT,
        account_id TEXT NOT NULL,
        waiter_id TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        UNIQUE(account_id,waiter_id)
      );
      CREATE TABLE IF NOT EXISTS account_quota (
        account_id TEXT PRIMARY KEY,
        remaining REAL NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS account_model_permissions (
        account_id TEXT NOT NULL,
        model_id TEXT NOT NULL,
        has_permission INTEGER NOT NULL,
        error_message TEXT NOT NULL DEFAULT '',
        checked_at INTEGER NOT NULL,
        PRIMARY KEY (account_id, model_id)
      );
      CREATE TABLE IF NOT EXISTS model_registry (
        id TEXT PRIMARY KEY,
        owner TEXT NOT NULL,
        context_window INTEGER NOT NULL,
        max_output_tokens INTEGER NOT NULL,
        reasoning INTEGER NOT NULL DEFAULT 1,
        availability TEXT NOT NULL DEFAULT 'standard',
        tone TEXT NOT NULL DEFAULT '',
        is_builtin INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS account_health (
        account_id TEXT PRIMARY KEY,
        state TEXT NOT NULL DEFAULT 'healthy',
        failure_kind TEXT NOT NULL DEFAULT '',
        failure_count INTEGER NOT NULL DEFAULT 0,
        cooldown_until INTEGER NOT NULL DEFAULT 0,
        last_failure_at INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS request_totals (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        request_count INTEGER NOT NULL DEFAULT 0 CHECK(request_count>=0),
        error_count INTEGER NOT NULL DEFAULT 0 CHECK(error_count>=0),
        token_in INTEGER NOT NULL DEFAULT 0 CHECK(token_in>=0),
        token_out INTEGER NOT NULL DEFAULT 0 CHECK(token_out>=0),
        last_request_at INTEGER NOT NULL DEFAULT 0 CHECK(last_request_at>=0)
      );
      CREATE TABLE IF NOT EXISTS account_request_stats (
        account_id TEXT PRIMARY KEY,
        request_count INTEGER NOT NULL DEFAULT 0 CHECK(request_count>=0),
        error_count INTEGER NOT NULL DEFAULT 0 CHECK(error_count>=0),
        token_in INTEGER NOT NULL DEFAULT 0 CHECK(token_in>=0),
        token_out INTEGER NOT NULL DEFAULT 0 CHECK(token_out>=0),
        last_request_at INTEGER NOT NULL DEFAULT 0 CHECK(last_request_at>=0)
      );
      CREATE TABLE IF NOT EXISTS recorded_request_metrics (
        request_hash TEXT PRIMARY KEY,
        recorded_at INTEGER NOT NULL,
        account_ref TEXT NOT NULL DEFAULT '',
        http_status INTEGER NOT NULL DEFAULT 0,
        semantic_status TEXT NOT NULL DEFAULT 'complete',
        duration_ms INTEGER NOT NULL DEFAULT 0,
        token_in INTEGER NOT NULL DEFAULT 0,
        token_out INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS diagnostic_events (
        sequence INTEGER PRIMARY KEY AUTOINCREMENT,
        request_id TEXT NOT NULL,
        at INTEGER NOT NULL,
        level TEXT NOT NULL,
        method TEXT NOT NULL,
        path TEXT NOT NULL,
        status INTEGER NOT NULL,
        duration_ms INTEGER NOT NULL,
        code TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS conversation_log (
        id TEXT PRIMARY KEY,
        key_id TEXT NOT NULL,
        model TEXT NOT NULL DEFAULT '',
        endpoint TEXT NOT NULL DEFAULT '',
        status INTEGER NOT NULL DEFAULT 0,
        request_summary TEXT NOT NULL DEFAULT '',
        response_summary TEXT NOT NULL DEFAULT '',
        token_in INTEGER NOT NULL DEFAULT 0,
        token_out INTEGER NOT NULL DEFAULT 0,
        duration_ms INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        error_code TEXT NOT NULL DEFAULT '',
        request_messages TEXT NOT NULL DEFAULT '',
        response_messages TEXT NOT NULL DEFAULT ''
      );
      CREATE INDEX IF NOT EXISTS conversation_log_key_time ON conversation_log(key_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS conversation_log_created_at ON conversation_log(created_at DESC);
    `);
    // The prune counters are intentionally kept in memory so terminal writes
    // do not perform an extra metadata write.  Rehydrate their phase once at
    // startup from the bounded rings, otherwise every DO eviction would reset
    // the phase and could postpone pruning indefinitely during steady traffic.
    this.metricWritesSincePrune = this.ctx.storage.sql.exec<{ count: number }>(
      "SELECT COUNT(*) AS count FROM recorded_request_metrics",
    ).one().count % METRIC_PRUNE_INTERVAL;
    this.diagnosticWritesSincePrune = this.ctx.storage.sql.exec<{ count: number }>(
      "SELECT COUNT(*) AS count FROM diagnostic_events",
    ).one().count % DIAGNOSTIC_PRUNE_INTERVAL;
    this.ctx.storage.sql.exec("INSERT OR IGNORE INTO request_totals(singleton) VALUES(1)");
    const accountColumns = new Set(this.ctx.storage.sql.exec<{ name: string }>("PRAGMA table_info(accounts)").toArray().map((column) => column.name));
    if (!accountColumns.has("sequence_no")) this.ctx.storage.sql.exec("ALTER TABLE accounts ADD COLUMN sequence_no INTEGER NOT NULL DEFAULT 0");
    if (!accountColumns.has("credential_revision")) this.ctx.storage.sql.exec("ALTER TABLE accounts ADD COLUMN credential_revision INTEGER NOT NULL DEFAULT 0");
    if (!accountColumns.has("credential_kv_key")) this.ctx.storage.sql.exec("ALTER TABLE accounts ADD COLUMN credential_kv_key TEXT NOT NULL DEFAULT ''");
    if (!accountColumns.has("egress_type")) this.ctx.storage.sql.exec("ALTER TABLE accounts ADD COLUMN egress_type TEXT NOT NULL DEFAULT 'direct'");
    const metricColumns = new Set(this.ctx.storage.sql.exec<{ name: string }>("PRAGMA table_info(recorded_request_metrics)").toArray().map((column) => column.name));
    if (!metricColumns.has("account_ref")) this.ctx.storage.sql.exec("ALTER TABLE recorded_request_metrics ADD COLUMN account_ref TEXT NOT NULL DEFAULT ''");
    if (!metricColumns.has("http_status")) this.ctx.storage.sql.exec("ALTER TABLE recorded_request_metrics ADD COLUMN http_status INTEGER NOT NULL DEFAULT 0");
    if (!metricColumns.has("semantic_status")) this.ctx.storage.sql.exec("ALTER TABLE recorded_request_metrics ADD COLUMN semantic_status TEXT NOT NULL DEFAULT 'complete'");
    if (!metricColumns.has("duration_ms")) this.ctx.storage.sql.exec("ALTER TABLE recorded_request_metrics ADD COLUMN duration_ms INTEGER NOT NULL DEFAULT 0");
    if (!metricColumns.has("token_in")) this.ctx.storage.sql.exec("ALTER TABLE recorded_request_metrics ADD COLUMN token_in INTEGER NOT NULL DEFAULT 0");
    if (!metricColumns.has("token_out")) this.ctx.storage.sql.exec("ALTER TABLE recorded_request_metrics ADD COLUMN token_out INTEGER NOT NULL DEFAULT 0");
    const apiKeyColumns = new Set(this.ctx.storage.sql.exec<{ name: string }>("PRAGMA table_info(api_keys)").toArray().map((column) => column.name));
    if (!apiKeyColumns.has("last_used_at")) this.ctx.storage.sql.exec("ALTER TABLE api_keys ADD COLUMN last_used_at INTEGER NOT NULL DEFAULT 0");
    if (!apiKeyColumns.has("personality_slug")) this.ctx.storage.sql.exec("ALTER TABLE api_keys ADD COLUMN personality_slug TEXT NOT NULL DEFAULT ''");
    if (!apiKeyColumns.has("rate_limit_rpm")) this.ctx.storage.sql.exec("ALTER TABLE api_keys ADD COLUMN rate_limit_rpm INTEGER NOT NULL DEFAULT 0");
    if (!apiKeyColumns.has("paused")) this.ctx.storage.sql.exec("ALTER TABLE api_keys ADD COLUMN paused INTEGER NOT NULL DEFAULT 0");
    if (!apiKeyColumns.has("paused_at")) this.ctx.storage.sql.exec("ALTER TABLE api_keys ADD COLUMN paused_at INTEGER NOT NULL DEFAULT 0");
    if (!apiKeyColumns.has("pause_reason")) this.ctx.storage.sql.exec("ALTER TABLE api_keys ADD COLUMN pause_reason TEXT NOT NULL DEFAULT ''");
    if (!apiKeyColumns.has("note")) this.ctx.storage.sql.exec("ALTER TABLE api_keys ADD COLUMN note TEXT NOT NULL DEFAULT ''");
    if (!apiKeyColumns.has("last_error_at")) this.ctx.storage.sql.exec("ALTER TABLE api_keys ADD COLUMN last_error_at INTEGER NOT NULL DEFAULT 0");
    if (!apiKeyColumns.has("last_error_code")) this.ctx.storage.sql.exec("ALTER TABLE api_keys ADD COLUMN last_error_code TEXT NOT NULL DEFAULT ''");
    // conversation_log migrations
    const convLogColumns = new Set(this.ctx.storage.sql.exec<{ name: string }>("PRAGMA table_info(conversation_log)").toArray().map((column) => column.name));
    if (!convLogColumns.has("request_messages")) this.ctx.storage.sql.exec("ALTER TABLE conversation_log ADD COLUMN request_messages TEXT NOT NULL DEFAULT ''");
    if (!convLogColumns.has("response_messages")) this.ctx.storage.sql.exec("ALTER TABLE conversation_log ADD COLUMN response_messages TEXT NOT NULL DEFAULT ''");
    if (!convLogColumns.has("account_id")) this.ctx.storage.sql.exec("ALTER TABLE conversation_log ADD COLUMN account_id TEXT NOT NULL DEFAULT ''");
    // Index only after the column migration above: on a fresh database the
    // CREATE TABLE has no account_id yet, so indexing earlier broke migrate().
    this.ctx.storage.sql.exec("CREATE INDEX IF NOT EXISTS conversation_log_account ON conversation_log(account_id)");
    const personalityColumns = new Set(this.ctx.storage.sql.exec<{ name: string }>("PRAGMA table_info(personalities)").toArray().map((column) => column.name));
    if (!personalityColumns.has("mode")) {
      this.ctx.storage.sql.exec("ALTER TABLE personalities ADD COLUMN mode TEXT NOT NULL DEFAULT 'append'");
    }
    const permissionColumns = new Set(this.ctx.storage.sql.exec<{ name: string }>("PRAGMA table_info(account_model_permissions)").toArray().map((column) => column.name));
    if (!permissionColumns.has("state")) {
      this.ctx.storage.sql.exec("ALTER TABLE account_model_permissions ADD COLUMN state TEXT NOT NULL DEFAULT ''");
      this.ctx.storage.sql.exec("UPDATE account_model_permissions SET state=CASE WHEN has_permission=1 THEN 'granted' ELSE 'denied' END WHERE state=''");
    }
    await this.ensureDeploymentAPIKey();
    let nextSequence = Number.parseInt(this.meta("account_sequence_counter") ?? "0", 10) || 0;
    const maxSequence = this.ctx.storage.sql.exec<{ value: number }>("SELECT COALESCE(MAX(sequence_no),0) AS value FROM accounts").one().value;
    nextSequence = Math.max(nextSequence, maxSequence);
    for (const row of this.ctx.storage.sql.exec<{ id: string }>("SELECT id FROM accounts WHERE sequence_no=0 ORDER BY rowid,id").toArray()) {
      nextSequence += 1;
      this.ctx.storage.sql.exec("UPDATE accounts SET sequence_no=? WHERE id=?", nextSequence, row.id);
    }
    this.setMeta("account_sequence_counter", String(nextSequence));
    this.ensureActiveAccountRoute();
    const pendingMirrors = this.ctx.storage.sql.exec<{ count: number }>(
      "SELECT (SELECT COUNT(*) FROM credential_mirror_queue)+(SELECT COUNT(*) FROM credential_mirror_deletions) AS count",
    ).one().count;
    if (pendingMirrors > 0) await this.armCredentialMirrorRetry();
    await this.scheduleNextAlarm();
    // Seed model registry from hardcoded list on first run
    // Always sync builtin models with the current code so new deployments
    // automatically update the registry. Custom (non-builtin) models are preserved.
    {
      const builtinModels: ModelSpec[] = [
        { id: "gpt-5.5", owner: "microsoft-365", contextWindow: 224_000, maxOutputTokens: 128_000, reasoning: true },
        { id: "gpt-5.5-reasoning", owner: "microsoft-365", contextWindow: 224_000, maxOutputTokens: 128_000, reasoning: true },
        { id: "gpt-5.6-sol", owner: "microsoft-365", contextWindow: 224_000, maxOutputTokens: 128_000, reasoning: true },
        { id: "gpt-5.6-reasoning", owner: "microsoft-365", contextWindow: 224_000, maxOutputTokens: 128_000, reasoning: true },
        { id: "gpt-6-sol", owner: "microsoft-365", contextWindow: 224_000, maxOutputTokens: 128_000, reasoning: true, availability: "tenant_dependent" },
        { id: "gpt-6.1-sol", owner: "microsoft-365", contextWindow: 224_000, maxOutputTokens: 128_000, reasoning: true, availability: "tenant_dependent" },
        { id: "gpt-6-astra", owner: "microsoft-365", contextWindow: 224_000, maxOutputTokens: 128_000, reasoning: true, availability: "tenant_dependent" },
        { id: "claude-sonnet", owner: "anthropic-via-microsoft-365", contextWindow: 200_000, maxOutputTokens: 64_000, reasoning: true },
        { id: "claude-sonnet-reasoning", owner: "anthropic-via-microsoft-365", contextWindow: 200_000, maxOutputTokens: 64_000, reasoning: true },
        { id: "claude-sonnet-5", owner: "anthropic-via-microsoft-365", contextWindow: 200_000, maxOutputTokens: 64_000, reasoning: true, availability: "tenant_dependent" },
        { id: "claude-opus-5.5", owner: "anthropic-via-microsoft-365", contextWindow: 200_000, maxOutputTokens: 64_000, reasoning: true, availability: "tenant_dependent" },
        { id: "claude-fable-5.1", owner: "anthropic-via-microsoft-365", contextWindow: 200_000, maxOutputTokens: 64_000, reasoning: true, availability: "tenant_dependent" },
      ];
      const now = Date.now();
      for (const m of builtinModels) {
        this.ctx.storage.sql.exec(
          "INSERT OR REPLACE INTO model_registry (id,owner,context_window,max_output_tokens,reasoning,availability,tone,is_builtin,created_at) VALUES (?,?,?,?,?,?,?,1,?)",
          m.id, m.owner, m.contextWindow, m.maxOutputTokens, m.reasoning ? 1 : 0, m.availability ?? "standard", m.tone ?? "", now,
        );
      }
    }
    // Load registry into runtime model list
    const registryRows = this.ctx.storage.sql.exec<{ id: string; owner: string; context_window: number; max_output_tokens: number; reasoning: number; availability: string; tone: string }>(
      "SELECT id,owner,context_window,max_output_tokens,reasoning,availability,tone FROM model_registry WHERE is_builtin=0"
    ).toArray();
    if (registryRows.length > 0) {
      updateModelRegistry(registryRows.map((r) => ({
        id: r.id, owner: r.owner, contextWindow: r.context_window,
        maxOutputTokens: r.max_output_tokens, reasoning: r.reasoning === 1,
        availability: r.availability as "standard" | "tenant_dependent" | undefined,
        tone: r.tone || undefined,
      })));
    }
  }

  private meta(key: string): string | undefined {
    return this.ctx.storage.sql.exec<{ value: string }>("SELECT value FROM meta WHERE key = ?", key).toArray()[0]?.value;
  }

  private setMeta(key: string, value: string): void {
    this.ctx.storage.sql.exec(
      "INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
      key,
      value,
    );
  }

  gatewaySettings(): {
    licenseType: string; quotaRotateThreshold: number;
    alertWebhookUrl: string; alertTelegramConfigured: boolean; alertTelegramChatId: string;
    logRetentionDays: number;
  } {
    const threshold = Number.parseFloat(this.meta("quota_rotate_threshold") ?? "");
    return {
      licenseType: this.meta("license_type") === "Premium" ? "Premium" : "Starter",
      quotaRotateThreshold: Number.isFinite(threshold) ? threshold : 0,
      alertWebhookUrl: this.meta("alert_webhook_url") ?? "",
      // The bot token itself is never returned to the admin UI.
      alertTelegramConfigured: Boolean(this.meta("alert_telegram_bot_token")),
      alertTelegramChatId: this.meta("alert_telegram_chat_id") ?? "",
      logRetentionDays: (() => {
        const days = Number.parseInt(this.meta("log_retention_days") ?? "", 10);
        return Number.isFinite(days) && days >= 0 ? days : 7;
      })(),
    };
  }

  async updateGatewaySettings(patch: {
    licenseType?: string; quotaRotateThreshold?: number;
    alertWebhookUrl?: string; alertTelegramBotToken?: string; alertTelegramChatId?: string;
    logRetentionDays?: number;
  }): Promise<ReturnType<TenantState["gatewaySettings"]>> {
    if (patch.licenseType !== undefined) {
      if (patch.licenseType !== "Starter" && patch.licenseType !== "Premium") {
        throw new Error("INVALID_LICENSE_TYPE");
      }
      this.setMeta("license_type", patch.licenseType);
    }
    if (patch.quotaRotateThreshold !== undefined) {
      if (!Number.isFinite(patch.quotaRotateThreshold) || patch.quotaRotateThreshold < 0) {
        throw new Error("INVALID_QUOTA_THRESHOLD");
      }
      this.setMeta("quota_rotate_threshold", String(patch.quotaRotateThreshold));
    }
    if (patch.alertWebhookUrl !== undefined) {
      const url = patch.alertWebhookUrl.trim();
      if (url && !/^https:\/\/[^\s]{4,500}$/u.test(url)) throw new Error("INVALID_ALERT_WEBHOOK_URL");
      this.setMeta("alert_webhook_url", url);
    }
    if (patch.alertTelegramBotToken !== undefined) {
      const token = patch.alertTelegramBotToken.trim();
      // Empty string clears; a masked placeholder from the UI keeps the old one.
      if (token !== "********") {
        if (token && !/^[0-9]{5,}:[A-Za-z0-9_-]{20,}$/u.test(token)) throw new Error("INVALID_ALERT_TELEGRAM_TOKEN");
        this.setMeta("alert_telegram_bot_token", token);
      }
    }
    if (patch.alertTelegramChatId !== undefined) {
      const chatId = patch.alertTelegramChatId.trim();
      if (chatId && !/^-?[0-9]{3,20}$/u.test(chatId)) throw new Error("INVALID_ALERT_TELEGRAM_CHAT_ID");
      this.setMeta("alert_telegram_chat_id", chatId);
    }
    if (patch.logRetentionDays !== undefined) {
      if (!Number.isInteger(patch.logRetentionDays) || patch.logRetentionDays < 0 || patch.logRetentionDays > 365) {
        throw new Error("INVALID_LOG_RETENTION_DAYS");
      }
      this.setMeta("log_retention_days", String(patch.logRetentionDays));
      this.pruneExpiredLogs();
    }
    return this.gatewaySettings();
  }

  /** Delete conversation/diagnostic rows older than the retention setting.
   * 0 days means keep forever (per-key conversation cap still applies). */
  pruneExpiredLogs(): { conversations: number; diagnostics: number } {
    const days = this.gatewaySettings().logRetentionDays;
    if (days <= 0) return { conversations: 0, diagnostics: 0 };
    const cutoff = Date.now() - days * 86_400_000;
    const conversations = this.ctx.storage.sql.exec(
      "DELETE FROM conversation_log WHERE created_at<?", cutoff,
    ).rowsWritten;
    const diagnostics = this.ctx.storage.sql.exec(
      "DELETE FROM diagnostic_events WHERE at<?", cutoff,
    ).rowsWritten;
    return { conversations, diagnostics };
  }

  async clearLogs(scope: string, keyId = ""): Promise<{ conversations: number; diagnostics: number }> {
    let conversations = 0;
    let diagnostics = 0;
    if (scope === "conversations" || scope === "all") {
      conversations = keyId
        ? this.ctx.storage.sql.exec("DELETE FROM conversation_log WHERE key_id=?", keyId).rowsWritten
        : this.ctx.storage.sql.exec("DELETE FROM conversation_log").rowsWritten;
    }
    if (scope === "diagnostics" || scope === "all") {
      diagnostics = this.ctx.storage.sql.exec("DELETE FROM diagnostic_events").rowsWritten;
      this.diagnosticWritesSincePrune = 0;
    }
    return { conversations, diagnostics };
  }

  /**
   * Best-effort operator alert via generic webhook and/or Telegram.
   * Identical events are de-duplicated for one hour so a flapping account
   * cannot spam the operator. Never throws into request handling.
   */
  async notifyAlert(event: string, title: string, message: string): Promise<{ sent: string[]; skipped: boolean }> {
    const webhookUrl = this.meta("alert_webhook_url") ?? "";
    const botToken = this.meta("alert_telegram_bot_token") ?? "";
    const chatId = this.meta("alert_telegram_chat_id") ?? "";
    if (!webhookUrl && !(botToken && chatId)) return { sent: [], skipped: true };
    const dedupKey = `alert_last_${event}`;
    const last = Number.parseInt(this.meta(dedupKey) ?? "0", 10) || 0;
    if (event !== "test" && Date.now() - last < 3_600_000) return { sent: [], skipped: true };
    this.setMeta(dedupKey, String(Date.now()));
    const sent: string[] = [];
    const text = `【M365 Gateway】${title}\n${message}`;
    const attempts: Array<Promise<void>> = [];
    if (webhookUrl) {
      attempts.push((async () => {
        const response = await fetch(webhookUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ event, title, message, text, at: new Date().toISOString() }),
          signal: AbortSignal.timeout(5_000),
        });
        if (response.ok) sent.push("webhook");
      })());
    }
    if (botToken && chatId) {
      attempts.push((async () => {
        const response = await fetch(`https://api.telegram.org/bot${botToken}/sendMessage`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ chat_id: chatId, text }),
          signal: AbortSignal.timeout(5_000),
        });
        if (response.ok) sent.push("telegram");
      })());
    }
    await Promise.allSettled(attempts);
    return { sent, skipped: false };
  }

  private accountEmail(accountId: string): string {
    return this.ctx.storage.sql.exec<{ email: string }>(
      "SELECT email FROM accounts WHERE id=? LIMIT 1", accountId,
    ).toArray()[0]?.email ?? accountId.slice(0, 8);
  }

  private preferredAccountId(): string {
    return this.meta("preferred_account_id")?.trim() ?? "";
  }

  modelPermissionState(accountId: string, modelId: string): ModelPermissionState {
    if (!accountId || !modelId) return "unknown";
    const row = this.ctx.storage.sql.exec<{ state: string; has_permission: number }>(
      "SELECT state,has_permission FROM account_model_permissions WHERE account_id=? AND model_id=? LIMIT 1",
      accountId, modelId,
    ).toArray()[0];
    if (!row) return "unknown";
    if (row.state === "granted" || row.state === "denied" || row.state === "unknown") return row.state;
    return row.has_permission === 1 ? "granted" : "denied";
  }

  recordModelPermission(accountId: string, modelId: string, state: ModelPermissionState, errorMessage = ""): void {
    if (!accountId || !modelId) return;
    // Avoid a write on every successful request once the fact is known.
    if (state === "granted" && this.modelPermissionState(accountId, modelId) === "granted") return;
    this.ctx.storage.sql.exec(
      `INSERT INTO account_model_permissions(account_id,model_id,has_permission,error_message,checked_at,state)
       VALUES(?,?,?,?,?,?)
       ON CONFLICT(account_id,model_id) DO UPDATE SET
         has_permission=excluded.has_permission,error_message=excluded.error_message,
         checked_at=excluded.checked_at,state=excluded.state`,
      accountId, modelId, state === "granted" ? 1 : 0, errorMessage.slice(0, 300), Date.now(), state,
    );
  }

  /**
   * If the active account is known to lack permission for this model, move
   * the global route to a healthy account that has it (or, failing that, one
   * whose permission is still unknown and worth trying). This keeps the
   * single-active routing fences intact while making selection model-aware.
   */
  ensureModelCapableRoute(modelId: string): void {
    if (!modelId || this.meta("auto_route_disabled") === "1") return;
    const route = this.ensureActiveAccountRoute();
    if (!route.accountId) return;
    if (this.modelPermissionState(route.accountId, modelId) !== "denied") return;
    const candidates = this.orderedAvailableAccounts().filter((row) => row.id !== route.accountId);
    const granted = candidates.find((row) => this.modelPermissionState(row.id, modelId) === "granted");
    const unknown = candidates.find((row) => this.modelPermissionState(row.id, modelId) === "unknown");
    const target = granted ?? unknown;
    if (!target) return;
    // Intentional model-driven move: do not treat it as a failure
    // displacement, or preferred switch-back would undo it immediately.
    this.setMeta("preferred_displaced", "0");
    this.storeActiveAccountRoute(route, { accountId: target.id, epoch: route.epoch + 1 });
  }

  /**
   * Record the upstream quota allowance. When it falls to the configured
   * threshold, rotate the route to the next healthy account before the
   * current one starts rejecting requests. Returns true when rotated.
   */
  recordAccountQuota(accountId: string, remaining: number, allowRotate: boolean): boolean {
    if (!accountId || !Number.isFinite(remaining)) return false;
    const previous = this.ctx.storage.sql.exec<{ remaining: number; updated_at: number }>(
      "SELECT remaining,updated_at FROM account_quota WHERE account_id=? LIMIT 1", accountId,
    ).toArray()[0];
    if (previous && previous.remaining === remaining && Date.now() - previous.updated_at < 60_000 && !allowRotate) {
      return false;
    }
    this.ctx.storage.sql.exec(
      `INSERT INTO account_quota(account_id,remaining,updated_at) VALUES(?,?,?)
       ON CONFLICT(account_id) DO UPDATE SET remaining=excluded.remaining,updated_at=excluded.updated_at`,
      accountId, remaining, Date.now(),
    );
    if (!allowRotate) return false;
    const { quotaRotateThreshold } = this.gatewaySettings();
    if (remaining > quotaRotateThreshold) return false;
    const route = this.activeAccountRoute();
    if (route.accountId !== accountId) return false;
    const replacement = this.orderedAvailableAccounts().find((row) => row.id !== accountId);
    if (!replacement) return false;
    // Short cooldown so the exhausted account is not immediately reselected;
    // preferred switch-back returns to it once healthy again.
    const now = Date.now();
    this.ctx.storage.sql.exec(
      `INSERT INTO account_health(account_id,state,failure_kind,failure_count,cooldown_until,last_failure_at,updated_at)
       VALUES(?,'cooldown','rate_limit',1,?,?,?)
       ON CONFLICT(account_id) DO UPDATE SET state='cooldown',failure_kind='rate_limit',
         cooldown_until=excluded.cooldown_until,last_failure_at=excluded.last_failure_at,updated_at=excluded.updated_at`,
      accountId, now + 30 * 60_000, now, now,
    );
    if (this.preferredAccountId() === accountId) this.setMeta("preferred_displaced", "1");
    this.storeActiveAccountRoute(route, { accountId: replacement.id, epoch: route.epoch + 1 });
    void this.notifyAlert(
      `quota_low_${accountId}`,
      "账号额度见底，已提前轮换",
      `${this.accountEmail(accountId)} 额度剩余 ${remaining}，已切换到 ${this.accountEmail(replacement.id)}。`,
    ).catch(() => undefined);
    return true;
  }

  /**
   * Idempotently installs the operator-selected cross-deployment key. This is
   * intentionally part of Durable Object migration, not request routing: the
   * plaintext exists only in the encrypted Worker secret and only its SHA-256
   * hash is persisted. Existing keys and administrator state are untouched.
   */
  private async ensureDeploymentAPIKey(): Promise<void> {
    const raw = this.env.BOOTSTRAP_GATEWAY_API_KEY?.trim() ?? "";
    if (!raw) return;
    if (!/^m365_[A-Za-z0-9_-]{24,128}$/u.test(raw)) throw new Error("INVALID_BOOTSTRAP_GATEWAY_API_KEY");
    const name = this.env.BOOTSTRAP_GATEWAY_API_KEY_NAME?.trim() || "deployment-synced";
    const keyHash = await sha256(raw);
    // Any existing row for this hash wins, whatever its state: a revoked,
    // paused or expired deployment key must stay that way across restarts
    // instead of being re-inserted (which also violated the UNIQUE hash).
    const existing = this.ctx.storage.sql.exec<{ found: number }>(
      "SELECT 1 AS found FROM api_keys WHERE key_hash=? LIMIT 1",
      keyHash,
    ).toArray()[0];
    if (existing?.found === 1) return;
    const now = Date.now();
    this.ctx.storage.sql.exec(
      "INSERT INTO api_keys(id,name,prefix,key_hash,created_at,expires_at,revoked) VALUES(?,?,?,?,?,0,0)",
      crypto.randomUUID(),
      name,
      raw.slice(0, 14),
      keyHash,
      now,
    );
  }

  private activeAccountRoute(): ActiveAccountRoute {
    return {
      accountId: this.meta("active_account_id")?.trim() ?? "",
      epoch: Math.max(0, Number.parseInt(this.meta("active_account_epoch") ?? "0", 10) || 0),
    };
  }

  /** Persist a route generation and retire every waiter selected against the
   * previous owner. Those callers will observe the new epoch on their next
   * poll; retaining them would let an abandoned stale waiter block the old
   * account if routing later wraps back to it. */
  private storeActiveAccountRoute(current: ActiveAccountRoute, next: ActiveAccountRoute): void {
    this.setMeta("active_account_id", next.accountId);
    this.setMeta("active_account_epoch", String(next.epoch));
    if (current.accountId && current.accountId !== next.accountId) {
      this.ctx.storage.sql.exec("DELETE FROM upstream_gate_waiters WHERE account_id=?", current.accountId);
    }
  }

  private orderedAvailableAccounts(afterSequence = Number.NEGATIVE_INFINITY): Array<{ id: string; sequence_no: number }> {
    const rows = this.ctx.storage.sql.exec<{ id: string; sequence_no: number }>(
      "SELECT id,sequence_no FROM accounts ORDER BY sequence_no,id",
    ).toArray().filter((row) => this.accountAvailabilityRow(row.id).available);
    if (rows.length === 0) return [];
    const after = rows.filter((row) => row.sequence_no > afterSequence);
    const wrapped = rows.filter((row) => row.sequence_no <= afterSequence);
    return [...after, ...wrapped];
  }

  /**
   * Recover routing state entirely from persisted SQL/meta state. The active
   * account is never held only in memory, so a Durable Object eviction cannot
   * reset ordering or expose a sleeping credential.
   */
  private ensureActiveAccountRoute(): ActiveAccountRoute {
    const current = this.activeAccountRoute();
    const currentExists = current.accountId && this.ctx.storage.sql.exec<{ found: number }>(
      "SELECT 1 AS found FROM accounts WHERE id=?",
      current.accountId,
    ).toArray()[0];
    if (currentExists && this.accountAvailabilityRow(current.accountId).available) {
      // Upgrade path: the account serving as main when this version first
      // runs becomes the preferred main without operator action.
      if (!this.preferredAccountId() && this.meta("auto_route_disabled") !== "1") {
        this.setMeta("preferred_account_id", current.accountId);
      }
      // Preferred-main switch-back: only after a failure/quota displacement,
      // never after an intentional model-driven move.
      const preferred = this.preferredAccountId();
      if (
        preferred
        && preferred !== current.accountId
        && this.meta("auto_route_disabled") !== "1"
        && this.meta("preferred_displaced") === "1"
        && this.accountAvailabilityRow(preferred).available
      ) {
        const next: ActiveAccountRoute = { accountId: preferred, epoch: current.epoch + 1 };
        this.setMeta("preferred_displaced", "0");
        this.storeActiveAccountRoute(current, next);
        return next;
      }
      return current;
    }
    // When auto-routing is disabled (operator explicitly cancelled the default
    // account), do not auto-select a replacement. Requests will fail with a
    // clear "no active account" error until the operator manually activates one.
    if (this.meta("auto_route_disabled") === "1") {
      if (current.accountId) {
        const next: ActiveAccountRoute = { accountId: "", epoch: current.epoch + 1 };
        this.storeActiveAccountRoute(current, next);
        return next;
      }
      return current;
    }
    const selected = this.orderedAvailableAccounts()[0];
    const next: ActiveAccountRoute = {
      accountId: selected?.id ?? "",
      epoch: current.epoch + (selected?.id === current.accountId ? 0 : 1),
    };
    this.storeActiveAccountRoute(current, next);
    return next;
  }

  /**
   * Compare-and-swap the global active account. A late failure for an account
   * that is no longer active is deliberately a no-op, preventing a burst of
   * identical failures from skipping several accounts.
   */
  private advanceActiveAccount(expectedAccountId: string, expectedEpoch?: number): ActiveAccountRoute {
    const current = this.activeAccountRoute();
    if (current.accountId !== expectedAccountId || (expectedEpoch !== undefined && current.epoch !== expectedEpoch)) {
      return current;
    }
    const sequence = this.ctx.storage.sql.exec<{ sequence_no: number }>(
      "SELECT sequence_no FROM accounts WHERE id=?",
      expectedAccountId,
    ).toArray()[0]?.sequence_no ?? Number.NEGATIVE_INFINITY;
    const replacement = this.orderedAvailableAccounts(sequence).find((row) => row.id !== expectedAccountId);
    const next = { accountId: replacement?.id ?? "", epoch: current.epoch + 1 };
    if (this.preferredAccountId() === expectedAccountId && next.accountId !== expectedAccountId) {
      this.setMeta("preferred_displaced", "1");
    }
    this.storeActiveAccountRoute(current, next);
    return next;
  }

  private async readLegacyAccountCredential(key: string): Promise<string | null> {
    // Only legacy `kv:` rows need a KV read. New and migrated accounts always
    // read their ciphertext from the strongly-consistent Durable Object.
    for (const delay of [0, 50, 150, 400]) {
      if (delay) await new Promise((resolve) => setTimeout(resolve, delay));
      const encrypted = await this.env.SENSITIVE_KV.get(key);
      if (encrypted) return encrypted;
    }
    return null;
  }

  private async decryptAccountCredential(payload: string, row: Pick<AccountRow, "id" | "email">): Promise<OAuthTokenSet> {
    try {
      const token = await decryptJSON<OAuthTokenSet>(payload, this.env.DATA_ENCRYPTION_KEY);
      const hasShape = token
        && typeof token.accessToken === "string"
        && token.accessToken.length > 0
        && typeof token.refreshToken === "string"
        && typeof token.expiresAt === "number"
        && Number.isFinite(token.expiresAt)
        && token.expiresAt > 0
        && typeof token.email === "string"
        && typeof token.displayName === "string"
        && typeof token.oid === "string"
        && typeof token.tid === "string"
        && token.tid.length > 0;
      const identityMatches = token
        && ((token.oid.length > 0 && token.oid === row.id)
          || (token.email.length > 0 && token.email.toLowerCase() === row.email.toLowerCase()));
      if (!hasShape || !identityMatches) throw new Error("INVALID_ACCOUNT_CREDENTIAL_SHAPE");
      return token;
    } catch {
      // Do not expose AES/WebCrypto errors or decrypted identity details.
      throw new Error("ACCOUNT_CREDENTIAL_CORRUPT");
    }
  }

  private credentialMirrorDelay(attemptCount: number): number {
    return Math.min(
      CREDENTIAL_MIRROR_RETRY_MAX_MS,
      CREDENTIAL_MIRROR_RETRY_MIN_MS * 2 ** Math.min(9, Math.max(0, attemptCount - 1)),
    );
  }

  private activeTokenRefreshSchedule(now = Date.now()): { accountId: string; at: number; retryScheduled: boolean } | null {
    const route = this.ensureActiveAccountRoute();
    if (!route.accountId) return null;
    const row = this.ctx.storage.sql.exec<{ expires_at: number }>(
      "SELECT expires_at FROM accounts WHERE id=?",
      route.accountId,
    ).toArray()[0];
    if (!row) return null;
    const retryAccountId = this.meta("token_refresh_retry_account_id")?.trim() ?? "";
    const retryAt = Math.max(0, Number.parseInt(this.meta("token_refresh_retry_at") ?? "0", 10) || 0);
    const retryScheduled = retryAccountId === route.accountId && retryAt > now;
    const desired = retryScheduled ? retryAt : row.expires_at - ACTIVE_TOKEN_REFRESH_ADVANCE_MS;
    return { accountId: route.accountId, at: Math.max(now + CREDENTIAL_MIRROR_RETRY_MIN_MS, desired), retryScheduled };
  }

  private clearTokenRefreshRetry(accountId: string): void {
    if ((this.meta("token_refresh_retry_account_id")?.trim() ?? "") !== accountId) return;
    this.setMeta("token_refresh_retry_account_id", "");
    this.setMeta("token_refresh_retry_at", "0");
    this.setMeta("token_refresh_retry_count", "0");
  }

  private async deferTokenRefresh(accountId: string): Promise<void> {
    if (this.activeAccountRoute().accountId !== accountId) return;
    const previousAccountId = this.meta("token_refresh_retry_account_id")?.trim() ?? "";
    const previousCount = previousAccountId === accountId
      ? Math.max(0, Number.parseInt(this.meta("token_refresh_retry_count") ?? "0", 10) || 0)
      : 0;
    const count = Math.min(1_000_000, previousCount + 1);
    const delay = Math.min(TOKEN_REFRESH_RETRY_MAX_MS, TOKEN_REFRESH_RETRY_MIN_MS * 2 ** Math.min(8, count - 1));
    this.setMeta("token_refresh_retry_account_id", accountId);
    this.setMeta("token_refresh_retry_at", String(Date.now() + delay));
    this.setMeta("token_refresh_retry_count", String(count));
    console.warn(JSON.stringify({ event: "active_token_refresh_deferred", retryInMs: delay }));
    await this.scheduleNextAlarm();
  }

  /** One Durable Object alarm owns both credential-mirror retries and proactive active-token renewal. */
  private async scheduleNextAlarm(): Promise<void> {
    try {
      const row = this.ctx.storage.sql.exec<{ next_attempt_at: number | null }>(
        `SELECT MIN(next_attempt_at) AS next_attempt_at FROM (
           SELECT next_attempt_at FROM credential_mirror_queue
           UNION ALL
           SELECT next_attempt_at FROM credential_mirror_deletions
         )`,
      ).one();
      const now = Date.now();
      const mirrorAt = row.next_attempt_at === null
        ? null
        : Math.max(now + CREDENTIAL_MIRROR_RETRY_MIN_MS, row.next_attempt_at);
      const tokenAt = this.activeTokenRefreshSchedule(now)?.at ?? null;
      const desired = mirrorAt === null ? tokenAt : tokenAt === null ? mirrorAt : Math.min(mirrorAt, tokenAt);
      if (desired === null) {
        await this.ctx.storage.deleteAlarm();
        return;
      }
      const current = await this.ctx.storage.getAlarm();
      if (current === null || Math.abs(current - desired) > 500) await this.ctx.storage.setAlarm(desired);
    } catch {
      console.warn(JSON.stringify({ event: "tenant_maintenance_alarm_deferred" }));
    }
  }

  private async armCredentialMirrorRetry(): Promise<void> {
    try {
      await this.ctx.storage.setAlarm(Date.now() + CREDENTIAL_MIRROR_RETRY_MIN_MS);
    } catch {
      // The queue is durable and migrate() re-arms it after object eviction.
      // Keep the already-committed credential usable even if alarm setup has
      // a transient platform failure.
      console.warn(JSON.stringify({ event: "credential_mirror_alarm_deferred" }));
    }
  }

  private async deferCredentialMirror(
    table: "credential_mirror_queue" | "credential_mirror_deletions",
    accountId: string,
    expectedRevision?: number,
  ): Promise<void> {
    const now = Date.now();
    const row = this.ctx.storage.sql.exec<{ attempt_count: number }>(
      `SELECT attempt_count FROM ${table} WHERE account_id=?`,
      accountId,
    ).toArray()[0];
    if (!row) return;
    const attempts = Math.min(1_000_000, row.attempt_count + 1);
    const condition = expectedRevision === undefined ? "" : " AND revision=?";
    const values: (string | number)[] = [attempts, now + this.credentialMirrorDelay(attempts), now, accountId];
    if (expectedRevision !== undefined) values.push(expectedRevision);
    this.ctx.storage.sql.exec(
      `UPDATE ${table} SET attempt_count=?,next_attempt_at=?,updated_at=? WHERE account_id=?${condition}`,
      ...values,
    );
    console.warn(JSON.stringify({ event: "credential_mirror_deferred", operation: table === "credential_mirror_queue" ? "put" : "delete" }));
    await this.scheduleNextAlarm();
  }

  private async flushCredentialMirror(accountId: string): Promise<void> {
    const row = this.ctx.storage.sql.exec<CredentialMirrorRow>(
      `SELECT q.account_id,q.kv_key,q.revision,q.attempt_count,q.next_attempt_at,a.token_cipher
       FROM credential_mirror_queue q JOIN accounts a ON a.id=q.account_id
       WHERE q.account_id=? AND a.credential_revision=q.revision`,
      accountId,
    ).toArray()[0];
    if (!row) {
      this.ctx.storage.sql.exec(
        `DELETE FROM credential_mirror_queue WHERE account_id=?
         AND NOT EXISTS (SELECT 1 FROM accounts WHERE id=? AND credential_revision=credential_mirror_queue.revision)`,
        accountId,
        accountId,
      );
      return;
    }
    try {
      await this.env.SENSITIVE_KV.put(row.kv_key, row.token_cipher, {
        metadata: { schema: 2, kind: "m365_oauth_token", revision: row.revision },
      });
      this.ctx.storage.sql.exec(
        "DELETE FROM credential_mirror_queue WHERE account_id=? AND revision=?",
        row.account_id,
        row.revision,
      );
    } catch {
      await this.deferCredentialMirror("credential_mirror_queue", row.account_id, row.revision);
    }
  }

  private async flushCredentialDeletion(accountId: string): Promise<void> {
    const row = this.ctx.storage.sql.exec<CredentialDeletionRow>(
      "SELECT account_id,kv_key,attempt_count,next_attempt_at FROM credential_mirror_deletions WHERE account_id=?",
      accountId,
    ).toArray()[0];
    if (!row) return;
    if (this.ctx.storage.sql.exec<{ found: number }>("SELECT 1 AS found FROM accounts WHERE id=?", accountId).toArray()[0]) {
      // The account was re-authorized before an old mirror delete completed.
      // Its newer mirror must win; never let delayed cleanup remove a live key.
      this.ctx.storage.sql.exec("DELETE FROM credential_mirror_deletions WHERE account_id=?", accountId);
      return;
    }
    try {
      await this.env.SENSITIVE_KV.delete(row.kv_key);
      this.ctx.storage.sql.exec("DELETE FROM credential_mirror_deletions WHERE account_id=?", accountId);
    } catch {
      await this.deferCredentialMirror("credential_mirror_deletions", row.account_id);
    }
  }

  private async enqueueCredentialMirrorOperation(accountId: string, operation: () => Promise<void>): Promise<void> {
    const previous = this.credentialMirrorInFlight.get(accountId) ?? Promise.resolve();
    const current = previous.catch(() => undefined).then(operation);
    this.credentialMirrorInFlight.set(accountId, current);
    try {
      await current;
    } catch {
      // The authoritative ciphertext has already committed. Never turn a KV
      // mirror fault into an ambiguous OAuth failure after that commit.
      console.warn(JSON.stringify({ event: "credential_mirror_internal_error" }));
      try {
        await this.scheduleNextAlarm();
      } catch {
        // A future object activation also schedules any persisted queue rows.
      }
    } finally {
      if (this.credentialMirrorInFlight.get(accountId) === current) this.credentialMirrorInFlight.delete(accountId);
    }
  }

  async alarm(): Promise<void> {
    const now = Date.now();
    const mirrors = this.ctx.storage.sql.exec<{ account_id: string }>(
      "SELECT account_id FROM credential_mirror_queue WHERE next_attempt_at<=? ORDER BY next_attempt_at,account_id LIMIT ?",
      now,
      CREDENTIAL_MIRROR_BATCH_SIZE,
    ).toArray();
    const deletions = this.ctx.storage.sql.exec<{ account_id: string }>(
      "SELECT account_id FROM credential_mirror_deletions WHERE next_attempt_at<=? ORDER BY next_attempt_at,account_id LIMIT ?",
      now,
      CREDENTIAL_MIRROR_BATCH_SIZE,
    ).toArray();
    for (const row of deletions) {
      await this.enqueueCredentialMirrorOperation(row.account_id, () => this.flushCredentialDeletion(row.account_id));
    }
    for (const row of mirrors) {
      await this.enqueueCredentialMirrorOperation(row.account_id, () => this.flushCredentialMirror(row.account_id));
    }
    const refresh = this.activeTokenRefreshSchedule(now);
    if (refresh && !refresh.retryScheduled && refresh.at <= now + CREDENTIAL_MIRROR_RETRY_MIN_MS) {
      try {
        await this.ensureValidAccount(refresh.accountId);
      } catch (cause) {
        // The refresh path persists an exponential retry. Alarms must complete
        // successfully so Cloudflare does not apply a second, opaque retry loop.
        const disposition = classifyAccountFailure(cause);
        if (disposition?.kind === "auth" || disposition?.kind === "permanent") {
          await this.reportAccountFailure(refresh.accountId, disposition.kind);
        }
        console.warn(JSON.stringify({
          event: "active_token_refresh_alarm_failed",
          code: cause instanceof Error ? cause.message : "TOKEN_REFRESH_FAILED",
        }));
      }
    }
    await this.scheduleNextAlarm();
  }

  private async ensureAdmin(): Promise<void> {
    const resetVersion = this.env.ADMIN_PASSWORD_RESET_VERSION?.trim() ?? "";
    if (resetVersion) {
      const resetMarker = await sha256(resetVersion);
      if (this.meta("admin_password_reset_marker") !== resetMarker) {
        const resetPassword = this.env.BOOTSTRAP_ADMIN_PASSWORD?.trim() ?? "";
        if (resetPassword.length < 8) throw new Error("BOOTSTRAP_ADMIN_PASSWORD_REQUIRED");
        this.setMeta("admin_password", await passwordRecord(resetPassword));
        this.setMeta("admin_password_reset_marker", resetMarker);
        this.setMeta("must_change_password", "false");
        this.ctx.storage.sql.exec("DELETE FROM admin_sessions");
        this.ctx.storage.sql.exec("DELETE FROM login_failures");
        return;
      }
    }
    if (this.meta("admin_password")) return;
    const bootstrapPassword = this.env.BOOTSTRAP_ADMIN_PASSWORD?.trim() ?? "";
    if (bootstrapPassword.length < 8) throw new Error("BOOTSTRAP_ADMIN_PASSWORD_REQUIRED");
    this.setMeta("admin_password", await passwordRecord(bootstrapPassword));
    this.setMeta("must_change_password", "true");
  }

  private nextAccountSequence(): number {
    const current = Number.parseInt(this.meta("account_sequence_counter") ?? "0", 10) || 0;
    const next = current + 1;
    this.setMeta("account_sequence_counter", String(next));
    return next;
  }

  private accountAvailabilityRow(accountId: string): AccountAvailability {
    const now = Date.now();
    const row = this.ctx.storage.sql.exec<{ state: string; cooldown_until: number }>(
      "SELECT state,cooldown_until FROM account_health WHERE account_id=?",
      accountId,
    ).toArray()[0];
    if (row?.state === "isolated") return { available: false, retryAfterMs: 0, isolated: true };
    if ((row?.cooldown_until ?? 0) > now) {
      return { available: false, retryAfterMs: row.cooldown_until - now, isolated: false };
    }
    return { available: true, retryAfterMs: 0, isolated: false };
  }

  async accountAvailability(accountId: string): Promise<AccountAvailability> {
    const found = this.ctx.storage.sql.exec<{ found: number }>(
      "SELECT 1 AS found FROM accounts WHERE id=?",
      accountId,
    ).toArray()[0];
    if (!found) return { available: false, retryAfterMs: 0, isolated: true };
    return this.accountAvailabilityRow(accountId);
  }

  async accountPoolStatus(): Promise<AccountPoolStatus> {
    return this.accountPoolStatusSync();
  }

  private accountPoolStatusSync(): AccountPoolStatus {
    const now = Date.now();
    const rows = this.ctx.storage.sql.exec<{ state: string; cooldown_until: number }>(
      `SELECT COALESCE(h.state,'healthy') AS state,COALESCE(h.cooldown_until,0) AS cooldown_until
       FROM accounts a LEFT JOIN account_health h ON h.account_id=a.id`,
    ).toArray();
    let available = 0;
    let cooling = 0;
    let isolated = 0;
    let earliestRetry = 0;
    for (const row of rows) {
      if (row.state === "isolated") {
        isolated += 1;
      } else if (row.cooldown_until > now) {
        cooling += 1;
        earliestRetry = earliestRetry ? Math.min(earliestRetry, row.cooldown_until) : row.cooldown_until;
      } else {
        available += 1;
      }
    }
    return {
      total: rows.length,
      available,
      cooling,
      isolated,
      retryAfterMs: earliestRetry ? Math.max(0, earliestRetry - now) : 0,
    };
  }

  async selectAccount(preferredAccountId = "", excludedAccountIds: string[] = []): Promise<AccountSelection | null> {
    const preferred = preferredAccountId.trim();
    const excluded = new Set(excludedAccountIds.slice(0, 128).map((id) => id.trim()).filter(Boolean));
    // One logical request may walk the healthy pool after confirmed
    // pre-visible-output failures, bounded so a pathological request cannot
    // expose the whole pool.
    if (!preferred && excluded.size >= 8) return null;
    const route = this.ensureActiveAccountRoute();
    if (!route.accountId || (preferred && preferred !== route.accountId) || excluded.has(route.accountId)) return null;
    const selected = this.ctx.storage.sql.exec<AccountRow>(
      "SELECT id,email,display_name,expires_at,updated_at,token_cipher,sequence_no,egress_type FROM accounts WHERE id=?",
      route.accountId,
    ).toArray()[0];
    if (!selected || !this.accountAvailabilityRow(selected.id).available) return null;
    try {
      const token = await this.ensureValidAccount(selected.id);
      if (!token) {
        await this.reportAccountFailure(selected.id, "permanent", route.epoch);
        return preferred ? null : this.selectAccount("", [...excluded, selected.id]);
      }
      // Credential decryption/refresh contains awaits. Re-check the persisted
      // generation so a concurrent failure cannot return a now-sleeping token.
      const current = this.activeAccountRoute();
      if (current.accountId !== selected.id || current.epoch !== route.epoch) {
        return preferred ? null : this.selectAccount("", [...excluded, selected.id]);
      }
      return {
        accountId: selected.id,
        sequence: selected.sequence_no,
        egress: this.safeEgress(selected.egress_type),
        licenseType: this.gatewaySettings().licenseType,
        routeEpoch: route.epoch,
        token,
      };
    } catch (cause) {
      // Route-generation changes are expected concurrency, not exceptional DO
      // failures; selection may follow the route to the next account.
      if (cause instanceof Error && cause.message === "ACCOUNT_NOT_ACTIVE") {
        return preferred ? null : this.selectAccount("", [...excluded, selected.id]);
      }
      const disposition = classifyAccountFailure(cause);
      if (!disposition) throw cause;
      await this.reportAccountFailure(selected.id, disposition.kind, route.epoch);
      if (preferred || !disposition.mayFailOverBeforeVisibleOutput) throw cause;
      return this.selectAccount("", [...excluded, selected.id]);
    }
  }

  async reportAccountFailure(accountId: string, kind: AccountFailureKind, expectedRouteEpoch?: number): Promise<AccountAvailability> {
    const id = accountId.trim();
    if (!id) throw new Error("ACCOUNT_ID_REQUIRED");
    const exists = this.ctx.storage.sql.exec<{ found: number }>("SELECT 1 AS found FROM accounts WHERE id=?", id).toArray()[0];
    if (!exists) return { available: false, retryAfterMs: 0, isolated: true };
    let routeChanged = false;
    const result = this.ctx.storage.transactionSync(() => {
      const route = this.ensureActiveAccountRoute();
      // Health and routing are one generation-scoped transaction. Mutating
      // health for a stale generation would make a later read advance even
      // though the CAS itself correctly rejected that failure.
      if (route.accountId !== id || (expectedRouteEpoch !== undefined && route.epoch !== expectedRouteEpoch)) {
        return this.accountAvailabilityRow(id);
      }
      const now = Date.now();
      if (kind === "model_permission") {
        // The account is healthy; it just cannot serve this model. Advance
        // the route without cooldown or health penalty.
        const next = this.advanceActiveAccount(id, expectedRouteEpoch);
        routeChanged = next.accountId !== route.accountId || next.epoch !== route.epoch;
        return { available: true, retryAfterMs: 0, isolated: false };
      }
      const previous = this.ctx.storage.sql.exec<{ failure_kind: string; failure_count: number; last_failure_at: number }>(
        "SELECT failure_kind,failure_count,last_failure_at FROM account_health WHERE account_id=?",
        id,
      ).toArray()[0];
      const consecutive = previous?.failure_kind === kind && now - previous.last_failure_at < 24 * 60 * 60_000
        ? previous.failure_count + 1
        : 1;
      const isolated = kind === "auth" || kind === "permanent";
      // Upstream 429s are common on small pools; a 5-minute base doubling to
      // 60 minutes removed most of the pool for an hour after a burst. Keep a
      // respectful-but-recoverable curve: 90s base, 15-minute ceiling.
      const baseCooldown = kind === "rate_limit" ? 90_000 : 15_000;
      const maximumCooldown = kind === "rate_limit" ? 15 * 60_000 : 5 * 60_000;
      const cooldownUntil = isolated ? 0 : now + Math.min(maximumCooldown, baseCooldown * 2 ** Math.min(6, consecutive - 1));
      this.ctx.storage.sql.exec(
        `INSERT INTO account_health(account_id,state,failure_kind,failure_count,cooldown_until,last_failure_at,updated_at)
         VALUES(?,?,?,?,?,?,?) ON CONFLICT(account_id) DO UPDATE SET
         state=excluded.state,failure_kind=excluded.failure_kind,failure_count=excluded.failure_count,
         cooldown_until=excluded.cooldown_until,last_failure_at=excluded.last_failure_at,updated_at=excluded.updated_at`,
        id,
        isolated ? "isolated" : "cooldown",
        kind,
        consecutive,
        cooldownUntil,
        now,
        now,
      );
      const next = this.advanceActiveAccount(id, expectedRouteEpoch);
      routeChanged = next.accountId !== route.accountId || next.epoch !== route.epoch;
      return { available: false, retryAfterMs: isolated ? 0 : cooldownUntil - now, isolated };
    });
    if (routeChanged) await this.scheduleNextAlarm();
    if (kind === "auth" || kind === "permanent") {
      void this.notifyAlert(
        `account_auth_${id}`,
        "账号授权失效，已隔离",
        `${this.accountEmail(id)} 出现 ${kind} 故障，需要重新授权。`,
      ).catch(() => undefined);
    }
    const pool = this.accountPoolStatusSync();
    if (pool.total > 0 && pool.available === 0) {
      void this.notifyAlert(
        "pool_exhausted",
        "所有账号不可用",
        `账号池共 ${pool.total} 个，冷却 ${pool.cooling} 个，隔离 ${pool.isolated} 个，请求将暂时失败。`,
      ).catch(() => undefined);
    }
    return result;
  }

  async reportAccountSuccess(accountId: string, allowInactive = false): Promise<void> {
    const id = accountId.trim();
    if (!id) throw new Error("ACCOUNT_ID_REQUIRED");
    // A response from a retired account may arrive after a sibling request has
    // already switched the route. It must not erase the confirmed failure that
    // caused that switch. Re-authorization explicitly opts in below.
    if (!allowInactive && this.ensureActiveAccountRoute().accountId !== id) return;
    const now = Date.now();
    this.ctx.storage.sql.exec(
      `INSERT INTO account_health(account_id,state,failure_kind,failure_count,cooldown_until,last_failure_at,updated_at)
       VALUES(?,'healthy','',0,0,0,?) ON CONFLICT(account_id) DO UPDATE SET
       state='healthy',failure_kind='',failure_count=0,cooldown_until=0,last_failure_at=0,updated_at=excluded.updated_at`,
      id,
      now,
    );
  }

  async acquireUpstream(accountId: string, waiterId = "", expectedRouteEpoch?: number): Promise<UpstreamLease> {
    const id = accountId.trim();
    if (!id) throw new Error("ACCOUNT_ID_REQUIRED");
    const now = Date.now();
    const waiter = waiterId.trim();
    if (waiter && (waiter.length > 128 || !/^[A-Za-z0-9_.:-]+$/u.test(waiter))) throw new Error("INVALID_UPSTREAM_WAITER_ID");
    const routeRejection = (): UpstreamLease | null => {
      const stored = this.ctx.storage.sql.exec<{ found: number }>("SELECT 1 AS found FROM accounts WHERE id=?", id).toArray()[0];
      if (!stored) return { ok: false, leaseId: "", retryAfterMs: 0, code: "ACCOUNT_MISSING" };
      const route = this.ensureActiveAccountRoute();
      if (route.accountId !== id || (expectedRouteEpoch !== undefined && route.epoch !== expectedRouteEpoch)) {
        return { ok: false, leaseId: "", retryAfterMs: 0, code: "ACCOUNT_NOT_ACTIVE" };
      }
      return null;
    };
    let rejected = routeRejection();
    if (rejected) return rejected;
    await this.expireUpstreamWaiters(now);
    // expireUpstreamWaiters is an RPC-visible await boundary. Recheck the route
    // generation so an A→B→A transition cannot acquire with stale coordinates.
    rejected = routeRejection();
    if (rejected) return rejected;
    if (waiter) {
      // A caller keeps the same waiter ID across polls. The globally serialized
      // TenantState object assigns insertion order exactly once, making this a
      // real FIFO queue instead of a timing race between polling requests.
      this.ctx.storage.sql.exec(
        `INSERT INTO upstream_gate_waiters(account_id,waiter_id,expires_at,created_at)
         VALUES(?,?,?,?) ON CONFLICT(account_id,waiter_id) DO UPDATE SET
         expires_at=MAX(upstream_gate_waiters.expires_at,excluded.expires_at)`,
        id,
        waiter,
        now + UPSTREAM_WAITER_TTL_MS,
        now,
      );
      const head = this.ctx.storage.sql.exec<{ waiter_id: string }>(
        "SELECT waiter_id FROM upstream_gate_waiters WHERE account_id=? ORDER BY sequence LIMIT 1",
        id,
      ).toArray()[0];
      if (head?.waiter_id !== waiter) return { ok: false, leaseId: "", retryAfterMs: 100 };
    } else {
      // Legacy/internal one-shot probes may observe the gate but must never
      // jump ahead of an already queued production request.
      const queued = this.ctx.storage.sql.exec<{ found: number }>(
        "SELECT 1 AS found FROM upstream_gate_waiters WHERE account_id=? LIMIT 1",
        id,
      ).toArray()[0];
      if (queued) return { ok: false, leaseId: "", retryAfterMs: 100 };
    }
    const row = this.ctx.storage.sql.exec<{ lease_id: string; lease_until: number; next_allowed_at: number }>(
      "SELECT lease_id,lease_until,next_allowed_at FROM upstream_gates WHERE account_id=?",
      id,
    ).toArray()[0];
    const blockedUntil = Math.max(row?.lease_until ?? 0, row?.next_allowed_at ?? 0);
    if ((Boolean(row?.lease_id) && (row?.lease_until ?? 0) > now) || blockedUntil > now) {
      // Preserve a useful bounded hint for the Worker poller.  A stale lease
      // can legitimately remain fenced for several minutes while a cancelled
      // ChatHub runner unwinds; collapsing every such state to 1s causes
      // needless Durable Object RPCs during one request.  The Worker still
      // caps the hint and forces its first route-epoch recheck to stay short,
      // while this 5s ceiling keeps ordinary releases responsive.
      return { ok: false, leaseId: "", retryAfterMs: Math.max(50, Math.min(5_000, blockedUntil - now)) };
    }
    const leaseId = crypto.randomUUID();
    this.ctx.storage.sql.exec(
      `INSERT INTO upstream_gates(account_id,lease_id,lease_until,next_allowed_at,updated_at)
       VALUES(?,?,?,0,?) ON CONFLICT(account_id) DO UPDATE SET
       lease_id=excluded.lease_id,lease_until=excluded.lease_until,updated_at=excluded.updated_at`,
      id,
      leaseId,
      now + UPSTREAM_LEASE_MS,
      now,
    );
    if (waiter) this.ctx.storage.sql.exec("DELETE FROM upstream_gate_waiters WHERE account_id=? AND waiter_id=?", id, waiter);
    return { ok: true, leaseId, retryAfterMs: 0 };
  }

  async cancelUpstreamWaiter(accountId: string, waiterId: string): Promise<void> {
    const id = accountId.trim();
    const waiter = waiterId.trim();
    if (!id || !waiter) return;
    this.ctx.storage.sql.exec("DELETE FROM upstream_gate_waiters WHERE account_id=? AND waiter_id=?", id, waiter);
  }

  async expireUpstreamWaiters(now = Date.now()): Promise<number> {
    const boundedNow = Number.isFinite(now) ? Math.max(0, Math.trunc(now)) : Date.now();
    return this.ctx.storage.sql.exec("DELETE FROM upstream_gate_waiters WHERE expires_at<=?", boundedNow).rowsWritten;
  }

  async releaseUpstream(accountId: string, leaseId: string): Promise<void> {
    const now = Date.now();
    this.ctx.storage.sql.exec(
      "UPDATE upstream_gates SET lease_id='',lease_until=0,next_allowed_at=?,updated_at=? WHERE account_id=? AND lease_id=?",
      now + UPSTREAM_MIN_INTERVAL_MS,
      now,
      accountId,
      leaseId,
    );
  }

  /** Persist one idempotent terminal metric without performing a follow-up
   * aggregate read.  The combined metric+diagnostic path does not need the
   * `GatewayStats` return value; avoiding that extra SELECT saves one SQLite
   * rows-read and a little CPU for every completed streaming request. */
  private async persistRequestMetric(input: RequestMetricInput, retainDetail = true): Promise<boolean> {
    const rawRequestId = input.requestId.trim();
    if (!rawRequestId || rawRequestId.length > 128) throw new Error("REQUEST_ID_INVALID");
    const requestHash = retainDetail ? await sha256(rawRequestId) : "";
    const requestedAccountId = typeof input.accountId === "string" ? input.accountId.trim() : "";
    // Only a current account row may become the final account attribution.
    // This prevents callers from persisting an email or arbitrary identifier
    // in the terminal metric table. Requests rejected before routing are still
    // counted globally with an empty account attribution.
    const found = requestedAccountId
      ? this.ctx.storage.sql.exec<{ found: number }>("SELECT 1 AS found FROM accounts WHERE id=?", requestedAccountId).toArray()[0]
      : undefined;
    const accountId = found ? requestedAccountId : "";
    const accountRef = retainDetail && accountId ? await sha256(`metric-account:${accountId}`) : "";

    const now = Date.now();
    const status = boundedInteger(input.status, 999);
    const semanticStatus = safeSemanticStatus(input.semanticStatus, status);
    const errorCount = status >= 400 || semanticStatus !== "complete" ? 1 : 0;
    const durationMs = boundedInteger(input.durationMs, MAX_DIAGNOSTIC_DURATION_MS);
    const tokenIn = boundedInteger(input.tokenIn, MAX_METRIC_TOKENS);
    const tokenOut = boundedInteger(input.tokenOut, MAX_METRIC_TOKENS);
    let acceptedMetric = !retainDetail;
    const nextMetricPruneCount = this.metricWritesSincePrune + 1;
    const pruneMetrics = retainDetail && nextMetricPruneCount >= METRIC_PRUNE_INTERVAL;
    this.ctx.storage.transactionSync(() => {
      if (retainDetail) {
        const accepted = this.ctx.storage.sql.exec(
          `INSERT OR IGNORE INTO recorded_request_metrics(
            request_hash,recorded_at,account_ref,http_status,semantic_status,duration_ms,token_in,token_out
          ) VALUES(?,?,?,?,?,?,?,?)`,
          requestHash,
          now,
          accountRef,
          status,
          semanticStatus,
          durationMs,
          tokenIn,
          tokenOut,
        ).rowsWritten > 0;
        acceptedMetric = accepted;
        if (!accepted) return;
      }
      this.ctx.storage.sql.exec(
        `UPDATE request_totals SET request_count=request_count+1,error_count=error_count+?,
         token_in=token_in+?,token_out=token_out+?,last_request_at=? WHERE singleton=1`,
        errorCount,
        tokenIn,
        tokenOut,
        now,
      );
      if (accountId) {
        this.ctx.storage.sql.exec(
          `INSERT INTO account_request_stats(account_id,request_count,error_count,token_in,token_out,last_request_at)
           VALUES(?,1,?,?,?,?) ON CONFLICT(account_id) DO UPDATE SET
           request_count=request_count+1,error_count=error_count+excluded.error_count,
           token_in=token_in+excluded.token_in,token_out=token_out+excluded.token_out,
           last_request_at=excluded.last_request_at`,
          accountId,
          errorCount,
          tokenIn,
          tokenOut,
          now,
        );
      }
      if (retainDetail && pruneMetrics) {
        this.ctx.storage.sql.exec(
          `DELETE FROM recorded_request_metrics WHERE request_hash NOT IN
           (SELECT request_hash FROM recorded_request_metrics ORDER BY recorded_at DESC LIMIT ?)`,
          MAX_RECORDED_REQUEST_IDS,
        );
      }
    });
    if (retainDetail && acceptedMetric) this.metricWritesSincePrune = pruneMetrics ? 0 : nextMetricPruneCount;
    return acceptedMetric;
  }

  async recordRequest(input: RequestMetricInput): Promise<GatewayStats> {
    await this.persistRequestMetric(input);
    return this.statsSnapshot();
  }

  /** Keep exact aggregate counters for ordinary successful traffic without
   * writing a per-request ring row or diagnostic. RequestMetricTracker calls
   * its sink exactly once; these counters are observability data rather than a
   * business-state transaction, so a second idempotency row would only halve
   * the effective SQLite write allowance on Workers Free. */
  async recordRequestAggregate(input: RequestMetricInput): Promise<void> {
    await this.persistRequestMetric(input, false);
  }

  /**
   * Persist a request metric and its matching diagnostic in one Durable
   * Object RPC.  The Worker previously issued these two writes with
   * Promise.all(), which created two concurrent RPC/storage operations for
   * every completed request.  A burst from Codex, OpenCode and Hermes could
   * therefore overload the tenant object even though each logical request
   * was otherwise serialized.  Keep the operations sequential inside this
   * invocation; the metric remains idempotent and the diagnostic stays
   * best-effort at the caller boundary.
   */
  async recordRequestWithDiagnostic(
    input: RequestMetricInput,
    diagnostic: DiagnosticInput,
  ): Promise<void> {
    const accepted = await this.persistRequestMetric(input);
    // The metric request hash is the idempotency authority for the paired
    // diagnostic as well. A repeated RPC must not create duplicate events.
    if (accepted) await this.recordDiagnostic(diagnostic);
  }

  async listRequestMetrics(limit = 100): Promise<RequestMetricRecord[]> {
    const boundedLimit = Math.max(1, Math.min(MAX_DIAGNOSTIC_RECORDS, Math.trunc(limit) || 100));
    return this.ctx.storage.sql.exec<RequestMetricRow>(
      `SELECT recorded_at,account_ref,http_status,semantic_status,duration_ms,token_in,token_out
       FROM recorded_request_metrics ORDER BY recorded_at DESC,rowid DESC LIMIT ?`,
      boundedLimit,
    ).toArray().map((row) => ({
      recordedAt: new Date(row.recorded_at).toISOString(),
      accountRef: row.account_ref || null,
      httpStatus: row.http_status,
      semanticStatus: safeSemanticStatus(row.semantic_status, row.http_status),
      durationMs: row.duration_ms,
      tokenIn: row.token_in,
      tokenOut: row.token_out,
    }));
  }

  async statsSnapshot(): Promise<GatewayStats> {
    const row = this.ctx.storage.sql.exec<GatewayStatsRow>(
      `SELECT request_count,error_count,token_in,token_out,last_request_at
       FROM request_totals WHERE singleton=1`,
    ).one();
    return {
      totalRequestCount: row.request_count,
      totalErrorCount: row.error_count,
      totalTokenIn: row.token_in,
      totalTokenOut: row.token_out,
      lastRequestAt: row.last_request_at > 0 ? new Date(row.last_request_at).toISOString() : null,
    };
  }

  async resetRequestStats(): Promise<GatewayStats> {
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec(
        "UPDATE request_totals SET request_count=0,error_count=0,token_in=0,token_out=0,last_request_at=0 WHERE singleton=1",
      );
      this.ctx.storage.sql.exec("DELETE FROM account_request_stats");
      this.ctx.storage.sql.exec("DELETE FROM recorded_request_metrics");
      this.ctx.storage.sql.exec("DELETE FROM diagnostic_events");
      this.ctx.storage.sql.exec("DELETE FROM conversation_log");
      this.ctx.storage.sql.exec("DELETE FROM api_key_usage");
    });
    this.diagnosticWritesSincePrune = 0;
    this.metricWritesSincePrune = 0;
    this.apiKeyUsageWritesSincePrune = 0;
    return this.statsSnapshot();
  }

  async recordDiagnostic(input: DiagnosticInput): Promise<void> {
    const status = boundedInteger(input.status, 999);
    const diagnosticCode = safeDiagnosticIdentifier(input.code ?? "", 64, "");
    const level = status >= 500 || diagnosticCode.startsWith("terminal_error")
      ? "error"
      : status >= 400 || diagnosticCode.startsWith("terminal_cancel") ? "warn" : "info";
    let insertedDiagnostic = false;
    const nextDiagnosticPruneCount = this.diagnosticWritesSincePrune + 1;
    const pruneDiagnostics = nextDiagnosticPruneCount >= DIAGNOSTIC_PRUNE_INTERVAL;
    this.ctx.storage.transactionSync(() => {
      insertedDiagnostic = this.ctx.storage.sql.exec(
        `INSERT INTO diagnostic_events(request_id,at,level,method,path,status,duration_ms,code)
         VALUES(?,?,?,?,?,?,?,?)`,
        safeDiagnosticIdentifier(input.requestId, 64),
        Date.now(),
        level,
        safeDiagnosticMethod(input.method),
        safeDiagnosticPath(input.path),
        status,
        boundedInteger(input.durationMs, MAX_DIAGNOSTIC_DURATION_MS),
        diagnosticCode,
      ).rowsWritten > 0;
      if (pruneDiagnostics) {
        this.ctx.storage.sql.exec(
          `DELETE FROM diagnostic_events WHERE sequence NOT IN
           (SELECT sequence FROM diagnostic_events ORDER BY sequence DESC LIMIT ?)`,
          MAX_DIAGNOSTIC_RECORDS,
        );
      }
    });
    if (insertedDiagnostic) this.diagnosticWritesSincePrune = pruneDiagnostics ? 0 : nextDiagnosticPruneCount;
  }

  async listDiagnostics(limit = 100): Promise<DiagnosticRecord[]> {
    const boundedLimit = Math.max(1, Math.min(MAX_DIAGNOSTIC_RECORDS, Math.trunc(limit) || 100));
    return this.ctx.storage.sql.exec<DiagnosticRow>(
      `SELECT request_id,at,level,method,path,status,duration_ms,code
       FROM diagnostic_events ORDER BY sequence DESC LIMIT ?`,
      boundedLimit,
    ).toArray().map((row) => ({
      id: row.request_id,
      at: new Date(row.at).toISOString(),
      level: row.level === "error" ? "error" : row.level === "warn" ? "warn" : "info",
      method: row.method,
      path: row.path,
      status: row.status,
      durationMs: row.duration_ms,
      code: row.code,
    }));
  }

  async login(password: string, address: string): Promise<
    | { ok: true; token: string; mustChangePassword: boolean }
    | { ok: false; error: "LOGIN_RATE_LIMITED" | "INVALID_ADMIN_PASSWORD" }
  > {
    await this.ensureAdmin();
    const now = Date.now();
    const failure = this.ctx.storage.sql.exec<{ failures: number; blocked_until: number }>(
      "SELECT failures,blocked_until FROM login_failures WHERE address = ?",
      address,
    ).toArray()[0];
    // Never lock the legitimate administrator out after they have changed the
    // password.  The old implementation rejected every attempt while the IP
    // was blocked *before* checking the credential, so a correct password was
    // indistinguishable from a brute-force attempt for up to 15 minutes.
    // Verify once, then apply the lockout only to invalid credentials.
    const validPassword = await verifyPassword(this.meta("admin_password") ?? "", password);
    if (!validPassword) {
      if (failure && failure.blocked_until > now) return { ok: false, error: "LOGIN_RATE_LIMITED" };
      const failures = (failure?.failures ?? 0) + 1;
      const blockedUntil = failures >= 5 ? now + Math.min(15 * 60_000, 30_000 * 2 ** (failures - 5)) : 0;
      this.ctx.storage.sql.exec(
        "INSERT INTO login_failures(address,failures,blocked_until) VALUES(?,?,?) ON CONFLICT(address) DO UPDATE SET failures=excluded.failures,blocked_until=excluded.blocked_until",
        address,
        failures,
        blockedUntil,
      );
      return { ok: false, error: "INVALID_ADMIN_PASSWORD" };
    }

    this.ctx.storage.sql.exec("DELETE FROM login_failures WHERE address = ?", address);
    const token = randomToken();
    this.ctx.storage.sql.exec(
      "INSERT INTO admin_sessions(token_hash,expires_at) VALUES(?,?)",
      await sha256(token),
      now + 24 * 60 * 60_000,
    );
    return { ok: true, token, mustChangePassword: this.meta("must_change_password") === "true" };
  }

  async session(rawToken: string): Promise<{ authenticated: boolean; mustChangePassword: boolean }> {
    await this.ensureAdmin();
    if (!rawToken) return { authenticated: false, mustChangePassword: this.meta("must_change_password") === "true" };
    const now = Date.now();
    this.ctx.storage.sql.exec("DELETE FROM admin_sessions WHERE expires_at <= ?", now);
    const found = this.ctx.storage.sql.exec<{ found: number }>(
      "SELECT 1 AS found FROM admin_sessions WHERE token_hash = ? AND expires_at > ?",
      await sha256(rawToken),
      now,
    ).toArray()[0];
    return { authenticated: found?.found === 1, mustChangePassword: this.meta("must_change_password") === "true" };
  }

  async logout(rawToken: string): Promise<void> {
    if (rawToken) this.ctx.storage.sql.exec("DELETE FROM admin_sessions WHERE token_hash = ?", await sha256(rawToken));
  }

  async changePassword(rawToken: string, currentPassword: string, newPassword: string): Promise<ChangePasswordResult> {
    await this.ensureAdmin();
    // The bootstrap password proves identity only at login. First-run state is
    // not an authorization bypass: every password mutation must present a
    // live HttpOnly session issued by `login()`.
    const session = await this.session(rawToken);
    if (!session.authenticated) return { ok: false, error: "ADMIN_SESSION_REQUIRED" };
    if (newPassword.length < 8) return { ok: false, error: "PASSWORD_TOO_SHORT" };
    if (!(await verifyPassword(this.meta("admin_password") ?? "", currentPassword))) return { ok: false, error: "INVALID_ADMIN_PASSWORD" };
    this.setMeta("admin_password", await passwordRecord(newPassword));
    this.setMeta("must_change_password", "false");
    this.ctx.storage.sql.exec("DELETE FROM admin_sessions");
    return { ok: true };
  }

  async createOAuthState(): Promise<{ state: string; verifier: string; challenge: string }> {
    const state = randomToken();
    const verifier = randomToken(48);
    const challenge = await sha256(verifier);
    const now = Date.now();
    this.ctx.storage.sql.exec("DELETE FROM oauth_states WHERE created_at < ?", now - 10 * 60_000);
    this.ctx.storage.sql.exec(
      "INSERT INTO oauth_states(state_hash,verifier_cipher,created_at) VALUES(?,?,?)",
      await sha256(state),
      await encryptJSON({ verifier }, this.env.DATA_ENCRYPTION_KEY),
      now,
    );
    return { state, verifier, challenge };
  }

  async consumeOAuthState(state: string): Promise<string> {
    const hash = await sha256(state);
    const row = this.ctx.storage.sql.exec<{ verifier_cipher: string; created_at: number }>(
      "DELETE FROM oauth_states WHERE state_hash = ? RETURNING verifier_cipher,created_at",
      hash,
    ).toArray()[0];
    if (!row || Date.now() - row.created_at > 10 * 60_000) throw new Error("OAUTH_STATE_INVALID");
    return (await decryptJSON<{ verifier: string }>(row.verifier_cipher, this.env.DATA_ENCRYPTION_KEY)).verifier;
  }

  async upsertAccount(token: OAuthTokenSet, resetHealth = true): Promise<PublicAccount> {
    if (!token.oid && !token.email) throw new Error("MICROSOFT_TOKEN_IDENTITY_MISSING");
    const credentialCipher = await encryptJSON(token, this.env.DATA_ENCRYPTION_KEY);
    const keyIdentity = token.oid || token.email;
    const now = Date.now();
    const stored = this.ctx.storage.transactionSync(() => {
      const existing = this.ctx.storage.sql.exec<{
        id: string;
        sequence_no: number;
        credential_revision: number;
        credential_kv_key: string;
        token_cipher: string;
        egress_type: string;
      }>(
        `SELECT id,sequence_no,credential_revision,credential_kv_key,token_cipher,egress_type FROM accounts
         WHERE id=? OR email=? ORDER BY CASE WHEN id=? THEN 0 ELSE 1 END LIMIT 1`,
        token.oid,
        token.email,
        token.oid,
      ).toArray()[0];
      const count = this.ctx.storage.sql.exec<{ count: number }>("SELECT COUNT(*) AS count FROM accounts").one().count;
      const maxAccounts = Math.max(1, Number.parseInt(this.env.MAX_ACCOUNTS || "1", 10) || 1);
      if (!existing && count >= maxAccounts) throw new Error("ACCOUNT_LIMIT_REACHED");
      const id = existing?.id || keyIdentity;
      const pendingDeletion = this.ctx.storage.sql.exec<{ kv_key: string }>(
        "SELECT kv_key FROM credential_mirror_deletions WHERE account_id=?",
        id,
      ).toArray()[0];
      const sequence = existing?.sequence_no || this.nextAccountSequence();
      const revision = (existing?.credential_revision ?? 0) + 1;
      const kvKey = existing?.credential_kv_key
        || (existing?.token_cipher.startsWith("kv:") ? existing.token_cipher.slice(3) : "")
        || pendingDeletion?.kv_key
        || `account-credential:${randomToken(24)}`;
      // The AES-GCM ciphertext and its pending mirror job commit atomically.
      // No request can observe metadata that points only at eventually-
      // consistent KV storage.
      this.ctx.storage.sql.exec(
        `INSERT INTO accounts(id,email,display_name,expires_at,updated_at,token_cipher,credential_revision,credential_kv_key,sequence_no)
         VALUES(?,?,?,?,?,?,?,?,?)
         ON CONFLICT(id) DO UPDATE SET email=excluded.email,display_name=excluded.display_name,
         expires_at=excluded.expires_at,updated_at=excluded.updated_at,token_cipher=excluded.token_cipher,
         credential_revision=excluded.credential_revision,credential_kv_key=excluded.credential_kv_key`,
        id,
        token.email,
        token.displayName,
        token.expiresAt,
        now,
        credentialCipher,
        revision,
        kvKey,
        sequence,
      );
      this.ctx.storage.sql.exec(
        `INSERT INTO credential_mirror_queue(account_id,kv_key,revision,attempt_count,next_attempt_at,updated_at)
         VALUES(?,?,?,0,0,?) ON CONFLICT(account_id) DO UPDATE SET
         kv_key=excluded.kv_key,revision=excluded.revision,attempt_count=0,next_attempt_at=0,updated_at=excluded.updated_at`,
        id,
        kvKey,
        revision,
        now,
      );
      this.ctx.storage.sql.exec("DELETE FROM credential_mirror_deletions WHERE account_id=?", id);
      // Commit initial routing ownership with the account metadata, before
      // any eventually-consistent mirror I/O yields this Durable Object turn.
      this.ensureActiveAccountRoute();
      return { id, sequence, revision, egress: this.safeEgress(existing?.egress_type) };
    });
    await this.armCredentialMirrorRetry();
    await this.enqueueCredentialMirrorOperation(stored.id, () => this.flushCredentialMirror(stored.id));
    await this.scheduleNextAlarm();
    const id = stored.id;
    const sequence = stored.sequence;
    if (resetHealth) await this.reportAccountSuccess(id, true);
    this.ensureActiveAccountRoute();
    return this.publicAccount({
      id,
      email: token.email,
      display_name: token.displayName,
      expires_at: token.expiresAt,
      updated_at: now,
      token_cipher: "",
      credential_revision: stored.revision,
      credential_kv_key: "",
      sequence_no: sequence,
      egress_type: stored.egress,
      health_state: "healthy",
      cooldown_until: 0,
      failure_kind: "",
      request_count: 0,
      error_count: 0,
      token_in: 0,
      token_out: 0,
      last_request_at: 0,
    });
  }

  async activateAccount(id: string): Promise<boolean> {
    const accountId = id.trim();
    if (!accountId) return false;
    const found = this.ctx.storage.sql.exec<{ found: number }>(
      "SELECT 1 AS found FROM accounts WHERE id=?",
      accountId,
    ).toArray()[0];
    if (!found || !this.accountAvailabilityRow(accountId).available) return false;
    // Manual activation also records the operator's preferred main account.
    this.setMeta("preferred_account_id", accountId);
    this.setMeta("preferred_displaced", "0");
    const route = this.activeAccountRoute();
    if (route.accountId === accountId) {
      this.setMeta("auto_route_disabled", "0");
      return true;
    }
    this.storeActiveAccountRoute(route, { accountId, epoch: route.epoch + 1 });
    // Re-enable auto-routing when an account is manually activated.
    this.setMeta("auto_route_disabled", "0");
    await this.scheduleNextAlarm();
    return true;
  }

  /**
   * Cancel the default active account and disable automatic routing. No
   * account will be auto-selected for new requests until the operator
   * manually activates one. Returns true if the state changed.
   */
  async deactivateAccount(): Promise<boolean> {
    const route = this.activeAccountRoute();
    const wasDisabled = this.meta("auto_route_disabled") === "1";
    if (!route.accountId && wasDisabled) return false;
    this.setMeta("auto_route_disabled", "1");
    this.setMeta("preferred_account_id", "");
    this.setMeta("preferred_displaced", "0");
    if (route.accountId) {
      this.storeActiveAccountRoute(route, { accountId: "", epoch: route.epoch + 1 });
    }
    await this.scheduleNextAlarm();
    return true;
  }

  /**
   * Returns true if auto-routing is currently disabled.
   */
  async isAutoRouteDisabled(): Promise<boolean> {
    return this.meta("auto_route_disabled") === "1";
  }

  /**
   * Atomically install a signed migration batch. Plaintext tokens exist only
   * in this RPC turn; SQLite and KV receive the same AES-GCM ciphertext used
   * by normal OAuth authorization. Imported accounts are ordered exactly as
   * supplied and only activeSequence owns the global route.
   */
  async importAccountMigration(
    migrationId: string,
    bodyHash: string,
    nonceHash: string,
    activeSequence: number,
    accounts: MigratedAccountInput[],
  ): Promise<AccountMigrationResult> {
    const now = Date.now();
    // Claim the nonce in its own committed transaction before encryption or
    // mutation. Even a later validation/storage failure cannot make the same
    // signed request usable again; a safe retry needs a fresh nonce and is
    // deduplicated independently by migrationId + bodyHash.
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec("DELETE FROM account_migration_nonces WHERE expires_at<=?", now);
      if (this.ctx.storage.sql.exec<{ found: number }>(
        "SELECT 1 AS found FROM account_migration_nonces WHERE nonce_hash=?",
        nonceHash,
      ).toArray()[0]) throw new Error("MIGRATION_REPLAY");
      this.ctx.storage.sql.exec(
        "INSERT INTO account_migration_nonces(nonce_hash,expires_at) VALUES(?,?)",
        nonceHash,
        now + 10 * 60_000,
      );
    });
    const priorReceipt = this.ctx.storage.sql.exec<{
      body_hash: string;
      imported_count: number;
      active_sequence: number;
    }>(
      "SELECT body_hash,imported_count,active_sequence FROM account_migration_receipts WHERE migration_id=?",
      migrationId,
    ).toArray()[0];
    if (priorReceipt) {
      if (priorReceipt.body_hash !== bodyHash) throw new Error("MIGRATION_ID_CONFLICT");
      return {
        migrationId,
        importedCount: priorReceipt.imported_count,
        activeSequence: priorReceipt.active_sequence,
        replayed: true,
      };
    }
    const prepared = await Promise.all(accounts.map(async (account) => ({
      ...account,
      cipher: await encryptJSON(account.token, this.env.DATA_ENCRYPTION_KEY),
    })));
    const stored = this.ctx.storage.transactionSync(() => {
      const receipt = this.ctx.storage.sql.exec<{
        body_hash: string;
        imported_count: number;
        active_sequence: number;
      }>(
        "SELECT body_hash,imported_count,active_sequence FROM account_migration_receipts WHERE migration_id=?",
        migrationId,
      ).toArray()[0];
      if (receipt) {
        if (receipt.body_hash !== bodyHash) throw new Error("MIGRATION_ID_CONFLICT");
        return {
          result: {
            migrationId,
            importedCount: receipt.imported_count,
            activeSequence: receipt.active_sequence,
            replayed: true,
          },
          mirrorIds: [] as string[],
        };
      }

      const maximum = Math.max(1, Number.parseInt(this.env.MAX_ACCOUNTS || "1", 10) || 1);
      const resolved: Array<{ id: string; existing: AccountRow | undefined }> = [];
      const claimed = new Set<string>();
      let newAccounts = 0;
      for (const account of prepared) {
        const existing = this.ctx.storage.sql.exec<AccountRow>(
          "SELECT * FROM accounts WHERE id=? OR lower(email)=lower(?) ORDER BY CASE WHEN id=? THEN 0 ELSE 1 END LIMIT 1",
          account.token.oid,
          account.token.email,
          account.token.oid,
        ).toArray()[0];
        const id = existing?.id || account.token.oid;
        if (claimed.has(id)) throw new Error("DUPLICATE_MIGRATION_ACCOUNT");
        claimed.add(id);
        if (!existing) newAccounts += 1;
        resolved.push({ id, existing });
      }
      const currentCount = this.ctx.storage.sql.exec<{ count: number }>("SELECT COUNT(*) AS count FROM accounts").one().count;
      if (currentCount + newAccounts > maximum) throw new Error("ACCOUNT_LIMIT_REACHED");

      // Put this complete batch first while preserving the relative order of
      // any pre-existing candidate-only accounts after it.
      this.ctx.storage.sql.exec("UPDATE accounts SET sequence_no=sequence_no+?", prepared.length);
      const mirrorIds: string[] = [];
      for (let index = 0; index < prepared.length; index += 1) {
        const account = prepared[index];
        const { id, existing } = resolved[index];
        const pendingDeletion = this.ctx.storage.sql.exec<{ kv_key: string }>(
          "SELECT kv_key FROM credential_mirror_deletions WHERE account_id=?",
          id,
        ).toArray()[0];
        const revision = (existing?.credential_revision ?? 0) + 1;
        const kvKey = existing?.credential_kv_key
          || (existing?.token_cipher.startsWith("kv:") ? existing.token_cipher.slice(3) : "")
          || pendingDeletion?.kv_key
          || `account-credential:${randomToken(24)}`;
        this.ctx.storage.sql.exec(
          `INSERT INTO accounts(id,email,display_name,expires_at,updated_at,token_cipher,credential_revision,credential_kv_key,sequence_no,egress_type)
           VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
           email=excluded.email,display_name=excluded.display_name,expires_at=excluded.expires_at,
           updated_at=excluded.updated_at,token_cipher=excluded.token_cipher,
           credential_revision=excluded.credential_revision,credential_kv_key=excluded.credential_kv_key,
           sequence_no=excluded.sequence_no,egress_type=excluded.egress_type`,
          id,
          account.token.email,
          account.token.displayName,
          account.token.expiresAt,
          now,
          account.cipher,
          revision,
          kvKey,
          index + 1,
          account.egress,
        );
        this.ctx.storage.sql.exec("DELETE FROM account_health WHERE account_id=?", id);
        this.ctx.storage.sql.exec("DELETE FROM upstream_gates WHERE account_id=?", id);
        this.ctx.storage.sql.exec("DELETE FROM upstream_gate_waiters WHERE account_id=?", id);
        this.ctx.storage.sql.exec(
          `INSERT INTO credential_mirror_queue(account_id,kv_key,revision,attempt_count,next_attempt_at,updated_at)
           VALUES(?,?,?,0,0,?) ON CONFLICT(account_id) DO UPDATE SET
           kv_key=excluded.kv_key,revision=excluded.revision,attempt_count=0,next_attempt_at=0,updated_at=excluded.updated_at`,
          id,
          kvKey,
          revision,
          now,
        );
        this.ctx.storage.sql.exec("DELETE FROM credential_mirror_deletions WHERE account_id=?", id);
        mirrorIds.push(id);
      }
      const activeId = resolved[activeSequence - 1]?.id ?? "";
      const route = this.activeAccountRoute();
      this.storeActiveAccountRoute(route, {
        accountId: activeId,
        epoch: route.epoch + (route.accountId === activeId ? 0 : 1),
      });
      const maximumSequence = this.ctx.storage.sql.exec<{ value: number }>(
        "SELECT COALESCE(MAX(sequence_no),0) AS value FROM accounts",
      ).one().value;
      this.setMeta("account_sequence_counter", String(maximumSequence));
      this.ctx.storage.sql.exec(
        `INSERT INTO account_migration_receipts(migration_id,body_hash,imported_count,active_sequence,completed_at)
         VALUES(?,?,?,?,?)`,
        migrationId,
        bodyHash,
        prepared.length,
        activeSequence,
        now,
      );
      return {
        result: { migrationId, importedCount: prepared.length, activeSequence, replayed: false },
        mirrorIds,
      };
    });

    if (stored.mirrorIds.length > 0) {
      await this.armCredentialMirrorRetry();
      for (const id of stored.mirrorIds) {
        await this.enqueueCredentialMirrorOperation(id, () => this.flushCredentialMirror(id));
      }
    }
    await this.scheduleNextAlarm();
    return stored.result;
  }

  async listAccounts(): Promise<PublicAccount[]> {
    this.ensureActiveAccountRoute();
    return this.ctx.storage.sql.exec<AccountRow>(
      `SELECT a.id,a.email,a.display_name,a.expires_at,a.updated_at,'' AS token_cipher,
       0 AS credential_revision,'' AS credential_kv_key,a.sequence_no,a.egress_type,
       COALESCE(h.state,'healthy') AS health_state,COALESCE(h.cooldown_until,0) AS cooldown_until,
       COALESCE(h.failure_kind,'') AS failure_kind,
       COALESCE(s.request_count,0) AS request_count,COALESCE(s.error_count,0) AS error_count,
       COALESCE(s.token_in,0) AS token_in,COALESCE(s.token_out,0) AS token_out,
       COALESCE(s.last_request_at,0) AS last_request_at
       FROM accounts a LEFT JOIN account_health h ON h.account_id=a.id
       LEFT JOIN account_request_stats s ON s.account_id=a.id ORDER BY a.sequence_no,a.id`,
    ).toArray().map((row) => this.publicAccount(row));
  }

  /**
   * Read the account table and aggregate request totals inside one Durable
   * Object invocation.  The admin dashboard polls this endpoint as a single
   * view; keeping the two reads in one RPC avoids fanning a hot TenantState
   * object out into concurrent requests while preserving the existing JSON
   * shape at the Worker boundary.
   */
  async accountsSnapshot(): Promise<{ accounts: PublicAccount[]; totals: GatewayStats }> {
    const accounts = await this.listAccounts();
    const totals = await this.statsSnapshot();
    return { accounts, totals };
  }

  async deleteAccount(id: string): Promise<boolean> {
    const row = this.ctx.storage.sql.exec<{ token_cipher: string; credential_kv_key: string; sequence_no: number }>(
      "SELECT token_cipher,credential_kv_key,sequence_no FROM accounts WHERE id = ?",
      id,
    ).toArray()[0];
    if (!row) return false;
    const key = row.credential_kv_key || (row.token_cipher.startsWith("kv:")
      ? row.token_cipher.slice(3)
      : `account-credential:${randomToken(24)}`);
    const deleted = this.ctx.storage.transactionSync(() => {
      const result = this.ctx.storage.sql.exec("DELETE FROM accounts WHERE id = ?", id);
      if (result.rowsWritten === 0) return false;
      this.ctx.storage.sql.exec("DELETE FROM account_health WHERE account_id=?", id);
      this.ctx.storage.sql.exec("DELETE FROM upstream_gates WHERE account_id=?", id);
      this.ctx.storage.sql.exec("DELETE FROM upstream_gate_waiters WHERE account_id=?", id);
      this.ctx.storage.sql.exec("DELETE FROM account_request_stats WHERE account_id=?", id);
      this.ctx.storage.sql.exec("DELETE FROM credential_mirror_queue WHERE account_id=?", id);
      const active = this.activeAccountRoute();
      if (active.accountId === id) {
        const replacement = this.orderedAvailableAccounts(row.sequence_no)[0];
        this.storeActiveAccountRoute(active, { accountId: replacement?.id ?? "", epoch: active.epoch + 1 });
      }
      this.ctx.storage.sql.exec(
        `INSERT INTO credential_mirror_deletions(account_id,kv_key,attempt_count,next_attempt_at,updated_at)
         VALUES(?,?,0,0,?) ON CONFLICT(account_id) DO UPDATE SET
         kv_key=excluded.kv_key,attempt_count=0,next_attempt_at=0,updated_at=excluded.updated_at`,
        id,
        key,
        Date.now(),
      );
      return true;
    });
    if (!deleted) return false;
    await this.armCredentialMirrorRetry();
    await this.enqueueCredentialMirrorOperation(id, () => this.flushCredentialDeletion(id));
    await this.scheduleNextAlarm();
    return true;
  }

  private async readAccountToken(id: string): Promise<OAuthTokenSet | null> {
    const row = this.ctx.storage.sql.exec<AccountRow>("SELECT * FROM accounts WHERE id = ?", id).toArray()[0];
    if (!row) return null;
    if (row.token_cipher.startsWith("kv:")) {
      const legacyReference = row.token_cipher;
      const legacyKey = legacyReference.slice(3);
      const encrypted = await this.readLegacyAccountCredential(legacyKey);
      if (!encrypted) throw new Error("ACCOUNT_CREDENTIAL_MIRROR_UNAVAILABLE");
      const token = await this.decryptAccountCredential(encrypted, row);
      const migrated = this.ctx.storage.transactionSync(() => {
        const current = this.ctx.storage.sql.exec<{ token_cipher: string; credential_revision: number }>(
          "SELECT token_cipher,credential_revision FROM accounts WHERE id=?",
          row.id,
        ).toArray()[0];
        if (!current || current.token_cipher !== legacyReference) return false;
        this.ctx.storage.sql.exec(
          `UPDATE accounts SET token_cipher=?,credential_revision=?,credential_kv_key=?
           WHERE id=? AND token_cipher=?`,
          encrypted,
          Math.max(1, current.credential_revision),
          legacyKey,
          row.id,
          legacyReference,
        );
        this.ctx.storage.sql.exec("DELETE FROM credential_mirror_deletions WHERE account_id=?", row.id);
        return true;
      });
      return migrated ? token : this.readAccountToken(row.id);
    }

    const token = await this.decryptAccountCredential(row.token_cipher, row);
    if ((row.credential_revision ?? 0) <= 0 || !row.credential_kv_key) {
      // Credentials from releases predating the mirror queue already contain
      // an authoritative AES-GCM ciphertext. Preserve it and add an encrypted
      // KV backup without ever replacing it with a KV-only pointer.
      const kvKey = row.credential_kv_key || `account-credential:${randomToken(24)}`;
      const migrated = this.ctx.storage.transactionSync(() => {
        const current = this.ctx.storage.sql.exec<{ token_cipher: string; credential_revision: number }>(
          "SELECT token_cipher,credential_revision FROM accounts WHERE id=?",
          row.id,
        ).toArray()[0];
        if (!current || current.token_cipher !== row.token_cipher) return false;
        const revision = Math.max(1, current.credential_revision);
        this.ctx.storage.sql.exec(
          "UPDATE accounts SET credential_revision=?,credential_kv_key=? WHERE id=? AND token_cipher=?",
          revision,
          kvKey,
          row.id,
          row.token_cipher,
        );
        this.ctx.storage.sql.exec(
          `INSERT INTO credential_mirror_queue(account_id,kv_key,revision,attempt_count,next_attempt_at,updated_at)
           VALUES(?,?,?,0,0,?) ON CONFLICT(account_id) DO UPDATE SET
           kv_key=excluded.kv_key,revision=excluded.revision,attempt_count=0,next_attempt_at=0,updated_at=excluded.updated_at`,
          row.id,
          kvKey,
          revision,
          Date.now(),
        );
        return true;
      });
      if (!migrated) return this.readAccountToken(row.id);
      await this.armCredentialMirrorRetry();
      await this.enqueueCredentialMirrorOperation(row.id, () => this.flushCredentialMirror(row.id));
      await this.scheduleNextAlarm();
    }
    return token;
  }

  async getAccountToken(id = ""): Promise<OAuthTokenSet | null> {
    const route = this.ensureActiveAccountRoute();
    const accountId = id.trim() || route.accountId;
    if (!accountId) return null;
    const found = this.ctx.storage.sql.exec<{ found: number }>("SELECT 1 AS found FROM accounts WHERE id=?", accountId).toArray()[0];
    if (!found) return null;
    if (accountId !== route.accountId) throw new Error("ACCOUNT_NOT_ACTIVE");
    const token = await this.readAccountToken(accountId);
    if (this.activeAccountRoute().accountId !== accountId) throw new Error("ACCOUNT_NOT_ACTIVE");
    return token;
  }

  async ensureValidAccount(id = "", forceRefresh = false): Promise<OAuthTokenSet | null> {
    const route = this.ensureActiveAccountRoute();
    const accountId = id.trim() || route.accountId;
    if (!accountId) return null;
    if (accountId !== route.accountId) throw new Error("ACCOUNT_NOT_ACTIVE");
    const current = await this.readAccountToken(accountId);
    if (this.activeAccountRoute().accountId !== accountId) throw new Error("ACCOUNT_NOT_ACTIVE");
    if (!current || (!forceRefresh && current.expiresAt > Date.now() + ACTIVE_TOKEN_REFRESH_ADVANCE_MS)) return current;
    let refresh = this.refreshInFlight.get(accountId);
    if (!refresh) {
      refresh = (async () => {
        // Re-read after winning the single-flight slot in case a preceding
        // request refreshed while this RPC was queued.
        if (this.activeAccountRoute().accountId !== accountId) throw new Error("ACCOUNT_NOT_ACTIVE");
        const latest = await this.readAccountToken(accountId);
        if (!latest) throw new Error("NO_ACCOUNT");
        if (!forceRefresh && latest.expiresAt > Date.now() + ACTIVE_TOKEN_REFRESH_ADVANCE_MS) {
          this.clearTokenRefreshRetry(accountId);
          await this.scheduleNextAlarm();
          return latest;
        }
        let fresh: OAuthTokenSet;
        try {
          fresh = await refreshToken(this.env, latest);
        } catch (cause) {
          const disposition = classifyAccountFailure(cause);
          if (!disposition || disposition.kind === "transient" || disposition.kind === "rate_limit") {
            await this.deferTokenRefresh(accountId);
          }
          throw cause;
        }
        // A failure on another in-flight request may have switched the route
        // while Microsoft was refreshing. Never persist or return credentials
        // for an account that has since gone to sleep.
        if (this.activeAccountRoute().accountId !== accountId) throw new Error("ACCOUNT_NOT_ACTIVE");
        await this.upsertAccount(fresh, false);
        this.clearTokenRefreshRetry(accountId);
        await this.scheduleNextAlarm();
        return fresh;
      })().finally(() => { this.refreshInFlight.delete(accountId); });
      this.refreshInFlight.set(accountId, refresh);
    }
    return refresh;
  }

  async refreshActiveAccount(id = ""): Promise<PublicAccount | null> {
    const route = this.ensureActiveAccountRoute();
    const accountId = id.trim() || route.accountId;
    if (!accountId) return null;
    if (accountId !== route.accountId) throw new Error("ACCOUNT_NOT_ACTIVE");
    const token = await this.ensureValidAccount(accountId, true);
    if (!token) return null;
    return (await this.listAccounts()).find((account) => account.id === accountId) ?? null;
  }

  private publicAccount(row: AccountRow): PublicAccount {
    const now = Date.now();
    const active = this.activeAccountRoute().accountId === row.id;
    const health = row.health_state === "isolated"
      ? "isolated"
      : (row.cooldown_until ?? 0) > now
        ? "cooldown"
        : "healthy";
    const failureKind = ["rate_limit", "transient", "auth", "permanent", "model_permission"].includes(row.failure_kind ?? "")
      ? row.failure_kind as PublicAccount["failureKind"]
      : "";
    const refresh = active ? this.activeTokenRefreshSchedule(now) : null;
    const tokenState: PublicAccount["tokenState"] = health === "isolated"
      ? failureKind === "auth" ? "auth_failed" : "isolated"
      : !active
      ? "standby"
      : refresh?.retryScheduled
        ? "retry_scheduled"
        : row.expires_at <= now + ACTIVE_TOKEN_REFRESH_ADVANCE_MS
          ? "refresh_due"
          : "valid";
    return {
      id: row.id,
      email: row.email,
      displayName: row.display_name,
      sequence: row.sequence_no,
      egress: this.safeEgress(row.egress_type),
      active,
      preferred: this.preferredAccountId() === row.id,
      quotaRemaining: this.ctx.storage.sql.exec<{ remaining: number }>(
        "SELECT remaining FROM account_quota WHERE account_id=? LIMIT 1", row.id,
      ).toArray()[0]?.remaining ?? null,
      quotaUpdatedAt: (() => {
        const updated = this.ctx.storage.sql.exec<{ updated_at: number }>(
          "SELECT updated_at FROM account_quota WHERE account_id=? LIMIT 1", row.id,
        ).toArray()[0]?.updated_at;
        return updated ? new Date(updated).toISOString() : null;
      })(),
      isolated: !active,
      status: health === "isolated" ? "isolated" : health === "cooldown" ? "cooldown" : row.expires_at > now ? "online" : "expired",
      tokenState,
      refreshScheduledAt: refresh ? new Date(refresh.at).toISOString() : null,
      health,
      cooldownUntil: health === "cooldown" ? new Date(row.cooldown_until ?? 0).toISOString() : null,
      failureKind,
      requestCount: row.request_count ?? 0,
      errorCount: row.error_count ?? 0,
      tokenIn: row.token_in ?? 0,
      tokenOut: row.token_out ?? 0,
      lastRequestAt: (row.last_request_at ?? 0) > 0 ? new Date(row.last_request_at).toISOString() : null,
      expiresAt: new Date(row.expires_at).toISOString(),
      updatedAt: new Date(row.updated_at).toISOString(),
    };
  }

  private safeEgress(value: string | undefined): AccountEgress {
    return value === "relay5" || value === "relay7" ? value : "direct";
  }

  private auditAPIKey(keyId: string, action: string, detail = ""): void {
    try {
      const row = this.ctx.storage.sql.exec<{ name: string }>(
        "SELECT name FROM api_keys WHERE id=? LIMIT 1", keyId,
      ).toArray()[0];
      this.ctx.storage.sql.exec(
        "INSERT INTO api_key_audit(key_id,key_name,action,detail,created_at) VALUES(?,?,?,?,?)",
        keyId, row?.name ?? "", action, detail.slice(0, 500), Date.now(),
      );
      this.ctx.storage.sql.exec(
        "DELETE FROM api_key_audit WHERE id NOT IN (SELECT id FROM api_key_audit ORDER BY id DESC LIMIT 1000)",
      );
    } catch { /* audit must never break key management */ }
  }

  async listAPIKeyAudit(limit = 100): Promise<Array<{ id: number; keyId: string; keyName: string; action: string; detail: string; createdAt: number }>> {
    const bounded = Math.max(1, Math.min(500, Math.floor(limit) || 100));
    return this.ctx.storage.sql.exec<{ id: number; keyId: string; keyName: string; action: string; detail: string; createdAt: number }>(
      `SELECT id,key_id AS keyId,key_name AS keyName,action,detail,created_at AS createdAt
       FROM api_key_audit ORDER BY id DESC LIMIT ?`,
      bounded,
    ).toArray();
  }

  async createAPIKey(name: string, days: number): Promise<{ key: string; record: APIKeyRow }> {
    const normalizedName = typeof name === "string" ? name.trim() : "";
    if (!normalizedName || normalizedName.length > MAX_API_KEY_NAME_CHARACTERS) throw new Error("INVALID_API_KEY_NAME");
    if (!Number.isInteger(days) || days < 0 || days > MAX_API_KEY_VALIDITY_DAYS) throw new Error("INVALID_API_KEY_DAYS");
    const raw = `m365_${randomToken(32)}`;
    const now = Date.now();
    const record: APIKeyRow = {
      id: crypto.randomUUID(),
      name: normalizedName,
      prefix: raw.slice(0, 14),
      created_at: now,
      last_used_at: 0,
      expires_at: days > 0 ? now + days * 86_400_000 : 0,
      revoked: 0,
      paused: 0,
      paused_at: 0,
      pause_reason: "",
      note: "",
      last_error_at: 0,
      last_error_code: "",
    };
    this.ctx.storage.sql.exec(
      "INSERT INTO api_keys(id,name,prefix,key_hash,created_at,expires_at,revoked) VALUES(?,?,?,?,?,?,0)",
      record.id,
      record.name,
      record.prefix,
      await sha256(raw),
      record.created_at,
      record.expires_at,
    );
    this.auditAPIKey(record.id, "create", days > 0 ? `有效期 ${days} 天` : "永久有效");
    return { key: raw, record };
  }

  async listAPIKeys(): Promise<APIKeyListRow[]> {
    const now = Date.now();
    const today = shanghaiDateStr(now);
    const weekStart = shanghaiDateStr(now - 6 * 86_400_000);
    const prevWeekStart = shanghaiDateStr(now - 13 * 86_400_000);
    const prevMonthStart = shanghaiDateStr(now - 30 * 86_400_000);
    const rows = this.ctx.storage.sql.exec<APIKeyListRow>(
      `SELECT k.id,k.name,k.prefix,k.created_at,k.last_used_at,k.expires_at,k.revoked,
              k.paused,k.paused_at,k.pause_reason,k.note,k.last_error_at,k.last_error_code,
              k.personality_slug,k.rate_limit_rpm,
              COALESCE(SUM(CASE WHEN u.date_str=? THEN u.request_count END),0) AS today_requests,
              COALESCE(SUM(CASE WHEN u.date_str=? THEN u.token_in END),0) AS today_token_in,
              COALESCE(SUM(CASE WHEN u.date_str=? THEN u.token_out END),0) AS today_token_out,
              COALESCE(SUM(CASE WHEN u.date_str=? THEN u.error_count END),0) AS today_errors,
              COALESCE(SUM(CASE WHEN u.date_str>=? THEN u.request_count END),0) AS week_requests,
              COALESCE(SUM(CASE WHEN u.date_str>=? THEN u.token_in END),0) AS week_token_in,
              COALESCE(SUM(CASE WHEN u.date_str>=? THEN u.token_out END),0) AS week_token_out,
              COALESCE(SUM(CASE WHEN u.date_str>=? THEN u.error_count END),0) AS week_errors,
              COALESCE(SUM(CASE WHEN u.date_str>=? AND u.date_str<? THEN u.request_count END),0) AS prev_week_requests,
              COALESCE(SUM(CASE WHEN u.date_str>=? AND u.date_str<? THEN u.request_count END),0) AS prev_month_requests
       FROM api_keys k LEFT JOIN api_key_usage u ON u.key_id=k.id AND u.date_str>=?
       GROUP BY k.id ORDER BY k.created_at DESC`,
      today, today, today, today,
      weekStart, weekStart, weekStart, weekStart,
      prevWeekStart, weekStart,
      prevMonthStart, today,
      prevMonthStart,
    ).toArray();
    for (const row of rows) {
      row.anomaly = "";
      if (row.revoked || row.paused) continue;
      const prevDailyAvg = row.prev_week_requests / 7;
      if (row.today_requests >= 20 && row.today_requests > Math.max(50, prevDailyAvg * 3)) {
        row.anomaly = `今日请求 ${row.today_requests} 次，远高于此前日均 ${prevDailyAvg.toFixed(1)} 次`;
      } else if (
        row.today_requests >= 5
        && row.prev_month_requests === 0
        && row.created_at < now - 30 * 86_400_000
      ) {
        row.anomaly = "长期未使用后今日突然被使用";
      }
    }
    return rows;
  }

  async revokeAPIKey(id: string): Promise<boolean> {
    const changed = this.ctx.storage.sql.exec(
      "UPDATE api_keys SET revoked=1,paused=0,paused_at=0,pause_reason='' WHERE id=? AND revoked=0", id,
    ).rowsWritten > 0;
    if (changed) this.auditAPIKey(id, "revoke");
    return changed || this.ctx.storage.sql.exec<{ found: number }>(
      "SELECT 1 AS found FROM api_keys WHERE id=? LIMIT 1", id,
    ).toArray().length > 0;
  }

  async deleteAPIKey(id: string): Promise<boolean> {
    const exists = this.ctx.storage.sql.exec<{ found: number }>(
      "SELECT 1 AS found FROM api_keys WHERE id=? LIMIT 1", id,
    ).toArray().length > 0;
    if (!exists) return false;
    this.auditAPIKey(id, "delete", "硬删除（含用量/对话记录）");
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec("DELETE FROM api_key_usage WHERE key_id=?", id);
      this.ctx.storage.sql.exec("DELETE FROM api_key_rate_windows WHERE key_id=?", id);
      this.ctx.storage.sql.exec("DELETE FROM conversation_log WHERE key_id=?", id);
      this.ctx.storage.sql.exec("DELETE FROM request_dedup WHERE key_id=?", id);
      this.ctx.storage.sql.exec("DELETE FROM api_keys WHERE id=?", id);
    });
    return true;
  }

  /** Partial update: only fields present in the patch are touched. */
  async updateAPIKey(id: string, patch: APIKeyPatch): Promise<boolean> {
    const row = this.ctx.storage.sql.exec<{ revoked: number; paused: number }>(
      "SELECT revoked,paused FROM api_keys WHERE id=? LIMIT 1", id,
    ).toArray()[0];
    if (!row) return false;
    const changes: string[] = [];
    const sets: string[] = [];
    const values: Array<string | number> = [];
    if (patch.name !== undefined) {
      const name = patch.name.trim();
      if (!name || name.length > MAX_API_KEY_NAME_CHARACTERS) throw new Error("INVALID_API_KEY_NAME");
      sets.push("name=?"); values.push(name); changes.push(`改名为 ${name}`);
    }
    if (patch.note !== undefined) {
      const note = patch.note.trim().slice(0, MAX_API_KEY_NOTE_CHARACTERS);
      sets.push("note=?"); values.push(note); changes.push(note ? `备注：${note}` : "清空备注");
    }
    const touchesState = patch.days !== undefined || patch.personalitySlug !== undefined
      || patch.rateLimitRpm !== undefined || patch.paused !== undefined;
    if (row.revoked && touchesState) throw new Error("INVALID_API_KEY_STATE");
    if (patch.days !== undefined) {
      if (!Number.isInteger(patch.days) || patch.days < 0 || patch.days > MAX_API_KEY_VALIDITY_DAYS) {
        throw new Error("INVALID_API_KEY_DAYS");
      }
      sets.push("expires_at=?");
      values.push(patch.days > 0 ? Date.now() + patch.days * 86_400_000 : 0);
      changes.push(patch.days > 0 ? `有效期改为 ${patch.days} 天` : "有效期改为永久");
    }
    if (patch.personalitySlug !== undefined) {
      const slug = patch.personalitySlug.trim();
      if (slug) {
        const exists = this.ctx.storage.sql.exec(
          "SELECT 1 FROM personalities WHERE slug=? LIMIT 1", slug,
        ).toArray().length > 0;
        if (!exists) throw new Error("INVALID_API_KEY_PERSONALITY");
      }
      sets.push("personality_slug=?"); values.push(slug);
      changes.push(slug ? `绑定人格 ${slug}` : "取消人格绑定");
    }
    if (patch.rateLimitRpm !== undefined) {
      if (!Number.isFinite(patch.rateLimitRpm)) throw new Error("INVALID_API_KEY_RATE_LIMIT");
      const limit = Math.max(0, Math.min(10_000, Math.floor(patch.rateLimitRpm)));
      sets.push("rate_limit_rpm=?"); values.push(limit);
      changes.push(limit > 0 ? `限速 ${limit}/min` : "取消限速");
    }
    let action = "update";
    if (patch.paused !== undefined) {
      if (patch.paused) {
        const reason = (patch.pauseReason ?? "").trim().slice(0, MAX_API_KEY_NOTE_CHARACTERS);
        sets.push("paused=1", "paused_at=?", "pause_reason=?");
        values.push(Date.now(), reason);
        action = "pause";
        changes.push(reason ? `暂停：${reason}` : "暂停");
      } else {
        sets.push("paused=0", "paused_at=0", "pause_reason=''");
        action = "resume";
        changes.push("恢复使用");
      }
    }
    if (sets.length === 0) return true;
    this.ctx.storage.sql.exec(`UPDATE api_keys SET ${sets.join(",")} WHERE id=?`, ...values, id);
    this.auditAPIKey(id, action, changes.join("；"));
    return true;
  }

  async bulkAPIKeys(ids: string[], action: "pause" | "resume" | "revoke", reason = ""): Promise<{ updated: number; failed: string[] }> {
    const unique = [...new Set(ids.map((value) => value.trim()).filter(Boolean))].slice(0, 200);
    let updated = 0;
    const failed: string[] = [];
    for (const id of unique) {
      try {
        const ok = action === "revoke"
          ? await this.revokeAPIKey(id)
          : await this.updateAPIKey(id, action === "pause" ? { paused: true, pauseReason: reason } : { paused: false });
        if (ok) updated += 1; else failed.push(id);
      } catch {
        failed.push(id);
      }
    }
    return { updated, failed };
  }

  async createPersonality(name: string, slug: string, systemPrompt: string): Promise<{ id: string; name: string; slug: string; createdAt: number }> {
    const normalizedName = typeof name === "string" ? name.trim() : "";
    const normalizedSlug = typeof slug === "string" ? slug.trim().toLowerCase() : "";
    if (!normalizedName || normalizedName.length > 100) throw new Error("INVALID_PERSONALITY_NAME");
    if (!normalizedSlug || !/^[a-z0-9_-]{1,64}$/u.test(normalizedSlug)) throw new Error("INVALID_PERSONALITY_SLUG");
    if (!systemPrompt || systemPrompt.length > 200_000) throw new Error("INVALID_PERSONALITY_PROMPT");
    const id = crypto.randomUUID();
    const now = Date.now();
    this.ctx.storage.sql.exec(
      "INSERT INTO personalities(id,name,slug,system_prompt,created_at,updated_at) VALUES(?,?,?,?,?,?)",
      id, normalizedName, normalizedSlug, systemPrompt, now, now,
    );
    return { id, name: normalizedName, slug: normalizedSlug, createdAt: now };
  }

  async listPersonalities(): Promise<Array<{ id: string; name: string; slug: string; systemPrompt: string; mode: string; createdAt: number; updatedAt: number; isActive: boolean }>> {
    const activeId = this.meta("active_personality_id") ?? "";
    const rows = this.ctx.storage.sql.exec<{ id: string; name: string; slug: string; systemPrompt: string; mode: string; createdAt: number; updatedAt: number }>(
      "SELECT id,name,slug,system_prompt AS systemPrompt,mode,created_at AS createdAt,updated_at AS updatedAt FROM personalities ORDER BY created_at DESC",
    ).toArray();
    return rows.map((row) => ({ ...row, mode: row.mode === "replace" ? "replace" : "append", isActive: row.id === activeId }));
  }

  async getPersonalityBySlug(slug: string): Promise<{ systemPrompt: string; mode: string } | null> {
    const row = this.ctx.storage.sql.exec<{ system_prompt: string; mode: string }>(
      "SELECT system_prompt,mode FROM personalities WHERE slug=? LIMIT 1",
      slug.trim().toLowerCase(),
    ).toArray()[0];
    return row ? { systemPrompt: row.system_prompt, mode: row.mode === "replace" ? "replace" : "append" } : null;
  }

  async setPersonalityMode(id: string, mode: string): Promise<boolean> {
    if (mode !== "append" && mode !== "replace") throw new Error("INVALID_PERSONALITY_MODE");
    return this.ctx.storage.sql.exec(
      "UPDATE personalities SET mode=?,updated_at=? WHERE id=?", mode, Date.now(), id,
    ).rowsWritten > 0;
  }

  async deletePersonality(id: string): Promise<boolean> {
    // If deleting the active personality, clear the active flag first
    if (this.meta("active_personality_id") === id) this.setMeta("active_personality_id", "");
    return this.ctx.storage.sql.exec("DELETE FROM personalities WHERE id=?", id).rowsWritten > 0;
  }

  async setActivePersonality(id: string): Promise<boolean> {
    // Empty string clears the active personality (revert to pure passthrough)
    if (!id) { this.setMeta("active_personality_id", ""); return true; }
    const exists = this.ctx.storage.sql.exec("SELECT 1 FROM personalities WHERE id=? LIMIT 1", id).toArray().length > 0;
    if (!exists) return false;
    this.setMeta("active_personality_id", id);
    return true;
  }

  async getActivePersonalitySlug(): Promise<string | null> {
    const id = this.meta("active_personality_id");
    if (!id) return null;
    const row = this.ctx.storage.sql.exec<{ slug: string }>(
      "SELECT slug FROM personalities WHERE id=? LIMIT 1", id,
    ).toArray()[0];
    return row ? row.slug : null;
  }

  async seedBuiltinPersonalities(): Promise<{ created: number; skipped: number; total: number }> {
    const builtins = builtinPersonalities as Array<{ name: string; slug: string; systemPrompt: string }>;
    let created = 0;
    let skipped = 0;
    for (const p of builtins) {
      const existing = this.ctx.storage.sql.exec("SELECT 1 FROM personalities WHERE slug=? LIMIT 1", p.slug).toArray().length > 0;
      if (existing) { skipped++; continue; }
      const id = crypto.randomUUID();
      const now = Date.now();
      this.ctx.storage.sql.exec(
        "INSERT INTO personalities(id,name,slug,system_prompt,created_at,updated_at) VALUES(?,?,?,?,?,?)",
        id, p.name, p.slug, p.systemPrompt, now, now,
      );
      created++;
    }
    return { created, skipped, total: builtins.length };
  }

  async revokeInternalTestAPIKeys(): Promise<number> {
    return this.ctx.storage.sql.exec(
      "UPDATE api_keys SET revoked=1 WHERE revoked=0 AND name IN ('cloudflare-e2e-rotated','cloudflare-final-soak')",
    ).rowsWritten;
  }

  async updateAPIKeyExpiry(id: string, days: number): Promise<boolean> {
    if (!Number.isInteger(days) || days < 0 || days > MAX_API_KEY_VALIDITY_DAYS) throw new Error("INVALID_API_KEY_DAYS");
    const expires = days > 0 ? Date.now() + days * 86_400_000 : 0;
    return this.ctx.storage.sql.exec("UPDATE api_keys SET expires_at=? WHERE id=?", expires, id).rowsWritten > 0;
  }

  async validAPIKey(raw: string): Promise<boolean> {
    const info = await this.authenticateAPIKey(raw);
    return info !== null && !info.paused;
  }

  async authenticateAPIKey(raw: string): Promise<{ id: string; personalitySlug: string; rateLimitRpm: number; paused: boolean } | null> {
    if (!raw) return null;
    const now = Date.now();
    const row = this.ctx.storage.sql.exec<{ id: string; last_used_at: number; personality_slug: string; rate_limit_rpm: number; paused: number }>(
      "SELECT id,last_used_at,personality_slug,rate_limit_rpm,paused FROM api_keys WHERE key_hash=? AND revoked=0 AND (expires_at=0 OR expires_at>?)",
      await sha256(raw),
      now,
    ).toArray()[0];
    if (!row) return null;
    const paused = row.paused === 1;
    if (!paused && row.last_used_at <= now - API_KEY_LAST_USED_WRITE_INTERVAL_MS) {
      this.ctx.storage.sql.exec(
        "UPDATE api_keys SET last_used_at=? WHERE id=? AND last_used_at<=?",
        now,
        row.id,
        now - API_KEY_LAST_USED_WRITE_INTERVAL_MS,
      );
    }
    return { id: row.id, personalitySlug: row.personality_slug || "", rateLimitRpm: row.rate_limit_rpm || 0, paused };
  }

  async updateAPIKeyPersonality(id: string, personalitySlug: string): Promise<boolean> {
    const slug = personalitySlug.trim();
    if (slug) {
      const exists = this.ctx.storage.sql.exec("SELECT 1 FROM personalities WHERE slug=? LIMIT 1", slug).toArray().length > 0;
      if (!exists) return false;
    }
    return this.ctx.storage.sql.exec("UPDATE api_keys SET personality_slug=? WHERE id=? AND revoked=0", slug, id).rowsWritten > 0;
  }

  async updateAPIKeyRateLimit(id: string, rpm: number): Promise<boolean> {
    const limit = Math.max(0, Math.min(10_000, Math.floor(rpm)));
    return this.ctx.storage.sql.exec("UPDATE api_keys SET rate_limit_rpm=? WHERE id=? AND revoked=0", limit, id).rowsWritten > 0;
  }

  async checkRateLimit(keyId: string, rpm: number): Promise<boolean> {
    return (await this.checkRateLimitDetailed(keyId, rpm)).allowed;
  }

  /**
   * Weighted sliding window: the previous minute counts only for the part
   * still inside the trailing 60 seconds, so a limit of 1/min really means
   * roughly one request per minute instead of up to two minutes of silence.
   */
  async checkRateLimitDetailed(keyId: string, rpm: number): Promise<{ allowed: boolean; retryAfterSeconds: number }> {
    if (rpm <= 0) return { allowed: true, retryAfterSeconds: 0 };
    const now = Date.now();
    const windowStart = Math.floor(now / 60_000) * 60_000;
    const rows = this.ctx.storage.sql.exec<{ window_start: number; count: number }>(
      "SELECT window_start,count FROM api_key_rate_windows WHERE key_id=? AND window_start>=?",
      keyId,
      windowStart - 60_000,
    ).toArray();
    const current = rows.find((row) => row.window_start === windowStart)?.count ?? 0;
    const previous = rows.find((row) => row.window_start === windowStart - 60_000)?.count ?? 0;
    const elapsedFraction = (now - windowStart) / 60_000;
    const weighted = previous * (1 - elapsedFraction) + current;
    if (weighted >= rpm) {
      let waitMs: number;
      if (current < rpm && previous > 0) {
        // Wait until the decaying previous window drops the total below rpm.
        const neededFraction = 1 - (rpm - current) / previous;
        waitMs = Math.max(1_000, (neededFraction - elapsedFraction) * 60_000);
      } else {
        waitMs = (windowStart + 60_000 - now)
          + (current > rpm ? (1 - rpm / current) * 60_000 : 1_000);
      }
      return { allowed: false, retryAfterSeconds: Math.max(1, Math.ceil(waitMs / 1_000)) };
    }
    this.ctx.storage.sql.exec(
      "INSERT INTO api_key_rate_windows(key_id,window_start,count) VALUES(?,?,1) ON CONFLICT(key_id,window_start) DO UPDATE SET count=count+1",
      keyId,
      windowStart,
    );
    this.ctx.storage.sql.exec("DELETE FROM api_key_rate_windows WHERE window_start<?", windowStart - 120_000);
    return { allowed: true, retryAfterSeconds: 0 };
  }

  private static readonly API_KEY_USAGE_RETENTION_DAYS = 90;
  private apiKeyUsageWritesSincePrune = 0;
  private static readonly API_KEY_USAGE_PRUNE_INTERVAL = 128;

  async recordAPIKeyUsage(keyId: string, tokenIn: number, tokenOut: number, isError: boolean, errorCode = ""): Promise<void> {
    const now = new Date();
    const dateStr = shanghaiDateStr(now.getTime());
    if (isError) {
      this.ctx.storage.sql.exec(
        "UPDATE api_keys SET last_error_at=?,last_error_code=? WHERE id=?",
        now.getTime(), errorCode.slice(0, 128), keyId,
      );
    }
    this.ctx.storage.sql.exec(
      `INSERT INTO api_key_usage(key_id,date_str,request_count,token_in,token_out,error_count) VALUES(?,?,1,?,?,?)
       ON CONFLICT(key_id,date_str) DO UPDATE SET request_count=request_count+1,token_in=token_in+?,token_out=token_out+?,error_count=error_count+?`,
      keyId, dateStr, tokenIn, tokenOut, isError ? 1 : 0,
      tokenIn, tokenOut, isError ? 1 : 0,
    );
    // Anomaly alert: today's volume far above the prior-week daily average.
    // Checked opportunistically; notifyAlert de-duplicates per key per hour,
    // and the meta marker limits this to once per day per key.
    try {
      const todayCount = this.ctx.storage.sql.exec<{ request_count: number }>(
        "SELECT request_count FROM api_key_usage WHERE key_id=? AND date_str=? LIMIT 1", keyId, dateStr,
      ).toArray()[0]?.request_count ?? 0;
      if (todayCount >= 50 && this.meta(`alert_anomaly_day_${keyId}`) !== dateStr) {
        const prevStart = shanghaiDateStr(now.getTime() - 7 * 86_400_000);
        const prevTotal = this.ctx.storage.sql.exec<{ total: number }>(
          "SELECT COALESCE(SUM(request_count),0) AS total FROM api_key_usage WHERE key_id=? AND date_str>=? AND date_str<?",
          keyId, prevStart, dateStr,
        ).toArray()[0]?.total ?? 0;
        const prevDailyAvg = prevTotal / 7;
        if (todayCount > Math.max(50, prevDailyAvg * 3)) {
          this.setMeta(`alert_anomaly_day_${keyId}`, dateStr);
          const keyName = this.ctx.storage.sql.exec<{ name: string }>(
            "SELECT name FROM api_keys WHERE id=? LIMIT 1", keyId,
          ).toArray()[0]?.name ?? keyId.slice(0, 8);
          void this.notifyAlert(
            `key_anomaly_${keyId}`,
            "API Key 用量异常",
            `密钥「${keyName}」今日已请求 ${todayCount} 次，远高于此前日均 ${prevDailyAvg.toFixed(1)} 次，请确认是否为本人使用。`,
          ).catch(() => undefined);
        }
      }
    } catch { /* alerts must never break usage accounting */ }
    // Opportunistic cleanup: every 128 writes, delete rows older than 90 days
    const nextPrune = this.apiKeyUsageWritesSincePrune + 1;
    if (nextPrune >= TenantState.API_KEY_USAGE_PRUNE_INTERVAL) {
      const cutoffStr = shanghaiDateStr(now.getTime() - TenantState.API_KEY_USAGE_RETENTION_DAYS * 86_400_000);
      this.ctx.storage.sql.exec("DELETE FROM api_key_usage WHERE date_str<?", cutoffStr);
      this.apiKeyUsageWritesSincePrune = 0;
    } else {
      this.apiKeyUsageWritesSincePrune = nextPrune;
    }
  }

  async getDashboardStats(range: "day" | "week" | "month" = "day"): Promise<{
    todayRequests: number; todayErrors: number; todayTokenIn: number; todayTokenOut: number;
    totalRequests: number; totalErrors: number;
    accountDistribution: Array<{ accountId: string; requestCount: number; errorCount: number; tokenIn: number; tokenOut: number }>;
    keyUsageRanking: Array<{ keyId: string; requestCount: number; tokenIn: number; tokenOut: number; errorCount: number }>;
    hourlyTrend: Array<{ hour: number; requestCount: number; errorCount: number }>;
    conversationStorage: { totalEntries: number; estimatedSizeKB: number };
    modelUsage: Array<{ model: string; requestCount: number; tokenIn: number; tokenOut: number; priceInPerM: number; priceOutPerM: number; costUsd: number }>;
    costEstimate: { totalUsd: number; totalCny: number; range: string };
  }> {
    const now = Date.now();
    // Determine time range and bucket size for trend chart
    const rangeMs = range === "day" ? 86_400_000 : range === "week" ? 7 * 86_400_000 : 30 * 86_400_000;
    const bucketMs = range === "day" ? 3_600_000 : range === "week" ? 6 * 3_600_000 : 24 * 3_600_000;
    const bucketCount = range === "day" ? 24 : range === "week" ? 28 : 30;
    const todayStartMs = shanghaiDayStartMs(now);
    // Today's stats from conversation_log
    const todayRows = this.ctx.storage.sql.exec<{ cnt: number; err: number; tin: number; tout: number }>(
      "SELECT COUNT(*) AS cnt, SUM(CASE WHEN status!=200 THEN 1 ELSE 0 END) AS err, COALESCE(SUM(token_in),0) AS tin, COALESCE(SUM(token_out),0) AS tout FROM conversation_log WHERE created_at>=?",
      todayStartMs,
    ).one();
    // Total stats from recorded_request_metrics
    const totalRows = this.ctx.storage.sql.exec<{ cnt: number; err: number }>(
      "SELECT COUNT(*) AS cnt, SUM(CASE WHEN http_status>=400 THEN 1 ELSE 0 END) AS err FROM recorded_request_metrics",
    ).one();
    // Per-account distribution (from metrics, account_ref is hashed)
    const accountDist = this.ctx.storage.sql.exec<{ account_ref: string; cnt: number; err: number; tin: number; tout: number }>(
      "SELECT account_ref, COUNT(*) AS cnt, SUM(CASE WHEN http_status>=400 THEN 1 ELSE 0 END) AS err, COALESCE(SUM(token_in),0) AS tin, COALESCE(SUM(token_out),0) AS tout FROM recorded_request_metrics WHERE account_ref!='' GROUP BY account_ref ORDER BY cnt DESC LIMIT 20",
    ).toArray();
    // Per-key usage ranking (from api_key_usage, last 7 days)
    const since7dStr = shanghaiDateStr(now - 7 * 86_400_000);
    const keyRanking = this.ctx.storage.sql.exec<{ key_id: string; cnt: number; tin: number; tout: number; err: number }>(
      "SELECT key_id, SUM(request_count) AS cnt, SUM(token_in) AS tin, SUM(token_out) AS tout, SUM(error_count) AS err FROM api_key_usage WHERE date_str>=? GROUP BY key_id ORDER BY cnt DESC LIMIT 10",
      since7dStr,
    ).toArray();
    // Trend from conversation_log, bucketed by time range
    const sinceRange = now - rangeMs;
    const hourlyRows = this.ctx.storage.sql.exec<{ hr: number; cnt: number; err: number }>(
      "SELECT CAST(created_at/? AS INTEGER) AS hr, COUNT(*) AS cnt, SUM(CASE WHEN status!=200 THEN 1 ELSE 0 END) AS err FROM conversation_log WHERE created_at>=? GROUP BY hr ORDER BY hr",
      bucketMs, sinceRange,
    ).toArray();
    // Fill in missing buckets for a continuous trend
    const hourlyTrend: Array<{ hour: number; requestCount: number; errorCount: number }> = [];
    const hourMap = new Map(hourlyRows.map((r) => [r.hr, r]));
    const currentBucket = Math.floor(now / bucketMs);
    for (let h = currentBucket - bucketCount + 1; h <= currentBucket; h++) {
      const r = hourMap.get(h);
      hourlyTrend.push({ hour: h, requestCount: r?.cnt ?? 0, errorCount: r?.err ?? 0 });
    }
    // Per-model token usage in range + reference-price cost estimate.
    // Prices are USD per 1M tokens, approximate official list prices used
    // only to show what the same volume would cost via paid APIs.
    const MODEL_PRICES: Record<string, { in: number; out: number }> = {
      "gpt-5.5": { in: 5, out: 30 },
      "gpt-5.5-reasoning": { in: 5, out: 30 },
      "gpt-5.6-sol": { in: 5, out: 30 },
      "gpt-5.6-reasoning": { in: 5, out: 30 },
      "gpt-6-sol": { in: 5, out: 30 },
      "gpt-6.1-sol": { in: 5, out: 30 },
      "gpt-6-astra": { in: 5, out: 30 },
      "claude-sonnet": { in: 3, out: 15 },
      "claude-sonnet-reasoning": { in: 3, out: 15 },
      "claude-sonnet-5": { in: 3, out: 15 },
      "claude-opus-5.5": { in: 15, out: 75 },
      "claude-fable-5.1": { in: 15, out: 75 },
    };
    const modelRows = this.ctx.storage.sql.exec<{ model: string; cnt: number; tin: number; tout: number }>(
      "SELECT model, COUNT(*) AS cnt, COALESCE(SUM(token_in),0) AS tin, COALESCE(SUM(token_out),0) AS tout FROM conversation_log WHERE created_at>=? AND model!='' GROUP BY model ORDER BY tin+tout DESC",
      sinceRange,
    ).toArray();
    const modelUsage = modelRows.map((r) => {
      const price = MODEL_PRICES[r.model] ?? { in: 3, out: 15 };
      const costUsd = (r.tin / 1_000_000) * price.in + (r.tout / 1_000_000) * price.out;
      return {
        model: r.model, requestCount: r.cnt, tokenIn: r.tin, tokenOut: r.tout,
        priceInPerM: price.in, priceOutPerM: price.out,
        costUsd: Math.round(costUsd * 10000) / 10000,
      };
    });
    const totalCostUsd = modelUsage.reduce((sum, m) => sum + m.costUsd, 0);
    // Conversation log storage estimate for capacity warning
    const convStorage = this.ctx.storage.sql.exec<{ cnt: number; sz: number }>(
      "SELECT COUNT(*) AS cnt, COALESCE(SUM(LENGTH(request_messages)+LENGTH(response_messages)),0) AS sz FROM conversation_log",
    ).one();
    return {
      conversationStorage: {
        totalEntries: convStorage.cnt ?? 0,
        estimatedSizeKB: Math.round((convStorage.sz ?? 0) / 1024),
      },
      todayRequests: todayRows.cnt ?? 0,
      todayErrors: todayRows.err ?? 0,
      todayTokenIn: todayRows.tin ?? 0,
      todayTokenOut: todayRows.tout ?? 0,
      totalRequests: totalRows.cnt ?? 0,
      totalErrors: totalRows.err ?? 0,
      accountDistribution: accountDist.map((r) => ({
        accountId: r.account_ref,
        requestCount: r.cnt,
        errorCount: r.err,
        tokenIn: r.tin,
        tokenOut: r.tout,
      })),
      keyUsageRanking: keyRanking.map((r) => ({
        keyId: r.key_id,
        requestCount: r.cnt,
        tokenIn: r.tin,
        tokenOut: r.tout,
        errorCount: r.err,
      })),
      hourlyTrend,
      modelUsage,
      costEstimate: {
        totalUsd: Math.round(totalCostUsd * 100) / 100,
        totalCny: Math.round(totalCostUsd * 7.2 * 100) / 100,
        range,
      },
    };
  }

  async getAPIKeyUsage(days = 7): Promise<Array<{ keyId: string; dateStr: string; requestCount: number; tokenIn: number; tokenOut: number; errorCount: number }>> {
    const sinceStr = shanghaiDateStr(Date.now() - (days - 1) * 86_400_000);
    return this.ctx.storage.sql.exec<{ keyId: string; dateStr: string; requestCount: number; tokenIn: number; tokenOut: number; errorCount: number }>(
      "SELECT key_id AS keyId,date_str AS dateStr,request_count AS requestCount,token_in AS tokenIn,token_out AS tokenOut,error_count AS errorCount FROM api_key_usage WHERE date_str>=? ORDER BY date_str DESC,key_id",
      sinceStr,
    ).toArray();
  }

  // ── Conversation log ──────────────────────────────────────────────
  // Bounded per-key conversation history for the admin dashboard. Stores
  // truncated request/response summaries only — never full message bodies,
  // tool arguments, OAuth tokens or API keys. Retention: 200 most recent
  // per key, 7-day TTL.

  private static readonly CONVERSATION_LOG_MAX_PER_KEY = 200;
  private static readonly CONVERSATION_LOG_TTL_MS = 7 * 86_400_000;
  private static readonly CONVERSATION_SUMMARY_MAX = 500;

  async recordConversation(input: {
    keyId: string;
    model: string;
    endpoint: string;
    status: number;
    requestSummary: string;
    responseSummary: string;
    tokenIn: number;
    tokenOut: number;
    durationMs: number;
    errorCode?: string;
    requestMessages?: unknown[];
    responseMessages?: unknown;
    accountId?: string;
  }): Promise<void> {
    const keyId = input.keyId.trim();
    if (!keyId) return;
    const now = Date.now();
    const trunc = (s: string, max: number) => s.slice(0, max);
    const summary = trunc(input.requestSummary, TenantState.CONVERSATION_SUMMARY_MAX);
    // Serialize full messages with a 50KB cap per field
    const MAX_MESSAGES_BYTES = 200_000;
    const serializeMessages = (data: unknown): string => {
      if (!data) return "";
      try {
        const json = JSON.stringify(data);
        return json.length > MAX_MESSAGES_BYTES ? json.slice(0, MAX_MESSAGES_BYTES) : json;
      } catch { return ""; }
    };
    // Deduplicate: if a recent entry (within 30 min) for this key has the
    // same first-user-message summary, it's a continuation of the same
    // conversation (the client re-sends the full history each turn).
    // Update that entry instead of creating a new one.
    const CONVERSATION_DEDUP_WINDOW_MS = 30 * 60_000;
    const existing = this.ctx.storage.sql.exec<{ id: string }>(
      "SELECT id FROM conversation_log WHERE key_id=? AND request_summary=? AND created_at>=? ORDER BY created_at DESC LIMIT 1",
      keyId, summary, now - CONVERSATION_DEDUP_WINDOW_MS,
    ).toArray()[0];
    if (existing) {
      // Update the existing conversation entry with the latest turn
      this.ctx.storage.sql.exec(
        `UPDATE conversation_log SET model=?,endpoint=?,status=?,response_summary=?,token_in=?,token_out=?,duration_ms=?,created_at=?,error_code=?,request_messages=?,response_messages=? WHERE id=?`,
        trunc(input.model, 64),
        trunc(input.endpoint, 32),
        Math.max(0, Math.min(999, input.status)),
        trunc(input.responseSummary, TenantState.CONVERSATION_SUMMARY_MAX),
        Math.max(0, input.tokenIn),
        Math.max(0, input.tokenOut),
        Math.max(0, input.durationMs),
        now,
        trunc(input.errorCode ?? "", 64),
        serializeMessages(input.requestMessages),
        serializeMessages(input.responseMessages),
        existing.id,
      );
      return;
    }
    // New conversation
    const id = crypto.randomUUID();
    this.ctx.storage.sql.exec(
      `INSERT INTO conversation_log(id,key_id,model,endpoint,status,request_summary,response_summary,token_in,token_out,duration_ms,created_at,error_code,request_messages,response_messages,account_id)
       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      id, keyId,
      trunc(input.model, 64),
      trunc(input.endpoint, 32),
      Math.max(0, Math.min(999, input.status)),
      summary,
      trunc(input.responseSummary, TenantState.CONVERSATION_SUMMARY_MAX),
      Math.max(0, input.tokenIn),
      Math.max(0, input.tokenOut),
      Math.max(0, input.durationMs),
      now,
      trunc(input.errorCode ?? "", 64),
      serializeMessages(input.requestMessages),
      serializeMessages(input.responseMessages),
      trunc(input.accountId ?? "", 64),
    );
    // Bounded retention: delete old entries for this key
    this.ctx.storage.sql.exec(
      "DELETE FROM conversation_log WHERE key_id=? AND id NOT IN (SELECT id FROM conversation_log WHERE key_id=? ORDER BY created_at DESC LIMIT ?)",
      keyId, keyId, TenantState.CONVERSATION_LOG_MAX_PER_KEY,
    );
    // TTL cleanup per operator retention setting (best-effort, any key)
    this.pruneExpiredLogs();
  }

  async listConversations(keyId: string, limit = 50, filter?: {
    search?: string; status?: string; model?: string; timeRange?: string;
  }): Promise<Array<{
    id: string; model: string; endpoint: string; status: number;
    requestSummary: string; responseSummary: string;
    tokenIn: number; tokenOut: number; durationMs: number;
    createdAt: string; errorCode: string;
  }>> {
    const boundedLimit = Math.max(1, Math.min(200, limit));
    // Build dynamic WHERE clause for filters
    const conditions: string[] = ["key_id=?"];
    const params: unknown[] = [keyId.trim()];
    if (filter?.search) {
      conditions.push("(request_summary LIKE ? OR response_summary LIKE ?)");
      const like = `%${filter.search}%`;
      params.push(like, like);
    }
    if (filter?.status === "success") conditions.push("status=200");
    else if (filter?.status === "error") conditions.push("status!=200");
    if (filter?.model) { conditions.push("model=?"); params.push(filter.model); }
    if (filter?.timeRange) {
      const now = Date.now();
      let since = 0;
      if (filter.timeRange === "1h") since = now - 3600_000;
      else if (filter.timeRange === "24h") since = now - 86_400_000;
      else if (filter.timeRange === "7d") since = now - 7 * 86_400_000;
      if (since > 0) { conditions.push("created_at>=?"); params.push(since); }
    }
    const whereClause = conditions.join(" AND ");
    params.push(boundedLimit);
    return this.ctx.storage.sql.exec<{
      id: string; model: string; endpoint: string; status: number;
      request_summary: string; response_summary: string;
      token_in: number; token_out: number; duration_ms: number;
      created_at: number; error_code: string;
    }>(
      `SELECT id,model,endpoint,status,request_summary,response_summary,token_in,token_out,duration_ms,created_at,error_code FROM conversation_log WHERE ${whereClause} ORDER BY created_at DESC LIMIT ?`,
      ...params,
    ).toArray().map((row) => ({
      id: row.id,
      model: row.model,
      endpoint: row.endpoint,
      status: row.status,
      requestSummary: row.request_summary,
      responseSummary: row.response_summary,
      tokenIn: row.token_in,
      tokenOut: row.token_out,
      durationMs: row.duration_ms,
      createdAt: new Date(row.created_at).toISOString(),
      errorCode: row.error_code,
    }));
  }

  async getConversationDetail(conversationId: string): Promise<{
    id: string; keyId: string; model: string; endpoint: string; status: number;
    requestSummary: string; responseSummary: string;
    tokenIn: number; tokenOut: number; durationMs: number;
    createdAt: string; errorCode: string;
    requestMessages: string; responseMessages: string;
  } | null> {
    const row = this.ctx.storage.sql.exec<{
      id: string; key_id: string; model: string; endpoint: string; status: number;
      request_summary: string; response_summary: string;
      token_in: number; token_out: number; duration_ms: number;
      created_at: number; error_code: string;
      request_messages: string; response_messages: string;
    }>(
      "SELECT id,key_id,model,endpoint,status,request_summary,response_summary,token_in,token_out,duration_ms,created_at,error_code,request_messages,response_messages FROM conversation_log WHERE id=?",
      conversationId.trim(),
    ).toArray()[0];
    if (!row) return null;
    return {
      id: row.id,
      keyId: row.key_id,
      model: row.model,
      endpoint: row.endpoint,
      status: row.status,
      requestSummary: row.request_summary,
      responseSummary: row.response_summary,
      tokenIn: row.token_in,
      tokenOut: row.token_out,
      durationMs: row.duration_ms,
      createdAt: new Date(row.created_at).toISOString(),
      errorCode: row.error_code,
      requestMessages: row.request_messages,
      responseMessages: row.response_messages,
    };
  }

  async getAccountModelStats(accountId: string): Promise<Array<{
    model: string; requestCount: number; successCount: number; errorCount: number; tokenIn: number; tokenOut: number; lastUsed: string | null;
  }>> {
    const rows = this.ctx.storage.sql.exec<{
      model: string; cnt: number; ok: number; err: number; tin: number; tout: number; last: number;
    }>(
      "SELECT model, COUNT(*) AS cnt, SUM(CASE WHEN status=200 THEN 1 ELSE 0 END) AS ok, SUM(CASE WHEN status!=200 THEN 1 ELSE 0 END) AS err, COALESCE(SUM(token_in),0) AS tin, COALESCE(SUM(token_out),0) AS tout, MAX(created_at) AS last FROM conversation_log WHERE account_id=? AND model!='' GROUP BY model ORDER BY cnt DESC",
      accountId.trim(),
    ).toArray();
    return rows.map((r) => ({
      model: r.model,
      requestCount: r.cnt,
      successCount: r.ok,
      errorCount: r.err,
      tokenIn: r.tin,
      tokenOut: r.tout,
      lastUsed: r.last > 0 ? new Date(r.last).toISOString() : null,
    }));
  }

  // --- Account model permission probing ---
  async getAccountModelPermissions(accountId: string): Promise<Array<{
    modelId: string; hasPermission: boolean; state: ModelPermissionState; errorMessage: string; checkedAt: string | null;
  }>> {
    const rows = this.ctx.storage.sql.exec<{ model_id: string; has_permission: number; state: string; error_message: string; checked_at: number }>(
      "SELECT model_id,has_permission,state,error_message,checked_at FROM account_model_permissions WHERE account_id=? ORDER BY model_id",
      accountId.trim(),
    ).toArray();
    return rows.map((r) => {
      const state: ModelPermissionState = r.state === "granted" || r.state === "denied" || r.state === "unknown"
        ? r.state
        : r.has_permission === 1 ? "granted" : "denied";
      return {
        modelId: r.model_id,
        hasPermission: state === "granted",
        state,
        errorMessage: r.error_message,
        checkedAt: r.checked_at > 0 ? new Date(r.checked_at).toISOString() : null,
      };
    });
  }

  async probeAccountModels(accountId: string, modelFilter?: string): Promise<Array<{
    modelId: string; hasPermission: boolean; state: ModelPermissionState; errorMessage: string; checkedAt: string;
  }>> {
    const id = accountId.trim();
    if (!id) throw new Error("ACCOUNT_NOT_FOUND");
    const token = await this.readAccountToken(id);
    if (!token) throw new Error("ACCOUNT_NOT_FOUND");
    const catalog = modelCatalog();
    const modelsToProbe = modelFilter ? catalog.filter((m) => m.id === modelFilter) : catalog;
    const results: Array<{
      modelId: string; hasPermission: boolean; state: ModelPermissionState; errorMessage: string; checkedAt: string;
    }> = [];
    const licenseType = this.gatewaySettings().licenseType;
    for (const m of modelsToProbe) {
      const modelId = m.id as string;
      const checkedAt = new Date().toISOString();
      try {
        const tone = modelTone(modelId, "");
        // Fixed-passphrase probe: any old text back is not proof of
        // permission, because license refusals arrive as ordinary replies.
        const probeResult = await chatHub(token, {
          text: "Reply with exactly this token and nothing else: M365_PROBE_OK",
          conversationId: crypto.randomUUID(),
          sessionId: crypto.randomUUID(),
          started: true,
          tone,
          licenseType,
          deadlineAt: Date.now() + 20_000,
        });
        const text = probeResult.text ?? "";
        if (isModelLicenseRefusal(text)) {
          results.push({ modelId, hasPermission: false, state: "denied", errorMessage: "model_license_required", checkedAt });
        } else if (text.includes("M365_PROBE_OK")) {
          results.push({ modelId, hasPermission: true, state: "granted", errorMessage: "", checkedAt });
        } else if (text.trim()) {
          // Answered, but not with the passphrase: the model responded, yet
          // this is weaker evidence than an exact match.
          results.push({ modelId, hasPermission: true, state: "granted", errorMessage: "probe_reply_unverified", checkedAt });
        } else {
          results.push({ modelId, hasPermission: false, state: "unknown", errorMessage: "probe_empty_reply", checkedAt });
        }
      } catch (cause) {
        const msg = cause instanceof Error ? cause.message : String(cause ?? "unknown");
        const upper = msg.toUpperCase();
        const isAuthError = upper.includes("FORBIDDEN") || upper.includes("UNAUTHORIZED")
          || upper.includes("INVALID_GRANT") || upper.startsWith("WS_DIAL_FAILED:401")
          || upper.startsWith("WS_DIAL_FAILED:403");
        const isTimeout = upper.includes("TIMEOUT") || upper.includes("DEADLINE");
        results.push({
          modelId,
          hasPermission: false,
          // Timeouts and transient failures prove nothing about permission.
          state: isAuthError ? "denied" : "unknown",
          errorMessage: isAuthError ? "account_auth_error" : isTimeout ? "probe_timeout" : msg,
          checkedAt,
        });
      }
    }
    for (const r of results) {
      this.recordModelPermission(id, r.modelId, r.state, r.errorMessage);
    }
    return results;
  }

  // --- Model registry management ---
  async getModelRegistry(): Promise<Array<{
    id: string; owner: string; contextWindow: number; maxOutputTokens: number;
    reasoning: boolean; availability: string; tone: string; isBuiltin: boolean; createdAt: string;
  }>> {
    const rows = this.ctx.storage.sql.exec<{
      id: string; owner: string; context_window: number; max_output_tokens: number;
      reasoning: number; availability: string; tone: string; is_builtin: number; created_at: number;
    }>("SELECT id,owner,context_window,max_output_tokens,reasoning,availability,tone,is_builtin,created_at FROM model_registry ORDER BY is_builtin DESC, id").toArray();
    return rows.map((r) => ({
      id: r.id, owner: r.owner, contextWindow: r.context_window,
      maxOutputTokens: r.max_output_tokens, reasoning: r.reasoning === 1,
      availability: r.availability, tone: r.tone, isBuiltin: r.is_builtin === 1,
      createdAt: new Date(r.created_at).toISOString(),
    }));
  }

  async addModelToRegistry(model: {
    id: string; owner: string; contextWindow: number; maxOutputTokens: number;
    reasoning: boolean; availability?: string; tone?: string;
  }): Promise<void> {
    const id = model.id.trim();
    if (!id) throw new Error("INVALID_MODEL_ID");
    const now = Date.now();
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO model_registry (id,owner,context_window,max_output_tokens,reasoning,availability,tone,is_builtin,created_at) VALUES (?,?,?,?,?,?,?,0,?)",
      id, model.owner, model.contextWindow, model.maxOutputTokens,
      model.reasoning ? 1 : 0, model.availability ?? "standard", model.tone ?? "", now,
    );
    // Update runtime model list
    updateModelRegistry([{
      id, owner: model.owner, contextWindow: model.contextWindow,
      maxOutputTokens: model.maxOutputTokens, reasoning: model.reasoning,
      availability: model.availability as "standard" | "tenant_dependent" | undefined,
      tone: model.tone || undefined,
    }]);
  }

  async removeModelFromRegistry(modelId: string): Promise<boolean> {
    const id = modelId.trim();
    const result = this.ctx.storage.sql.exec("DELETE FROM model_registry WHERE id=? AND is_builtin=0", id);
    return (result.rowsWritten ?? 0) > 0;
  }

  async deleteConversations(conversationIds: string[]): Promise<number> {
    if (conversationIds.length === 0) return 0;
    // Batch delete with individual placeholders (SQLite parameter limit is generous)
    const placeholders = conversationIds.map(() => "?").join(",");
    const result = this.ctx.storage.sql.exec(
      `DELETE FROM conversation_log WHERE id IN (${placeholders})`,
      ...conversationIds.map((id) => id.trim()),
    );
    return result.rowsWritten ?? 0;
  }

  async checkRequestDedup(fingerprint: string, keyId: string): Promise<boolean> {
    const now = Date.now();
    const windowMs = 10_000; // 10 seconds
    // Clean up old entries
    this.ctx.storage.sql.exec("DELETE FROM request_dedup WHERE created_at<?", now - windowMs);
    // Check if this fingerprint exists
    const existing = this.ctx.storage.sql.exec("SELECT 1 FROM request_dedup WHERE fingerprint=? LIMIT 1", fingerprint).toArray().length > 0;
    if (existing) return false; // duplicate
    this.ctx.storage.sql.exec("INSERT OR IGNORE INTO request_dedup(fingerprint,key_id,created_at) VALUES(?,?,?)", fingerprint, keyId, now);
    return true; // not a duplicate, proceed
  }
}
