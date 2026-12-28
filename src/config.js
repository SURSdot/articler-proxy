/** Централизованная конфигурация и именованные константы Render-прокси. */

export const HEADER_PROXY_SECRET = "x-proxy-secret";
export const HEADER_AUTHORIZATION = "authorization";
export const HEADER_FORWARDED_FOR = "x-forwarded-for";
export const HEADER_FORWARDED_HOST = "x-forwarded-host";
export const HEADER_FORWARDED_PROTO = "x-forwarded-proto";

export const HEALTH_PATH = "/_proxy/health";
export const UPSTREAM_HEALTH_PATH = "/api/health";
export const TELEGRAM_RELAY_PREFIX = "/_tg";

export const DEFAULT_TELEGRAM_API_ORIGIN = "https://api.telegram.org";
export const IDEMPOTENT_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
export const RETRYABLE_STATUS_CODES = new Set([502, 503, 504]);
export const RETRYABLE_ERROR_CODES = new Set([
  "ECONNRESET",
  "ECONNREFUSED",
  "ETIMEDOUT",
  "EAI_AGAIN",
  "EPIPE",
]);

function parsePositiveInt(raw, fallback, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (raw === undefined || raw === "") return fallback;
  const num = Number(raw);
  if (!Number.isFinite(num) || num < min || num > max) {
    throw new Error(`Некорректное числовое значение переменной окружения: ${raw}`);
  }
  return Math.floor(num);
}

function parseOrigin(raw, name) {
  const cleaned = String(raw || "").trim().replace(/\/+$/, "");
  if (!cleaned) {
    throw new Error(`Обязательная переменная окружения ${name} не задана`);
  }
  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw new Error(`Переменная ${name} должна быть корректным URL: ${cleaned}`);
  }
  if (!["http:", "https:"].includes(parsed.protocol)) {
    throw new Error(`Переменная ${name} поддерживает только http/https`);
  }
  return parsed;
}

export function loadConfig(env = process.env) {
  const upstreamUrl = parseOrigin(env.UPSTREAM_URL, "UPSTREAM_URL");
  const telegramOrigin = parseOrigin(
    env.TELEGRAM_API_ORIGIN || DEFAULT_TELEGRAM_API_ORIGIN,
    "TELEGRAM_API_ORIGIN"
  );
  const publicOriginRaw = String(env.PUBLIC_ORIGIN || "").trim();
  const publicOrigin = publicOriginRaw ? parseOrigin(publicOriginRaw, "PUBLIC_ORIGIN").origin : "";

  const proxySecret = String(env.PROXY_SECRET || "").trim();
  const hfToken = String(env.HF_TOKEN || "").trim();
  const enableTelegramRelay = String(env.ENABLE_TELEGRAM_RELAY || "false").toLowerCase() === "true";

  const maxBodyMb = parsePositiveInt(env.MAX_BODY_MB, 50, { min: 1, max: 100 });

  return Object.freeze({
    port: parsePositiveInt(env.PORT, 10000, { min: 1, max: 65535 }),
    upstreamUrl,
    telegramOrigin,
    publicOrigin,
    proxySecret,
    hfToken,
    enableTelegramRelay: enableTelegramRelay && proxySecret.length > 0,
    upstreamTimeoutMs: parsePositiveInt(env.UPSTREAM_TIMEOUT_MS, 60_000, { min: 5_000, max: 300_000 }),
    maxBodyBytes: maxBodyMb * 1024 * 1024,
    coldStartRetries: parsePositiveInt(env.COLD_START_RETRIES, 2, { min: 0, max: 5 }),
    coldStartRetryDelayMs: parsePositiveInt(env.COLD_START_RETRY_DELAY_MS, 1_500, { min: 200, max: 15_000 }),
    keepAliveIntervalMs: parsePositiveInt(env.KEEP_ALIVE_INTERVAL_MS, 0, { min: 0, max: 3_600_000 }),
  });
}