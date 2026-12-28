/** Точка входа Render Node.js прокси: healthcheck, Telegram relay и reverse-proxy в HF Space. */

import http from "node:http";
import https from "node:https";
import {
  HEADER_AUTHORIZATION,
  HEADER_PROXY_SECRET,
  HEALTH_PATH,
  TELEGRAM_RELAY_PREFIX,
  UPSTREAM_HEALTH_PATH,
  loadConfig,
} from "./config.js";
import { forwardRequest, sendJson } from "./forwarder.js";
import { isValidTelegramRelayPath, safeEqual } from "./security.js";

const config = loadConfig();

function startKeepAliveLoop() {
  if (config.keepAliveIntervalMs <= 0) return null;

  const pingUrl = new URL(UPSTREAM_HEALTH_PATH, config.upstreamUrl);
  const client = pingUrl.protocol === "https:" ? https : http;

  const ping = () => {
    const headers = {};
    if (config.proxySecret) headers[HEADER_PROXY_SECRET] = config.proxySecret;
    if (config.hfToken) headers[HEADER_AUTHORIZATION] = `Bearer ${config.hfToken}`;

    const req = client.request(pingUrl, { method: "GET", headers, timeout: 15_000 }, (res) => {
      res.resume();
    });
    req.on("error", (err) => {
      console.warn(`[keep-alive] Ошибка пинга HF Space: ${err.message}`);
    });
    req.on("timeout", () => req.destroy());
    req.end();
  };

  return setInterval(ping, config.keepAliveIntervalMs);
}

const server = http.createServer(async (req, res) => {
  try {
    const parsed = new URL(req.url || "/", "http://localhost");

    // 1. Локальный healthcheck для Render (не будит HF Space)
    if (parsed.pathname === HEALTH_PATH) {
      sendJson(res, 200, {
        ok: true,
        service: "tg-article-studio-proxy",
        telegram_relay_enabled: config.enableTelegramRelay,
        upstream_host: config.upstreamUrl.host,
      });
      return;
    }

    // 2. Опциональный защищённый relay для исходящих запросов бота к api.telegram.org
    if (parsed.pathname === TELEGRAM_RELAY_PREFIX || parsed.pathname.startsWith(`${TELEGRAM_RELAY_PREFIX}/`)) {
      if (!config.enableTelegramRelay) {
        sendJson(res, 403, { ok: false, error: "relay_disabled", message: "Telegram relay отключён" });
        return;
      }
      const presentedSecret = String(req.headers[HEADER_PROXY_SECRET] || "");
      if (!safeEqual(presentedSecret, config.proxySecret)) {
        sendJson(res, 401, { ok: false, error: "invalid_proxy_secret", message: "Неверный X-Proxy-Secret" });
        return;
      }
      const tgPath = parsed.pathname.slice(TELEGRAM_RELAY_PREFIX.length) || "/";
      if (!isValidTelegramRelayPath(tgPath)) {
        sendJson(res, 400, { ok: false, error: "invalid_telegram_path", message: "Недопустимый путь Bot API" });
        return;
      }
      const tgTarget = new URL(tgPath + parsed.search, config.telegramOrigin);
      await forwardRequest(req, res, tgTarget, config, { isTelegramRelay: true });
      return;
    }

    // 3. Основной reverse-proxy в Hugging Face Space (Mini App + REST API + Webhook)
    const upstreamTarget = new URL(parsed.pathname + parsed.search, config.upstreamUrl);
    await forwardRequest(req, res, upstreamTarget, config, { isTelegramRelay: false });
  } catch (err) {
    console.error("[proxy] Необработанная ошибка:", err);
    sendJson(res, 500, { ok: false, error: "proxy_internal_error", message: "Внутренняя ошибка прокси" });
  }
});

const keepAliveTimer = startKeepAliveLoop();

server.listen(config.port, "0.0.0.0", () => {
  console.log(
    `[proxy] Запущен на :${config.port} -> ${config.upstreamUrl.origin} (tgRelay=${config.enableTelegramRelay})`
  );
});

function shutdown(signal) {
  console.log(`[proxy] Получен ${signal}, остановка...`);
  if (keepAliveTimer) clearInterval(keepAliveTimer);
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(1), 10_000).unref();
}

process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));