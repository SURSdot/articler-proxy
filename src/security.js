/** Функции проверки секрета, защиты от SSRF и очистки hop-by-hop заголовков. */

import { timingSafeEqual } from "node:crypto";
import {
  HEADER_AUTHORIZATION,
  HEADER_FORWARDED_FOR,
  HEADER_FORWARDED_HOST,
  HEADER_FORWARDED_PROTO,
  HEADER_PROXY_SECRET,
} from "./config.js";

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailers",
  "transfer-encoding",
  "upgrade",
  "host",
  "content-length",
]);

// Строгий шаблон путей Telegram Bot API (/bot<token>/<method> и /file/bot<token>/<path>)
const TELEGRAM_PATH_PATTERN = /^\/(?:file\/)?bot[A-Za-z0-9:_-]+\/[A-Za-z0-9_./-]+$/;

export function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || !a || !b) {
    return false;
  }
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

export function isValidTelegramRelayPath(pathname) {
  if (!pathname || pathname.includes("..") || pathname.includes("\\")) {
    return false;
  }
  return TELEGRAM_PATH_PATTERN.test(pathname);
}

export function buildUpstreamHeaders(req, targetUrl, config, { isTelegramRelay = false } = {}) {
  const headers = {};
  const connectionTokens = String(req.headers.connection || "")
    .toLowerCase()
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  for (const [rawKey, value] of Object.entries(req.headers)) {
    const key = rawKey.toLowerCase();
    if (value === undefined) continue;
    if (HOP_BY_HOP_HEADERS.has(key) || connectionTokens.includes(key)) continue;
    // Запрещаем клиенту подделывать служебный секрет
    if (key === HEADER_PROXY_SECRET) continue;
    // Токен HF подставляется только прокси при обращении к HF Space
    if (!isTelegramRelay && key === HEADER_AUTHORIZATION && config.hfToken) continue;
    headers[key] = value;
  }

  headers.host = targetUrl.host;

  if (req.headers["content-length"] !== undefined) {
    headers["content-length"] = req.headers["content-length"];
  }

  if (!isTelegramRelay) {
    const remoteIp = req.socket.remoteAddress || "";
    const prevForwarded = String(req.headers[HEADER_FORWARDED_FOR] || "").trim();
    headers[HEADER_FORWARDED_FOR] = prevForwarded ? `${prevForwarded}, ${remoteIp}` : remoteIp;
    headers[HEADER_FORWARDED_HOST] = String(req.headers.host || "");
    headers[HEADER_FORWARDED_PROTO] = String(req.headers[HEADER_FORWARDED_PROTO] || "https");

    if (config.proxySecret) {
      headers[HEADER_PROXY_SECRET] = config.proxySecret;
    }
    if (config.hfToken) {
      headers[HEADER_AUTHORIZATION] = `Bearer ${config.hfToken}`;
    }
  }

  return headers;
}

export function filterResponseHeaders(upstreamHeaders, { upstreamOrigin, publicOrigin } = {}) {
  const out = {};
  const connectionTokens = String(upstreamHeaders.connection || "")
    .toLowerCase()
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  for (const [rawKey, value] of Object.entries(upstreamHeaders)) {
    const key = rawKey.toLowerCase();
    if (value === undefined) continue;
    if (key === "host" || connectionTokens.includes(key)) continue;
    if (HOP_BY_HOP_HEADERS.has(key) && key !== "content-length") continue;

    if (key === "location" && typeof value === "string" && upstreamOrigin && publicOrigin) {
      if (value.startsWith(upstreamOrigin)) {
        out[key] = publicOrigin + value.slice(upstreamOrigin.length);
        continue;
      }
    }
    out[key] = value;
  }
  return out;
}