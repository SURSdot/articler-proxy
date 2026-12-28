/** Потоковый HTTP/HTTPS форвардер с таймаутами, лимитом тела и ретраями cold-start. */

import http from "node:http";
import https from "node:https";
import { Transform } from "node:stream";
import {
  IDEMPOTENT_METHODS,
  RETRYABLE_ERROR_CODES,
  RETRYABLE_STATUS_CODES,
} from "./config.js";
import { buildUpstreamHeaders, filterResponseHeaders } from "./security.js";

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function sendJson(res, statusCode, payload) {
  if (res.headersSent) {
    res.destroy();
    return;
  }
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(body),
  });
  res.end(body);
}

function createSizeGuard(maxBytes, onLimitExceeded) {
  let received = 0;
  return new Transform({
    transform(chunk, _encoding, callback) {
      received += chunk.length;
      if (received > maxBytes) {
        onLimitExceeded();
        callback(new Error("payload_too_large"));
        return;
      }
      callback(null, chunk);
    },
  });
}

function performSingleAttempt({ req, res, targetUrl, config, isTelegramRelay, allowRetry }) {
  return new Promise((resolve) => {
    const client = targetUrl.protocol === "https:" ? https : http;
    const method = (req.method || "GET").toUpperCase();
    const headers = buildUpstreamHeaders(req, targetUrl, config, { isTelegramRelay });

    let settled = false;
    let bodyTooLarge = false;

    const finish = (outcome) => {
      if (settled) return;
      settled = true;
      resolve(outcome);
    };

    const upstreamReq = client.request(
      targetUrl,
      {
        method,
        headers,
        timeout: config.upstreamTimeoutMs,
      },
      (upstreamRes) => {
        const statusCode = upstreamRes.statusCode || 502;
        if (allowRetry && RETRYABLE_STATUS_CODES.has(statusCode)) {
          upstreamRes.resume();
          finish({ retry: true, reason: `HTTP ${statusCode}` });
          return;
        }

        const responseHeaders = filterResponseHeaders(upstreamRes.headers, {
          upstreamOrigin: isTelegramRelay ? "" : config.upstreamUrl.origin,
          publicOrigin: isTelegramRelay ? "" : config.publicOrigin,
        });

        res.writeHead(statusCode, responseHeaders);
        upstreamRes.pipe(res);
        upstreamRes.on("end", () => finish({ retry: false }));
        upstreamRes.on("error", () => {
          res.destroy();
          finish({ retry: false });
        });
      }
    );

    upstreamReq.on("timeout", () => {
      upstreamReq.destroy(Object.assign(new Error("upstream_timeout"), { code: "ETIMEDOUT" }));
    });

    upstreamReq.on("error", (err) => {
      if (bodyTooLarge) {
        sendJson(res, 413, { ok: false, error: "payload_too_large", message: "Превышен лимит размера запроса" });
        finish({ retry: false });
        return;
      }
      if (allowRetry && !res.headersSent && RETRYABLE_ERROR_CODES.has(err?.code)) {
        finish({ retry: true, reason: err.code });
        return;
      }
      const isTimeout = err?.code === "ETIMEDOUT";
      sendJson(res, isTimeout ? 504 : 502, {
        ok: false,
        error: isTimeout ? "upstream_timeout" : "upstream_unavailable",
        message: isTimeout ? "Upstream не ответил вовремя" : "Не удалось подключиться к upstream",
      });
      finish({ retry: false });
    });

    req.on("aborted", () => {
      upstreamReq.destroy();
      finish({ retry: false });
    });

    if (IDEMPOTENT_METHODS.has(method) && !req.headers["content-length"] && !req.headers["transfer-encoding"]) {
      upstreamReq.end();
      return;
    }

    const sizeGuard = createSizeGuard(config.maxBodyBytes, () => {
      bodyTooLarge = true;
      upstreamReq.destroy();
    });

    req.pipe(sizeGuard).pipe(upstreamReq);
  });
}

export async function forwardRequest(req, res, targetUrl, config, { isTelegramRelay = false } = {}) {
  const method = (req.method || "GET").toUpperCase();
  const canRetry = !isTelegramRelay && IDEMPOTENT_METHODS.has(method);
  const maxAttempts = canRetry ? config.coldStartRetries + 1 : 1;

  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    const allowRetry = canRetry && attempt < maxAttempts;
    const outcome = await performSingleAttempt({
      req,
      res,
      targetUrl,
      config,
      isTelegramRelay,
      allowRetry,
    });
    if (!outcome.retry) {
      return;
    }
    console.warn(`[proxy] Ретрай ${attempt}/${config.coldStartRetries} для ${method} ${targetUrl.pathname} (${outcome.reason})`);
    await delay(config.coldStartRetryDelayMs * attempt);
  }
}

export { sendJson };