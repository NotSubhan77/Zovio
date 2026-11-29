/**
 * Zovio Edge — Cloudflare Workers + SQLite Durable Objects + R2 + Static Assets
 *
 * Replaces Railway hosting with:
 *  - Static Web UI served directly from Cloudflare Edge Assets (`env.ASSETS`)
 *  - WebSocket Hibernation Durable Object (`ZovioRealtimeHub`) for chats, presence & call signaling
 *  - SQLite Durable Object (`ZovioBillingSession`) for Checkout sessions & billing state
 *  - Hardened SpendTrace-pattern Razorpay Payment API (WebCrypto HMAC-SHA256 + Razorpay API check)
 *  - R2 Encrypted Media Storage (`/api/media/r2/:key`) when `env.ZOVIO_MEDIA` is bound
 *  - Optional zero-downtime proxy fallback (`env.LEGACY_ORIGIN_URL`) during migration cutover
 */
import { DurableObject } from "cloudflare:workers";

const DEFAULT_RAZORPAY_TEST_KEY_ID = "rzp_test_TzXvVUr1oeHz60";
const PAYMENT_ID_RE = /^pay_[A-Za-z0-9]{10,24}$/;
const ORDER_ID_RE = /^order_[A-Za-z0-9]{10,24}$/;

const MONTHLY_PLAN_PRICES_INR = {
  plus: 199,
  pro: 499,
  ai_plus: 199,
  ai_pro: 499,
};

function securityHeaders(origin) {
  return {
    "Access-Control-Allow-Origin": origin || "*",
    "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Zovio-Gemini-Key",
    "Vary": "Origin",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  };
}

function jsonResponse(data, status = 200, origin = "*") {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store, no-cache, must-revalidate",
      ...securityHeaders(origin),
    },
  });
}

async function hmacSha256Hex(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Durable Object: WebSocket Hibernation Realtime Hub (per room / shard)
 * Handles live messaging fan-out, typing indicators, and WebRTC call signaling.
 */
export class ZovioRealtimeHub extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS room_events (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          room TEXT NOT NULL,
          sender TEXT NOT NULL,
          payload TEXT NOT NULL,
          ts INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_room_events_room_ts ON room_events(room, ts);
      `);
    });
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (request.headers.get("Upgrade")?.toLowerCase() === "websocket") {
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      const uid = url.searchParams.get("uid") || "anon";
      const room = url.searchParams.get("room") || "global";
      this.ctx.acceptWebSocket(server, [`uid:${uid}`, `room:${room}`]);
      server.serializeAttachment({ uid, room, connectedAt: Date.now() });
      server.send(JSON.stringify({ type: "edge:connected", room, ts: Date.now() }));
      return new Response(null, { status: 101, webSocket: client });
    }

    if (url.pathname.endsWith("/broadcast") && request.method === "POST") {
      const body = await request.json().catch(() => null);
      if (!body) return Response.json({ ok: false, error: "Invalid JSON" }, { status: 400 });
      const tag = body.targetUid ? `uid:${body.targetUid}` : (body.room ? `room:${body.room}` : undefined);
      const sockets = tag ? this.ctx.getWebSockets(tag) : this.ctx.getWebSockets();
      const raw = JSON.stringify(body.event || body);
      let delivered = 0;
      for (const ws of sockets) {
        try {
          ws.send(raw);
          delivered++;
        } catch {}
      }
      return Response.json({ ok: true, delivered });
    }

    return Response.json({
      ok: true,
      sockets: this.ctx.getWebSockets().length,
    });
  }

  async webSocketMessage(ws, message) {
    let data;
    try {
      data = JSON.parse(typeof message === "string" ? message : new TextDecoder().decode(message));
    } catch {
      return;
    }
    const meta = ws.deserializeAttachment() || { uid: "anon", room: "global" };
    if (data.type === "ping") {
      ws.send(JSON.stringify({ type: "pong", ts: Date.now() }));
      return;
    }
    if (data.type === "room:signal" || data.type === "room:broadcast") {
      const targetRoom = String(data.room || meta.room || "global");
      const out = JSON.stringify({ ...data, from: meta.uid, ts: Date.now() });
      for (const peer of this.ctx.getWebSockets(`room:${targetRoom}`)) {
        if (peer !== ws) {
          try { peer.send(out); } catch {}
        }
      }
    }
  }

  async webSocketClose(ws) {
    try { ws.close(1000, "closed"); } catch {}
  }
}

/**
 * Durable Object: Checkout & Billing Session Store (SQLite backed)
 */
export class ZovioBillingSession extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS checkout_sessions (
          sid TEXT PRIMARY KEY,
          data TEXT NOT NULL,
          expires_at INTEGER NOT NULL
        );
      `);
    });
  }

  async putSession(sid, data, expiresAt) {
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO checkout_sessions (sid, data, expires_at) VALUES (?, ?, ?)",
      sid,
      JSON.stringify(data),
      expiresAt
    );
    return { ok: true };
  }

  async getSession(sid) {
    const row = this.ctx.storage.sql
      .exec("SELECT data, expires_at FROM checkout_sessions WHERE sid = ?", sid)
      .toArray()[0];
    if (!row || Number(row.expires_at) < Date.now()) return null;
    return JSON.parse(row.data);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = request.headers.get("Origin") || "*";

    if (request.method === "OPTIONS" && url.pathname.startsWith("/api/")) {
      return new Response(null, { status: 204, headers: securityHeaders(origin) });
    }

    // 1. Edge Health & Version Check
    if (url.pathname === "/api/health" && request.method === "GET") {
      const keyId = String(env.RAZORPAY_KEY_ID || DEFAULT_RAZORPAY_TEST_KEY_ID).trim();
      const keySecret = String(env.RAZORPAY_KEY_SECRET || "").trim();
      return jsonResponse({
        ok: true,
        service: "zovio-cloudflare-edge",
        version: env.APP_VERSION || "1.1.21",
        durableObjects: true,
        r2Bound: Boolean(env.ZOVIO_MEDIA),
        razorpayConfigured: Boolean(keyId),
        serverOrderEnabled: Boolean(keyId && keySecret),
        testMode: !keyId || keyId.startsWith("rzp_test_"),
      }, 200, origin);
    }

    if (url.pathname === "/api/app/version" && request.method === "GET") {
      const ver = env.APP_VERSION || "1.1.21";
      return jsonResponse({
        version: ver,
        buildHash: `zovio-v${ver}`,
        edge: "cloudflare-workers",
      }, 200, origin);
    }

    // 2. WebSocket Realtime Upgrade -> ZovioRealtimeHub Durable Object
    if (url.pathname === "/ws" || url.pathname.startsWith("/ws/")) {
      const room = url.searchParams.get("room") || "global";
      const stub = env.ZOVIO_HUB.getByName(`room:${room}`);
      return stub.fetch(request);
    }

    // 3. Hardened Razorpay Payment API (SpendTrace Pattern)
    const keyId = String(env.RAZORPAY_KEY_ID || DEFAULT_RAZORPAY_TEST_KEY_ID).trim();
    const keySecret = String(env.RAZORPAY_KEY_SECRET || "").trim();
    const testMode = !keyId || keyId.startsWith("rzp_test_");

    if (url.pathname === "/api/razorpay/config" && request.method === "GET") {
      return jsonResponse({
        keyId,
        billing: "monthly_only",
        testMode,
        serverOrderEnabled: Boolean(keyId && keySecret),
        plans: MONTHLY_PLAN_PRICES_INR,
      }, 200, origin);
    }

    if (url.pathname === "/api/razorpay/create-order" && request.method === "POST") {
      try {
        const rawText = await request.text();
        if (rawText.length > 4096) return jsonResponse({ ok: false, error: "Request payload too large." }, 413, origin);
        const body = JSON.parse(rawText || "{}");
        const planId = String(body?.planId || "").toLowerCase();
        const amountInr = MONTHLY_PLAN_PRICES_INR[planId];
        if (!amountInr) return jsonResponse({ ok: false, error: "Invalid plan selected." }, 400, origin);
        const amountPaise = amountInr * 100;

        if (!keySecret) {
          if (!testMode) return jsonResponse({ ok: false, error: "Server secret is required for Live Mode payments." }, 500, origin);
          return jsonResponse({
            ok: true, keyId, planId, billing: "monthly", orderId: null,
            amountPaise, currency: "INR", testMode: true, serverOrderEnabled: false,
          }, 200, origin);
        }

        const basicAuth = btoa(`${keyId}:${keySecret}`);
        const orderRes = await fetch("https://api.razorpay.com/v1/orders", {
          method: "POST",
          headers: { Authorization: `Basic ${basicAuth}`, "Content-Type": "application/json" },
          body: JSON.stringify({
            amount: amountPaise,
            currency: "INR",
            receipt: `zv_${planId}_${Date.now().toString(36)}`,
            notes: { plan_id: planId, billing_cycle: "monthly", user_email: String(body?.email || "").slice(0, 120) },
          }),
        });
        const orderJson = await orderRes.json();
        if (!orderRes.ok || !orderJson?.id) {
          return jsonResponse({ ok: false, error: orderJson?.error?.description || "Unable to initialize Razorpay order." }, 502, origin);
        }
        return jsonResponse({
          ok: true, keyId, planId, billing: "monthly", orderId: orderJson.id,
          amountPaise: orderJson.amount, currency: orderJson.currency || "INR", testMode, serverOrderEnabled: true,
        }, 200, origin);
      } catch {
        return jsonResponse({ ok: false, error: "Invalid payment order request." }, 400, origin);
      }
    }

    if (url.pathname === "/api/razorpay/verify-payment" && request.method === "POST") {
      try {
        const rawText = await request.text();
        if (rawText.length > 4096) return jsonResponse({ verified: false, error: "Payload too large." }, 413, origin);
        const body = JSON.parse(rawText || "{}");
        const planId = String(body?.planId || "").toLowerCase();
        const expectedInr = MONTHLY_PLAN_PRICES_INR[planId];
        const paymentId = String(body?.razorpay_payment_id || "").trim();
        const orderId = String(body?.razorpay_order_id || "").trim();
        const signature = String(body?.razorpay_signature || "").trim();

        if (!expectedInr) return jsonResponse({ verified: false, error: "Invalid plan ID." }, 400, origin);
        if (!PAYMENT_ID_RE.test(paymentId)) return jsonResponse({ verified: false, error: "Invalid Razorpay payment ID format." }, 400, origin);

        const nowDate = new Date();
        const expires = new Date(nowDate.getTime() + 30 * 24 * 60 * 60 * 1000);

        if (keySecret) {
          if (!ORDER_ID_RE.test(orderId) || !signature) {
            return jsonResponse({ verified: false, error: "Missing order ID or cryptographic signature." }, 403, origin);
          }
          const expectedSig = await hmacSha256Hex(keySecret, `${orderId}|${paymentId}`);
          if (!timingSafeEqual(expectedSig, signature)) {
            return jsonResponse({ verified: false, error: "Payment signature verification failed." }, 403, origin);
          }
          const basicAuth = btoa(`${keyId}:${keySecret}`);
          const payRes = await fetch(`https://api.razorpay.com/v1/payments/${encodeURIComponent(paymentId)}`, {
            headers: { Authorization: `Basic ${basicAuth}` },
          });
          const payJson = await payRes.json().catch(() => null);
          if (!payRes.ok || !payJson) {
            return jsonResponse({ verified: false, error: "Could not confirm payment with Razorpay." }, 502, origin);
          }
          const validStatus = payJson.status === "captured" || payJson.status === "authorized";
          const validAmount = Number(payJson.amount) === expectedInr * 100;
          const validCurrency = String(payJson.currency || "").toUpperCase() === "INR";
          const validOrder = payJson.order_id === orderId;
          const notePlan = String(payJson?.notes?.plan_id || payJson?.notes?.planId || "").toLowerCase();
          const validNotePlan = !notePlan || notePlan === planId;
          if (!validStatus || !validAmount || !validCurrency || !validOrder || !validNotePlan) {
            return jsonResponse({ verified: false, error: "Payment amount, plan, status, or order mismatch." }, 403, origin);
          }
          return jsonResponse({
            verified: true,
            mode: testMode ? "test_server_verified" : "live_server_verified",
            planId,
            paymentId,
            activatedAt: nowDate.toISOString(),
            expiresAt: expires.toISOString(),
          }, 200, origin);
        }

        if (!testMode) {
          return jsonResponse({ verified: false, error: "Live payment verification requires RAZORPAY_KEY_SECRET on server." }, 403, origin);
        }
        return jsonResponse({
          verified: true,
          mode: "test_mode_verified",
          planId,
          paymentId,
          activatedAt: nowDate.toISOString(),
          expiresAt: expires.toISOString(),
        }, 200, origin);
      } catch {
        return jsonResponse({ verified: false, error: "Payment verification request failed." }, 400, origin);
      }
    }

    // 4. R2 Encrypted Media Upload & Download (`/api/media/r2/:key`)
    if (url.pathname.startsWith("/api/media/r2/")) {
      if (!env.ZOVIO_MEDIA) {
        return jsonResponse({ ok: false, error: "R2 bucket ZOVIO_MEDIA not enabled/bound yet." }, 503, origin);
      }
      const key = decodeURIComponent(url.pathname.slice("/api/media/r2/".length)).replace(/[^a-zA-Z0-9._/-]/g, "");
      if (!key || key.includes("..")) return jsonResponse({ ok: false, error: "Invalid media key" }, 400, origin);

      if (request.method === "PUT") {
        await env.ZOVIO_MEDIA.put(key, request.body, {
          httpMetadata: { contentType: request.headers.get("Content-Type") || "application/octet-stream" },
        });
        return jsonResponse({ ok: true, key }, 200, origin);
      }
      if (request.method === "GET") {
        const obj = await env.ZOVIO_MEDIA.get(key);
        if (!obj) return jsonResponse({ ok: false, error: "Not found" }, 404, origin);
        const headers = new Headers(securityHeaders(origin));
        obj.writeHttpMetadata(headers);
        headers.set("etag", obj.httpEtag);
        return new Response(obj.body, { headers });
      }
      if (request.method === "DELETE") {
        await env.ZOVIO_MEDIA.delete(key);
        return jsonResponse({ ok: true, deleted: key }, 200, origin);
      }
    }

    // 5. Optional zero-downtime proxy fallback for remaining legacy REST endpoints during Railway -> Cloudflare cutover
    if (url.pathname.startsWith("/api/") && env.LEGACY_ORIGIN_URL) {
      const upstream = new URL(url.pathname + url.search, env.LEGACY_ORIGIN_URL);
      return fetch(new Request(upstream.toString(), request));
    }

    if (url.pathname.startsWith("/api/")) {
      return jsonResponse({ ok: false, error: "Not found" }, 404, origin);
    }

    // 6. Serve static assets (`public/`) directly from Cloudflare Edge
    return env.ASSETS.fetch(request);
  },
};
