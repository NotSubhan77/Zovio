/**
 * Zovio Cloudflare Pages Worker (`_worker.js`)
 *
 * Serves Zovio from a clean 2-part *.pages.dev URL (e.g. zovio.pages.dev):
 *  - Static Web UI from `env.ASSETS`
 *  - SpendTrace-pattern Hardened Razorpay API (`/api/razorpay/*`)
 *  - Edge `/api/health` & `/api/app/version`
 *  - WebSocket & REST proxy bridge to `env.LEGACY_ORIGIN_URL` (default https://zovio.up.railway.app during cutover)
 */
const DEFAULT_RAZORPAY_TEST_KEY_ID = "rzp_test_TzXvVUr1oeHz60";
const DEFAULT_LEGACY_ORIGIN = "https://zovio.mahapatrasubhan07.workers.dev";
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
    "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Zovio-Linked-Device",
    "Vary": "Origin",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(self), camera=(self), microphone=(self)",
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

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = request.headers.get("Origin") || "*";
    const legacyOrigin = String(env.LEGACY_ORIGIN_URL || DEFAULT_LEGACY_ORIGIN).trim().replace(/\/+$/, "");

    if (request.method === "OPTIONS" && url.pathname.startsWith("/api/")) {
      return new Response(null, { status: 204, headers: securityHeaders(origin) });
    }

    const keyId = String(env.RAZORPAY_KEY_ID || DEFAULT_RAZORPAY_TEST_KEY_ID).trim();
    const keySecret = String(env.RAZORPAY_KEY_SECRET || "").trim();
    const testMode = !keyId || keyId.startsWith("rzp_test_");

    // 1. Native Edge Health Check
    if (url.pathname === "/api/health" && request.method === "GET") {
      return jsonResponse({
        ok: true,
        service: "zovio-cloudflare-pages",
        version: env.APP_VERSION || "1.1.35",
        razorpayConfigured: Boolean(keyId),
        serverOrderEnabled: Boolean(keyId && keySecret),
        testMode,
      }, 200, origin);
    }

    // 1b. Same-Origin Firebase Auth Proxy (`/__/auth/*`, `/__/firebase/*`) directly to Firebase Hosting
    if (url.pathname.startsWith("/__/auth") || url.pathname.startsWith("/__/firebase")) {
      const fbProject = String(env.FIREBASE_PROJECT_ID || "fireupp-d5c92").trim();
      const fbHost = `${fbProject}.firebaseapp.com`;
      const fbUrl = new URL(url.pathname + url.search, `https://${fbHost}`);
      const fbHeaders = new Headers(request.headers);
      fbHeaders.set("host", fbHost);
      fbHeaders.delete("content-length");
      return fetch(new Request(fbUrl.toString(), {
        method: request.method,
        headers: fbHeaders,
        body: request.method === "GET" || request.method === "HEAD" ? undefined : request.body,
        redirect: "manual",
      }));
    }

    // 1c. Direct App Installer Downloads (`/download/Zovio.apk` from Pages Edge CDN, `/download/Zovio_Setup.exe` from GitHub Raw)
    if (url.pathname === "/download/Zovio.apk" && (request.method === "GET" || request.method === "HEAD")) {
      const apkReq = new Request(new URL("/downloads/Zovio.apk", url.origin).toString(), { method: request.method });
      const apkRes = await env.ASSETS.fetch(apkReq);
      if (apkRes && apkRes.ok) {
        const hdrs = new Headers(apkRes.headers);
        hdrs.set("Content-Type", "application/vnd.android.package-archive");
        hdrs.set("Content-Disposition", 'attachment; filename="Zovio.apk"');
        hdrs.set("Cache-Control", "public, max-age=300");
        return new Response(request.method === "HEAD" ? null : apkRes.body, { status: 200, headers: hdrs });
      }
      return Response.redirect("https://raw.githubusercontent.com/NotSubhan77/Zovio/main/public/downloads/Zovio.apk", 302);
    }
    if (url.pathname === "/download/Zovio_Setup.exe" && (request.method === "GET" || request.method === "HEAD")) {
      return Response.redirect("https://raw.githubusercontent.com/NotSubhan77/Zovio/main/public/downloads/Zovio_Setup.exe", 302);
    }

    // 2. Native SpendTrace-pattern Razorpay Endpoints
    // If Pages does not hold RAZORPAY_KEY_SECRET locally, forward /api/razorpay/* to the Worker
    // (which already has RAZORPAY_KEY_SECRET and all 22 secrets stored securely).
    if (url.pathname.startsWith("/api/razorpay/") && !keySecret && legacyOrigin) {
      const upstreamUrl = new URL(url.pathname + url.search, legacyOrigin);
      const fwdHeaders = new Headers(request.headers);
      fwdHeaders.set("x-forwarded-host", url.host);
      fwdHeaders.set("x-forwarded-proto", url.protocol.replace(":", ""));
      return fetch(new Request(upstreamUrl.toString(), {
        method: request.method,
        headers: fwdHeaders,
        body: request.method === "GET" || request.method === "HEAD" ? undefined : request.body,
        redirect: "manual",
      }));
    }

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

    // 3. Forward WebSocket upgrades & remaining API / share / download routes to upstream origin during migration
    const isWsUpgrade = request.headers.get("Upgrade")?.toLowerCase() === "websocket";
    const isBackendRoute =
      isWsUpgrade ||
      url.pathname.startsWith("/api/") ||
      url.pathname.startsWith("/ws") ||
      url.pathname.startsWith("/download/") ||
      url.pathname.startsWith("/u/") ||
      url.pathname.startsWith("/c/") ||
      url.pathname.startsWith("/meet/");

    if (isBackendRoute && legacyOrigin) {
      const upstreamUrl = new URL(url.pathname + url.search, legacyOrigin);
      const fwdHeaders = new Headers(request.headers);
      fwdHeaders.set("x-forwarded-host", url.host);
      fwdHeaders.set("x-forwarded-proto", url.protocol.replace(":", ""));
      return fetch(new Request(upstreamUrl.toString(), {
        method: request.method,
        headers: fwdHeaders,
        body: request.method === "GET" || request.method === "HEAD" ? undefined : request.body,
        redirect: "manual",
      }));
    }

    // 4. Serve static assets directly from Cloudflare Pages Edge
    return env.ASSETS.fetch(request);
  },
};
