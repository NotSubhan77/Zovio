/**
 * Zovio Edge — 100% Native Cloudflare Workers + SQLite Durable Objects Backend
 * Zero Railway dependency, zero credit card required (runs on Cloudflare Workers Free Plan).
 *
 * Implements:
 *  - SQLite Durable Object persistence (`ZovioRealtimeHub`) for users, chats, messages,
 *    statuses, workspace (notes/tasks/calendar/whiteboard), meetings, calls, and encrypted file chunks
 *  - WebSocket Hibernation API (`ctx.acceptWebSocket` / `webSocketMessage` / `webSocketClose`)
 *    for live messaging, typing, presence, ZovioCasts admin promotions, WebRTC calls & LAN sync
 *  - Google Firebase Auth + Desktop/Android Auth sessions + Phone QR Device Linking
 *  - SpendTrace-grade Hardened Razorpay Billing & Plan Tiers (Free / Plus / Pro + AI quotas)
 *  - Native Gemini AI proxy (`/api/ai/*`) + GIPHY proxy + Same-Origin Firebase `/__/auth/*` proxy
 */
import { DurableObject } from "cloudflare:workers";

const APP_VERSION = "1.1.24";
const DEFAULT_RAZORPAY_TEST_KEY_ID = "rzp_test_TzXvVUr1oeHz60";
const PAYMENT_ID_RE = /^pay_[A-Za-z0-9]{10,24}$/;
const ORDER_ID_RE = /^order_[A-Za-z0-9]{10,24}$/;
const GB_BYTES = 1024 * 1024 * 1024;
const COLORS = ["#2563eb", "#0d9488", "#16a34a", "#d97706", "#dc2626", "#6366f1", "#0284c7", "#4f46e5"];

const ZOVIO_PLANS = {
  free: {
    id: "free",
    name: "Zovio Free",
    priceInr: 0,
    quotaBytes: Math.round(1.5 * GB_BYTES),
    maxScreenFps: 30,
    maxScreenRes: 720,
    proPerks: false,
    features: [
      "1.5 GB encrypted cloud storage",
      "720p 30fps screen sharing",
      "Standard stickers and Graphite / Paper themes",
      "5 daily Zovio AI requests (40 / month)",
    ],
  },
  plus: {
    id: "plus",
    name: "Zovio Plus",
    priceInr: 199,
    quotaBytes: 25 * GB_BYTES,
    maxScreenFps: 60,
    maxScreenRes: 1080,
    proPerks: true,
    features: [
      "25 GB encrypted cloud storage",
      "1080p 60fps smooth screen sharing",
      "Premium animated stickers and chat wallpapers",
      "Priority cloud sync across desktop and phone",
    ],
  },
  pro: {
    id: "pro",
    name: "Zovio Pro",
    priceInr: 499,
    quotaBytes: 100 * GB_BYTES,
    maxScreenFps: 60,
    maxScreenRes: 1080,
    proPerks: true,
    features: [
      "100 GB encrypted cloud storage",
      "1080p 60fps ultra-clear screen sharing",
      "All premium sticker packs and chat themes",
      "Full Google Drive backup + priority relay",
    ],
  },
};

const ZOVIO_AI_PLANS = {
  free: {
    id: "free",
    name: "Zovio AI Free",
    priceInr: 0,
    dailyLimit: 5,
    monthlyLimit: 40,
    badge: "Included",
    features: [
      "5 Zovio AI requests / day (40 / month)",
      "Chat assistant, smart replies, and summaries",
      "Calendar ticket and event extraction",
      "Unlimited anytime with your own Gemini API key",
    ],
  },
  ai_plus: {
    id: "ai_plus",
    name: "Zovio AI Plus",
    priceInr: 199,
    dailyLimit: 150,
    monthlyLimit: 2500,
    badge: "Popular",
    features: [
      "150 Zovio AI requests / day (2,500 / month)",
      "Powered by Google Gemini — no personal API key needed",
      "Full PDF & Ticket Vision Analysis",
      "Notes Writer, Study Flashcards & Chat Assistant",
    ],
  },
  ai_pro: {
    id: "ai_pro",
    name: "Zovio AI Pro",
    priceInr: 499,
    dailyLimit: 600,
    monthlyLimit: 12000,
    badge: "Best Value",
    features: [
      "600 Zovio AI requests / day (12,000 / month)",
      "Heavy Study, Large PDFs, Ticket Scans & Chats",
      "Priority Google Gemini Engine Quota",
      "Also supports your own Gemini key anytime",
    ],
  },
};

const now = () => Date.now();
const colorFor = (s) => COLORS[[...String(s || "z")].reduce((h, c) => ((h * 31 + c.charCodeAt(0)) >>> 0), 7) % COLORS.length];
const randHex = (n = 12) => Array.from(crypto.getRandomValues(new Uint8Array(n)), (b) => b.toString(16).padStart(2, "0")).join("");
const randId = (prefix = "id") => `${prefix}_${Date.now().toString(36)}${randHex(5)}`;

function corsHeaders(origin = "*") {
  return {
    "Access-Control-Allow-Origin": origin || "*",
    "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Zovio-Gemini-Key, X-Zovio-Linked-Device, X-Zovio-Seed-Secret",
    "Vary": "Origin",
    "X-Content-Type-Options": "nosniff",
  };
}

function json(data, status = 200, origin = "*") {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store, no-cache, must-revalidate",
      ...corsHeaders(origin),
    },
  });
}

const bad = (msg, status = 400, origin = "*") => json({ error: msg }, status, origin);

async function hmacSha256Hex(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return Array.from(new Uint8Array(sig), (b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function b64urlEncode(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64urlDecode(b64) {
  const pad = b64.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(pad + "=".repeat((4 - (pad.length % 4)) % 4));
  return new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
}

async function signToken(uid, secret) {
  const payload = b64urlEncode(JSON.stringify({ uid, iat: now() }));
  const sig = await hmacSha256Hex(secret, payload);
  return `${payload}.${sig}`;
}

async function verifyToken(token, secret) {
  if (!token || typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expected = await hmacSha256Hex(secret, payload);
  if (!timingSafeEqual(expected, sig)) return null;
  try {
    const data = JSON.parse(b64urlDecode(payload));
    return data?.uid || null;
  } catch {
    return null;
  }
}

function normalizeMeetingCode(input) {
  let raw = String(input || "").trim();
  if (!raw) return "";
  try {
    if (/^https?:\/\//i.test(raw)) {
      const u = new URL(raw);
      const q = u.searchParams.get("join") || u.searchParams.get("code") || u.searchParams.get("meet");
      if (q) raw = q;
      else if (/meet\//i.test(u.hash)) raw = u.hash.split(/meet\//i).pop();
      else if (/\/meet\//i.test(u.pathname)) raw = u.pathname.split(/\/meet\//i).pop();
    }
  } catch {}
  raw = raw
    .replace(/^[#?]+/, "")
    .replace(/^(join|code|meet)[=/]/i, "")
    .trim()
    .toLowerCase()
    .replace(/[\s_]+/g, "-")
    .replace(/[^a-z0-9-]/g, "")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "");
  const flat = raw.replace(/-/g, "");
  if (/^[a-z]{10}$/.test(flat)) return `${flat.slice(0, 3)}-${flat.slice(3, 7)}-${flat.slice(7)}`;
  return raw;
}

function genMeetingCode() {
  const a = "abcdefghijkmnpqrstuvwxyz";
  const b = crypto.getRandomValues(new Uint8Array(10));
  const s = Array.from(b, (x) => a[x % a.length]).join("");
  return `${s.slice(0, 3)}-${s.slice(3, 7)}-${s.slice(7)}`;
}

async function callGemini(apiKey, prompt, systemInstruction = "") {
  const model = "gemini-2.5-flash";
  const url = `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${encodeURIComponent(apiKey)}`;
  const body = {
    contents: [{ role: "user", parts: [{ text: String(prompt || "") }] }],
    ...(systemInstruction ? { systemInstruction: { parts: [{ text: systemInstruction }] } } : {}),
  };
  const r = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const j = await r.json().catch(() => null);
  if (!r.ok) throw new Error(j?.error?.message || `Gemini HTTP ${r.status}`);
  const text = (j?.candidates?.[0]?.content?.parts || []).map((p) => p.text || "").join("\n").trim();
  return { text, model };
}

/**
 * Primary SQLite-backed Durable Object running the full Zovio Backend + WebSockets.
 */
export class ZovioRealtimeHub extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    ctx.blockConcurrencyWhile(async () => {
      this.sql.exec(`
        CREATE TABLE IF NOT EXISTS docs (
          col TEXT NOT NULL,
          id TEXT NOT NULL,
          data TEXT NOT NULL,
          updated_at INTEGER NOT NULL,
          PRIMARY KEY (col, id)
        );
        CREATE INDEX IF NOT EXISTS idx_docs_col ON docs(col);
        CREATE TABLE IF NOT EXISTS file_chunks (
          file_id TEXT NOT NULL,
          idx INTEGER NOT NULL,
          chunk BLOB NOT NULL,
          PRIMARY KEY (file_id, idx)
        );
        CREATE TABLE IF NOT EXISTS ephemeral (
          kind TEXT NOT NULL,
          id TEXT NOT NULL,
          data TEXT NOT NULL,
          expires_at INTEGER NOT NULL,
          PRIMARY KEY (kind, id)
        );
      `);
    });
  }

  getSecret() {
    return String(this.env.JWT_SECRET || this.env.TOKEN_SECRET || "zovio-cf-edge-jwt-v1-secret-2026");
  }

  getRazorpay() {
    const keyId = String(this.env.RAZORPAY_KEY_ID || DEFAULT_RAZORPAY_TEST_KEY_ID).trim();
    const keySecret = String(this.env.RAZORPAY_KEY_SECRET || "").trim();
    const testMode = !keyId || keyId.startsWith("rzp_test_");
    return { keyId, keySecret, testMode, serverOrderEnabled: Boolean(keyId && keySecret) };
  }

  // ---- SQLite Document Store Helpers ----
  getDoc(col, id) {
    if (!id) return null;
    const row = this.sql.exec("SELECT data FROM docs WHERE col = ? AND id = ?", col, String(id)).toArray()[0];
    return row ? JSON.parse(row.data) : null;
  }

  listDocs(col) {
    return this.sql.exec("SELECT data FROM docs WHERE col = ?", col).toArray().map((r) => JSON.parse(r.data));
  }

  findDocs(col, pred) {
    return this.listDocs(col).filter(pred);
  }

  findOneDoc(col, pred) {
    for (const d of this.listDocs(col)) if (pred(d)) return d;
    return null;
  }

  putDoc(col, doc, prefix = col[0]) {
    const item = { ...doc };
    if (!item.id) item.id = randId(prefix);
    const ts = now();
    if (!item.createdAt) item.createdAt = ts;
    this.sql.exec(
      "INSERT OR REPLACE INTO docs (col, id, data, updated_at) VALUES (?, ?, ?, ?)",
      col,
      String(item.id),
      JSON.stringify(item),
      ts
    );
    return item;
  }

  updateDoc(col, id, patchOrFn) {
    const cur = this.getDoc(col, id);
    if (!cur) return null;
    let next;
    if (typeof patchOrFn === "function") {
      next = { ...cur };
      patchOrFn(next);
    } else {
      next = { ...cur, ...patchOrFn };
    }
    this.putDoc(col, next);
    return next;
  }

  removeDoc(col, id) {
    this.sql.exec("DELETE FROM docs WHERE col = ? AND id = ?", col, String(id));
  }

  setEphemeral(kind, id, data, ttlMs) {
    this.sql.exec(
      "INSERT OR REPLACE INTO ephemeral (kind, id, data, expires_at) VALUES (?, ?, ?, ?)",
      kind,
      String(id),
      JSON.stringify(data),
      now() + ttlMs
    );
  }

  getEphemeral(kind, id) {
    const row = this.sql.exec("SELECT data, expires_at FROM ephemeral WHERE kind = ? AND id = ?", kind, String(id)).toArray()[0];
    if (!row) return null;
    if (Number(row.expires_at) < now()) {
      this.sql.exec("DELETE FROM ephemeral WHERE kind = ? AND id = ?", kind, String(id));
      return null;
    }
    return JSON.parse(row.data);
  }

  delEphemeral(kind, id) {
    this.sql.exec("DELETE FROM ephemeral WHERE kind = ? AND id = ?", kind, String(id));
  }

  // ---- WebSocket Helpers (Hibernation API) ----
  broadcastAll(eventObj, excludeUid = null) {
    const raw = JSON.stringify(eventObj);
    for (const ws of this.ctx.getWebSockets()) {
      try {
        const att = ws.deserializeAttachment();
        if (excludeUid && att?.uid === excludeUid) continue;
        ws.send(raw);
      } catch {}
    }
  }

  // ---- View Builders (1:1 compatible with public/js/*) ----
  getUserPlanInfo(u) {
    const raw = String(u?.plan || "free").toLowerCase();
    if ((raw === "plus" || raw === "pro") && ZOVIO_PLANS[raw]) {
      const exp = Number(u?.planExpiresAt || 0);
      if (!exp || exp > now()) return ZOVIO_PLANS[raw];
    }
    return ZOVIO_PLANS.free;
  }

  getEffectiveAiPlan(u) {
    const raw = String(u?.aiPlan || "free").toLowerCase();
    if ((raw === "ai_plus" || raw === "ai_pro") && ZOVIO_AI_PLANS[raw]) {
      const exp = Number(u?.aiPlanExpiresAt || 0);
      if (!exp || exp > now()) return ZOVIO_AI_PLANS[raw];
    }
    return ZOVIO_AI_PLANS.free;
  }

  getAiQuotaSummary(u, hasCustomKey = false) {
    const plan = this.getEffectiveAiPlan(u);
    const d = new Date();
    const dayKey = d.toISOString().slice(0, 10);
    const monthKey = d.toISOString().slice(0, 7);
    const resetsAt = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1);
    const usage = u?.aiUsage || {};
    const dailyUsed = usage.dayKey === dayKey ? Number(usage.dailyUsed || 0) : 0;
    const monthlyUsed = usage.monthKey === monthKey ? Number(usage.monthlyUsed || 0) : 0;
    return {
      planId: plan.id,
      planName: plan.name,
      dailyLimit: plan.dailyLimit,
      monthlyLimit: plan.monthlyLimit,
      dailyUsed,
      monthlyUsed,
      dailyRemaining: Math.max(0, plan.dailyLimit - dailyUsed),
      monthlyRemaining: Math.max(0, plan.monthlyLimit - monthlyUsed),
      resetsAt,
      planExpiresAt: plan.id !== "free" ? u?.aiPlanExpiresAt || null : null,
      usingOwnKey: hasCustomKey,
      unlimited: hasCustomKey,
    };
  }

  computeCloudUsage(uid) {
    let filesBytes = 0, workspaceBytes = 0, messagesBytes = 0, statusesBytes = 0;
    for (const f of this.findDocs("files", (x) => x.ownerId === uid)) filesBytes += Number(f.size || 0);
    for (const w of this.findDocs("workspace", (x) => x.ownerId === uid)) workspaceBytes += JSON.stringify(w).length;
    for (const m of this.findDocs("messages", (x) => x.senderId === uid)) messagesBytes += JSON.stringify(m).length;
    for (const s of this.findDocs("statuses", (x) => x.ownerId === uid)) statusesBytes += JSON.stringify(s).length;
    return { filesBytes, workspaceBytes, messagesBytes, statusesBytes, totalBytes: filesBytes + workspaceBytes + messagesBytes + statusesBytes };
  }

  publicUser(u) {
    if (!u) return null;
    const plan = this.getUserPlanInfo(u);
    const hasCustomPhoto = u.avatar && typeof u.avatar === "string" && u.avatar.startsWith("data:image/");
    return {
      id: u.id,
      username: u.username,
      name: u.name,
      email: u.email || `${u.username}@gmail.com`,
      bio: u.bio || "",
      avatar: hasCustomPhoto ? u.avatar : (u.avatar || null),
      avatarColor: u.avatarColor || colorFor(u.username || "user"),
      phone: u.phone || "",
      pronouns: u.pronouns || "",
      location: u.location || "",
      statusText: u.statusText || "",
      publicKey: u.publicKey || null,
      lastSeen: u.lastSeen || now(),
      online: this.isOnline(u.id),
      canMention: true,
      plan: plan.id,
      isPro: plan.proPerks,
    };
  }

  selfUser(u) {
    const defaultPrefs = {
      readReceipts: true,
      showOnline: true,
      sounds: true,
      animations: true,
      enterToSend: true,
      enterToSendMobile: false,
      compactMode: false,
      notifyPreview: true,
      backupScheduleDays: 7,
      gdriveEmail: null,
      lastGdriveBackupAt: null,
    };
    const userPrefs = { ...defaultPrefs, ...(u.preferences || u.prefs || {}) };
    const plan = this.getUserPlanInfo(u);
    const aiPlan = this.getEffectiveAiPlan(u);
    const usage = this.computeCloudUsage(u.id);
    return {
      ...this.publicUser(u),
      prefs: userPrefs,
      preferences: userPrefs,
      plan: plan.id,
      planName: plan.name,
      planPriceInr: plan.priceInr,
      planExpiresAt: u.planExpiresAt || null,
      proPerks: plan.proPerks,
      cloudQuotaBytes: plan.quotaBytes,
      cloudUsedBytes: usage.totalBytes,
      cloudBreakdown: usage,
      aiPlan: aiPlan.id,
      aiPlanName: aiPlan.name,
      aiPlanExpiresAt: aiPlan.id !== "free" ? u.aiPlanExpiresAt || null : null,
      aiQuota: this.getAiQuotaSummary(u),
      friends: Array.isArray(u.friends) ? u.friends : [],
      blockedUsers: Array.isArray(u.blockedUsers) ? u.blockedUsers : [],
      mutedChats: Array.isArray(u.mutedChats) ? u.mutedChats : [],
      lockedChats: Array.isArray(u.lockedChats) ? u.lockedChats : [],
      hiddenChats: Array.isArray(u.hiddenChats) ? u.hiddenChats : [],
      hasChatLockPin: Boolean(u.chatLockHash && u.chatLockSalt),
      chatLockClientSalt: u.chatLockClientSalt || null,
      chatLockClientVerifier: u.chatLockClientVerifier || null,
      statusPrivacy: u.statusPrivacy || { mode: "friends", exceptIds: [], onlyIds: [] },
      bioPrivacy: u.bioPrivacy || { mode: "friends", exceptIds: [], onlyIds: [] },
      phonePrivacy: u.phonePrivacy || { mode: "friends", exceptIds: [], onlyIds: [] },
      mentionPrivacy: u.mentionPrivacy || { mode: "everyone", exceptIds: [], onlyIds: [] },
      customUsernameSet: Boolean(u.customUsernameSet),
      lastUsernameChange: u.lastUsernameChange || null,
      kdfSalt: u.kdfSalt || null,
      wrappedPrivateKey: u.wrappedPrivateKey || null,
      wrappedVaultKey: u.wrappedVaultKey || null,
    };
  }

  isAdmin(chat, uid) {
    return Boolean(chat && ((chat.admins || []).includes(uid) || chat.ownerId === uid));
  }

  audience(chat) {
    const s = new Set(chat.members || []);
    (chat.followers || []).forEach((f) => s.add(f));
    (chat.admins || []).forEach((a) => s.add(a));
    if (chat.ownerId) s.add(chat.ownerId);
    return [...s];
  }

  messagesOf(chatId) {
    return this.findDocs("messages", (m) => m.chatId === chatId).sort((a, b) => (a.ts || 0) - (b.ts || 0));
  }

  msgView(m) {
    const { viewers, ...rest } = m;
    return { ...rest, views: viewers ? viewers.length : undefined };
  }

  chatView(chat, uid) {
    const msgs = this.messagesOf(chat.id).filter((m) => !(m.deletedFor || []).includes(uid));
    const last = msgs[msgs.length - 1] || null;
    const userObj = this.getDoc("users", uid);
    const acceptedBy = Array.isArray(chat.acceptedBy) ? chat.acceptedBy : [chat.ownerId];
    const base = {
      id: chat.id,
      type: chat.type,
      name: chat.name,
      description: chat.description || "",
      emoji: chat.emoji || "",
      avatar: chat.avatar || null,
      avatarColor: chat.avatarColor || colorFor(chat.name || chat.id),
      ownerId: chat.ownerId,
      admins: chat.admins || [],
      createdAt: chat.createdAt,
      links: Array.isArray(chat.links) ? chat.links : [],
      settings: chat.settings || {},
      keyVersion: chat.keyVersion || 1,
      lastMessage: last ? this.msgView(last) : null,
      pinnedMessageId: chat.pinnedMessageId || null,
      isPinnedChat: Boolean(userObj?.pinnedChats?.includes(chat.id)),
      isLockedChat: Boolean(userObj?.lockedChats?.includes(chat.id)),
      isHiddenChat: Boolean(userObj?.hiddenChats?.includes(chat.id)),
      acceptedBy,
      isAccepted:
        chat.type === "dm"
          ? acceptedBy.includes(uid) || Boolean(userObj?.friends?.includes((chat.members || []).find((m) => m !== uid)))
          : chat.type === "group"
            ? chat.ownerId === uid || acceptedBy.includes(uid) || Boolean(userObj?.friends?.includes(chat.ownerId))
            : true,
      isMuted: Boolean(userObj?.mutedChats?.includes(chat.id)),
      isDeleted: Boolean((chat.deletedBy || []).includes(uid)),
      deletedBy: chat.deletedBy || [],
      updatedAt: last ? last.ts : chat.createdAt,
      unread: msgs.filter((m) => m.senderId !== uid && !(m.readBy || []).includes(uid) && m.kind !== "system").length,
    };
    if (chat.type === "channel") {
      const following = (chat.followers || []).includes(uid) || this.isAdmin(chat, uid);
      return {
        ...base,
        handle: chat.handle,
        followerCount: (chat.followers || []).length,
        isFollowing: following,
        isAdmin: this.isAdmin(chat, uid),
        unread: following ? base.unread : 0,
      };
    }
    const myKeys = {};
    for (const [v, entries] of Object.entries(chat.keys || {})) {
      if (entries && entries[uid]) myKeys[v] = entries[uid];
    }
    const memberIds = Array.isArray(chat.members) ? chat.members : [];
    const members = memberIds
      .map((id) => this.publicUser(this.getDoc("users", id)) || { id, name: "Zovio User", username: "", avatar: null, avatarColor: colorFor(id), online: this.isOnline(id) })
      .filter(Boolean);
    return { ...base, memberIds, members, keys: myKeys };
  }

  pushChat(chat, extra = []) {
    new Set([...this.audience(chat), ...extra]).forEach((uid) => {
      if ((chat.deletedBy || []).includes(uid)) return;
      this.sendToUser(uid, { type: "chat:upsert", chat: this.chatView(chat, uid) });
    });
  }

  pushMsg(chat, m, type = "msg:update") {
    const view = this.msgView(m);
    this.audience(chat).forEach((uid) => {
      if ((chat.deletedBy || []).includes(uid)) return;
      this.sendToUser(uid, { type, message: view });
    });
  }

  meetingView(m) {
    const live = this.ctx.getWebSockets(`room:${m.code}`).length;
    return { ...m, host: this.publicUser(this.getDoc("users", m.hostId)), live };
  }

  async verifyRazorpayStrict({ planId, expectedInr, paymentId, orderId, signature, expectedOrderId = "" }) {
    const gw = this.getRazorpay();
    const cleanPayId = String(paymentId || "").trim();
    const cleanOrdId = String(orderId || "").trim();
    const cleanSig = String(signature || "").trim();
    if (!PAYMENT_ID_RE.test(cleanPayId)) return { verified: false, status: 400, error: "Invalid Razorpay payment ID format." };
    if (expectedOrderId && cleanOrdId && cleanOrdId !== expectedOrderId) return { verified: false, status: 403, error: "Order ID mismatch." };

    if (gw.keySecret) {
      if (!ORDER_ID_RE.test(cleanOrdId) || !cleanSig) return { verified: false, status: 403, error: "Missing order ID or signature." };
      const expectedSig = await hmacSha256Hex(gw.keySecret, `${cleanOrdId}|${cleanPayId}`);
      if (!timingSafeEqual(expectedSig, cleanSig)) return { verified: false, status: 403, error: "Payment signature verification failed." };
      const basicAuth = btoa(`${gw.keyId}:${gw.keySecret}`);
      const payRes = await fetch(`https://api.razorpay.com/v1/payments/${encodeURIComponent(cleanPayId)}`, {
        headers: { Authorization: `Basic ${basicAuth}` },
      });
      const payJson = await payRes.json().catch(() => null);
      if (!payRes.ok || !payJson) return { verified: false, status: 502, error: "Could not confirm payment with Razorpay." };
      const validStatus = payJson.status === "captured" || payJson.status === "authorized";
      const validAmount = Number(payJson.amount) === expectedInr * 100;
      const validCurrency = String(payJson.currency || "").toUpperCase() === "INR";
      const validOrder = payJson.order_id === cleanOrdId;
      if (!validStatus || !validAmount || !validCurrency || !validOrder) {
        return { verified: false, status: 403, error: "Payment amount, currency, status, or order mismatch." };
      }
      return { verified: true, mode: gw.testMode ? "test_server_verified" : "live_server_verified", paymentId: cleanPayId };
    }
    if (!gw.testMode) return { verified: false, status: 403, error: "Live payment verification requires RAZORPAY_KEY_SECRET." };
    return { verified: true, mode: "test_mode_verified", paymentId: cleanPayId };
  }

  async requireAuth(request, origin) {
    const authHeader = request.headers.get("Authorization") || "";
    const token = authHeader.replace(/^Bearer\s+/i, "").trim();
    const uid = await verifyToken(token, this.getSecret());
    if (!uid) return { err: json({ error: "Session expired — please sign in again", code: "SESSION_INVALID" }, 401, origin) };
    const user = this.getDoc("users", uid);
    if (!user) return { err: json({ error: "Session expired — please sign in again", code: "USER_NOT_FOUND" }, 401, origin) };
    const linkedDevId = String(request.headers.get("x-zovio-linked-device") || "").trim();
    if (linkedDevId && (user.revokedLinkedDeviceIds || []).includes(linkedDevId)) {
      return { err: json({ error: "This device was unlinked from your phone", code: "DEVICE_UNLINKED" }, 401, origin) };
    }
    return { uid, user };
  }

  // ---- Main HTTP + WebSocket Router inside Durable Object ----
  async fetch(request) {
    const url = new URL(request.url);
    const origin = request.headers.get("Origin") || "*";
    const path = url.pathname;
    const method = request.method;

    if (method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders(origin) });

    // WebSocket Upgrade (works on `/` and `/ws`)
    if (request.headers.get("Upgrade")?.toLowerCase() === "websocket") {
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      const connId = randHex(8);
      this.ctx.acceptWebSocket(server, [`conn:${connId}`]);
      server.serializeAttachment({ connId, uid: null, active: true, room: null, connectedAt: now() });
      return new Response(null, { status: 101, webSocket: client });
    }

    const readJson = async () => {
      try { return await request.json(); } catch { return {}; }
    };

    try {
      // ---- Health, Version, Config ----
      if (path === "/api/health" || path === "/api/status") {
        const gw = this.getRazorpay();
        return json({
          ok: true,
          service: "zovio-cloudflare-native",
          version: this.env.APP_VERSION || APP_VERSION,
          durableObjects: true,
          sqlite: true,
          razorpayConfigured: Boolean(gw.keyId),
          serverOrderEnabled: gw.serverOrderEnabled,
          testMode: gw.testMode,
        }, 200, origin);
      }

      if (path === "/api/app/version") {
        const ver = this.env.APP_VERSION || APP_VERSION;
        return json({
          version: ver,
          buildHash: `zovio-v${ver}`,
          downloadUrl: "https://github.com/NotSubhan77/Zovio/releases/latest",
          apkDownloadUrl: "https://github.com/NotSubhan77/Zovio/releases/latest",
          releaseUrl: "https://github.com/NotSubhan77/Zovio/releases/latest",
          mandatory: false,
        }, 200, origin);
      }

      if (path === "/api/config") {
        return json({
          sameOriginFirebaseAuth: true,
          googleClientId: this.env.GOOGLE_CLIENT_ID || null,
          firebase: {
            projectId: this.env.FIREBASE_PROJECT_ID || "fireupp-d5c92",
            apiKey: this.env.FIREBASE_API_KEY || "AIzaSyAL82esHaHZ4J0uhuWOQJgBXqgsjfhap9c",
            authDomain: `${this.env.FIREBASE_PROJECT_ID || "fireupp-d5c92"}.firebaseapp.com`,
            storageBucket: this.env.FIREBASE_STORAGE_BUCKET || "fireupp-d5c92.firebasestorage.app",
            messagingSenderId: "438704653281",
            appId: "1:438704653281:web:20ed0dc1db7920ff52c8a0",
            measurementId: "G-F3G30CLD5C",
          },
        }, 200, origin);
      }

      // ---- Desktop Auth Session Bridge ----
      if (path === "/api/auth/desktop-session" && method === "POST") {
        const b = await readJson();
        if (!b.session || !b.authData) return bad("Session ID and authData required", 400, origin);
        this.setEphemeral("desktop_auth", b.session, { authData: b.authData }, 180000);
        return json({ ok: true }, 200, origin);
      }
      if (path === "/api/auth/desktop-session" && method === "GET") {
        const sid = url.searchParams.get("session");
        if (!sid) return bad("Missing session parameter", 400, origin);
        const entry = this.getEphemeral("desktop_auth", sid);
        if (entry) {
          this.delEphemeral("desktop_auth", sid);
          return json({ ready: true, authData: entry.authData }, 200, origin);
        }
        return json({ ready: false }, 200, origin);
      }

      // ---- Google Firebase Auth ----
      if (path === "/api/auth/google/firebase" && method === "POST") {
        const b = await readJson();
        const cleanEmail = String(b.email || "").trim().toLowerCase();
        if (!cleanEmail || !cleanEmail.includes("@")) return bad("A valid Google email address is required", 400, origin);

        // Verify Firebase ID token with Google Identity Toolkit if provided
        if (b.idToken) {
          const fbKey = this.env.FIREBASE_API_KEY || "AIzaSyAL82esHaHZ4J0uhuWOQJgBXqgsjfhap9c";
          const vr = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(fbKey)}`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ idToken: b.idToken }),
          }).catch(() => null);
          if (vr && vr.ok) {
            const vj = await vr.json().catch(() => null);
            const verifiedEmail = String(vj?.users?.[0]?.email || "").toLowerCase();
            if (verifiedEmail && verifiedEmail !== cleanEmail) {
              return bad("Google token email mismatch", 403, origin);
            }
          }
        }

        let u = this.findOneDoc("users", (x) => (x.email || "").toLowerCase() === cleanEmail || (b.firebaseUid && x.firebaseUid === b.firebaseUid));
        if (u) {
          const patch = { lastSeen: now(), emailVerified: true };
          if (b.firebaseUid && !u.firebaseUid) patch.firebaseUid = b.firebaseUid;
          if (b.avatar && (!u.avatar || u.avatar.startsWith("http"))) patch.avatar = b.avatar;
          if (b.name && (!u.name || u.name === u.username)) patch.name = b.name;
          if (b.publicKey && !u.publicKey) patch.publicKey = b.publicKey;
          if (b.wrappedPrivateKey && !u.wrappedPrivateKey) patch.wrappedPrivateKey = b.wrappedPrivateKey;
          if (b.wrappedVaultKey && !u.wrappedVaultKey) patch.wrappedVaultKey = b.wrappedVaultKey;
          if (b.kdfSalt && !u.kdfSalt) patch.kdfSalt = b.kdfSalt;
          u = this.updateDoc("users", u.id, patch);
          const token = await signToken(u.id, this.getSecret());
          return json({ token, user: this.selfUser(u), exists: true }, 200, origin);
        }

        const baseU = cleanEmail.split("@")[0].replace(/[^a-z0-9_]/g, "");
        let finalUsername = baseU.length >= 3 ? baseU : `user_${baseU}_${Date.now().toString(36).slice(-4)}`;
        if (this.findOneDoc("users", (x) => String(x.username || "").toLowerCase() === finalUsername.toLowerCase())) {
          finalUsername = `${finalUsername}_${Date.now().toString(36).slice(-3)}`;
        }
        const newUser = this.putDoc("users", {
          email: cleanEmail,
          emailVerified: true,
          firebaseUid: b.firebaseUid || null,
          username: finalUsername,
          name: String(b.name || cleanEmail.split("@")[0]).trim().slice(0, 64),
          phone: "",
          bio: "",
          avatar: b.avatar || null,
          avatarColor: colorFor(finalUsername),
          kdfSalt: b.kdfSalt || randHex(16),
          publicKey: b.publicKey || null,
          wrappedPrivateKey: b.wrappedPrivateKey || null,
          wrappedVaultKey: b.wrappedVaultKey || null,
          createdAt: now(),
          lastSeen: now(),
          friends: [],
          blockedUsers: [],
          mutedChats: [],
          pinnedChats: [],
          lockedChats: [],
          hiddenChats: [],
          statusPrivacy: { mode: "friends", exceptIds: [], onlyIds: [] },
          bioPrivacy: { mode: "everyone", exceptIds: [], onlyIds: [] },
          phonePrivacy: { mode: "friends", exceptIds: [], onlyIds: [] },
          mentionPrivacy: { mode: "everyone", exceptIds: [], onlyIds: [] },
          preferences: {
            readReceipts: true,
            showOnline: true,
            sounds: true,
            animations: true,
            enterToSend: true,
            enterToSendMobile: false,
            compactMode: false,
            notifyPreview: true,
          },
        }, "u");
        const token = await signToken(newUser.id, this.getSecret());
        return json({ token, user: this.selfUser(newUser), exists: false }, 200, origin);
      }

      if (path === "/api/auth/google/update-keys" && method === "POST") {
        const b = await readJson();
        const cleanEmail = String(b.email || "").trim().toLowerCase();
        const u = this.findOneDoc("users", (x) => (x.email || "").toLowerCase() === cleanEmail || (b.firebaseUid && x.firebaseUid === b.firebaseUid));
        if (!u) return bad("User not found", 404, origin);
        const updated = this.updateDoc("users", u.id, {
          ...(b.kdfSalt ? { kdfSalt: b.kdfSalt } : {}),
          ...(b.publicKey ? { publicKey: b.publicKey } : {}),
          ...(b.wrappedPrivateKey ? { wrappedPrivateKey: b.wrappedPrivateKey } : {}),
          ...(b.wrappedVaultKey ? { wrappedVaultKey: b.wrappedVaultKey } : {}),
        });
        return json({ ok: true, user: this.selfUser(updated) }, 200, origin);
      }

      // ---- QR Device Linking ----
      if (path === "/api/device-link/create" && method === "POST") {
        const b = await readJson();
        if (!b.pubJwk || b.pubJwk.kty !== "EC") return bad("Valid ECDH public key required", 400, origin);
        const sid = randHex(16);
        const requesterLabel = String(b.deviceLabel || "Zovio Desktop").trim().slice(0, 60);
        this.setEphemeral("device_link", sid, { status: "waiting", pubJwk: b.pubJwk, requesterLabel }, 300000);
        return json({ ok: true, sid, expiresInSec: 300, deviceLabel: requesterLabel }, 200, origin);
      }
      if (path.startsWith("/api/device-link/poll/") && method === "GET") {
        const sid = decodeURIComponent(path.slice("/api/device-link/poll/".length));
        const s = this.getEphemeral("device_link", sid);
        if (!s) return bad("Pairing QR expired — generate a new QR code", 404, origin);
        if (s.status === "approved") {
          this.delEphemeral("device_link", sid);
          return json({ status: "approved", pubPhone: s.pubPhone, iv: s.iv, ct: s.ct }, 200, origin);
        }
        return json({ status: "waiting", pubJwk: s.pubJwk }, 200, origin);
      }

      // ---- Public Checkout & Razorpay Config ----
      if (path === "/api/razorpay/config" && method === "GET") {
        const gw = this.getRazorpay();
        return json({
          keyId: gw.keyId,
          billing: "monthly_only",
          testMode: gw.testMode,
          serverOrderEnabled: gw.serverOrderEnabled,
          plans: { plus: 199, pro: 499, ai_plus: 199, ai_pro: 499 },
        }, 200, origin);
      }
      if (path.startsWith("/api/billing/public-session/") && method === "GET") {
        const sid = decodeURIComponent(path.slice("/api/billing/public-session/".length));
        const sess = this.getEphemeral("checkout", sid);
        if (!sess) return bad("Checkout session expired", 404, origin);
        return json({
          keyId: sess.keyId, orderId: sess.orderId, amount: sess.amount, currency: sess.currency,
          planId: sess.planId, planName: sess.planName, planDesc: sess.planDesc,
          name: sess.name, email: sess.email, paid: Boolean(sess.paid),
        }, 200, origin);
      }
      if (path === "/api/billing/complete-checkout" && method === "POST") {
        const b = await readJson();
        const sess = this.getEphemeral("checkout", b.sid);
        if (!sess) return bad("Checkout session expired", 404, origin);
        if (sess.paid) return json({ ok: true, verified: true, user: sess.user }, 200, origin);
        const plan = sess.kind === "ai" ? ZOVIO_AI_PLANS[sess.planId] : ZOVIO_PLANS[sess.planId];
        if (!plan) return bad("Invalid plan", 400, origin);
        const check = await this.verifyRazorpayStrict({
          planId: plan.id, expectedInr: plan.priceInr,
          paymentId: b.razorpay_payment_id, orderId: b.razorpay_order_id, signature: b.razorpay_signature,
          expectedOrderId: sess.orderId || "",
        });
        if (!check.verified) return bad(check.error, check.status || 403, origin);
        const expiresAt = plan.id === "free" ? null : now() + 30 * 86400000;
        const updated = this.updateDoc("users", sess.uid, sess.kind === "ai"
          ? { aiPlan: plan.id, aiPlanUpdatedAt: now(), aiPlanExpiresAt: expiresAt }
          : { plan: plan.id, planUpdatedAt: now(), planExpiresAt: expiresAt });
        const self = this.selfUser(updated);
        this.sendToUser(sess.uid, { type: "user:self", user: self });
        this.setEphemeral("checkout", b.sid, { ...sess, paid: true, user: self }, 600000);
        return json({ ok: true, verified: true, mode: check.mode, paymentId: check.paymentId, user: self }, 200, origin);
      }

      if (path === "/api/users/check-username" && method === "GET") {
        const raw = String(url.searchParams.get("username") || "").trim().toLowerCase().replace(/^@+/, "");
        if (!/^[a-z0-9_]{3,24}$/.test(raw)) return json({ available: false, reason: "3–24 lowercase letters, numbers, or _" }, 200, origin);
        const taken = Boolean(this.findOneDoc("users", (u) => String(u.username || "").toLowerCase() === raw));
        return json({ available: !taken }, 200, origin);
      }

      if (path === "/api/presence/offline" && method === "POST") {
        return json({ ok: true }, 200, origin);
      }

      // ---- GIPHY Proxy ----
      if (path === "/api/giphy/trending" || path === "/api/giphy/search") {
        const gKey = this.env.GIPHY_API_KEY || "dc6zaTOxFJmzC";
        const q = url.searchParams.get("q") || "";
        const limit = Math.min(30, Math.max(1, Number(url.searchParams.get("limit") || 20)));
        const gUrl = path.endsWith("/trending")
          ? `https://api.giphy.com/v1/gifs/trending?api_key=${encodeURIComponent(gKey)}&limit=${limit}&rating=pg`
          : `https://api.giphy.com/v1/gifs/search?api_key=${encodeURIComponent(gKey)}&q=${encodeURIComponent(q)}&limit=${limit}&rating=pg`;
        const gr = await fetch(gUrl).catch(() => null);
        if (!gr || !gr.ok) return json({ data: [] }, 200, origin);
        return json(await gr.json(), 200, origin);
      }

      // ---- One-time Backup Seed Import (protected by env.SEED_SECRET) ----
      if (path === "/api/admin/import-backup" && method === "POST") {
        const secret = this.env.SEED_SECRET;
        if (!secret || request.headers.get("X-Zovio-Seed-Secret") !== secret) return bad("Forbidden", 403, origin);
        const b = await readJson();
        const cols = b.collections || b;
        let imported = 0;
        for (const [col, items] of Object.entries(cols)) {
          if (!["users", "chats", "messages", "statuses", "workspace", "meetings", "calls", "files"].includes(col)) continue;
          const list = Array.isArray(items) ? items : Object.values(items || {});
          for (const item of list) {
            if (item && item.id) {
              this.putDoc(col, item);
              imported++;
            }
          }
        }
        return json({ ok: true, imported }, 200, origin);
      }

      // =========================================================================
      // AUTHENTICATED ROUTES BELOW
      // =========================================================================
      const auth = await this.requireAuth(request, origin);
      if (auth.err) return auth.err;
      const { uid, user } = auth;

      // ---- Profile & Settings ----
      if (path === "/api/me" && method === "GET") return json(this.selfUser(user), 200, origin);
      if (path === "/api/me" && method === "PATCH") {
        const b = await readJson();
        const allowed = ["name", "bio", "avatar", "avatarColor", "phone", "pronouns", "location", "statusText", "preferences", "prefs", "statusPrivacy", "bioPrivacy", "phonePrivacy", "mentionPrivacy", "publicKey", "wrappedPrivateKey", "wrappedVaultKey", "kdfSalt"];
        const patch = {};
        for (const k of allowed) if (b[k] !== undefined) patch[k] = b[k];
        if (b.preferences) patch.prefs = b.preferences;
        if (b.prefs) patch.preferences = b.prefs;
        if (b.username) {
          const clean = String(b.username).trim().toLowerCase().replace(/^@+/, "");
          if (!/^[a-z0-9_]{3,24}$/.test(clean)) return bad("Invalid username", 400, origin);
          const dup = this.findOneDoc("users", (x) => x.id !== uid && String(x.username || "").toLowerCase() === clean);
          if (dup) return bad("Username already taken", 409, origin);
          patch.username = clean;
          patch.customUsernameSet = true;
          patch.lastUsernameChange = now();
        }
        const updated = this.updateDoc("users", uid, patch);
        const self = this.selfUser(updated);
        this.sendToUser(uid, { type: "user:self", user: self });
        return json(self, 200, origin);
      }

      if (path === "/api/auth/delete-account" && method === "POST") {
        this.removeDoc("users", uid);
        return json({ ok: true }, 200, origin);
      }

      // ---- Device Linking (Authenticated) ----
      if (path === "/api/device-link/approve" && method === "POST") {
        const b = await readJson();
        const s = this.getEphemeral("device_link", b.sid);
        if (!s) return bad("Pairing QR expired", 404, origin);
        this.setEphemeral("device_link", b.sid, { ...s, status: "approved", pubPhone: b.pubPhone, iv: b.iv, ct: b.ct }, 120000);
        const linkedDeviceId = String(b.sid).slice(0, 12);
        const list = (user.linkedDevices || []).filter((d) => d.id !== linkedDeviceId).slice(-14);
        list.push({ id: linkedDeviceId, label: String(s.requesterLabel || b.deviceLabel || "Zovio Desktop").slice(0, 60), linkedAt: now() });
        this.updateDoc("users", uid, { linkedDevices: list });
        return json({ ok: true, linkedDeviceId, linkedDevices: list }, 200, origin);
      }
      if (path === "/api/device-link/devices" && method === "GET") {
        return json({ linkedDevices: user.linkedDevices || [], primaryPhone: user.primaryPhone || null, onlinePeers: [] }, 200, origin);
      }
      if (path.startsWith("/api/device-link/devices/") && method === "DELETE") {
        const did = decodeURIComponent(path.slice("/api/device-link/devices/".length));
        const next = (user.linkedDevices || []).filter((d) => d.id !== did);
        const revoked = [...new Set([...(user.revokedLinkedDeviceIds || []), did])].slice(-50);
        this.updateDoc("users", uid, { linkedDevices: next, revokedLinkedDeviceIds: revoked });
        this.sendToUser(uid, { type: "device:unlinked", deviceId: did });
        return json({ ok: true, linkedDevices: next }, 200, origin);
      }

      // ---- Contacts / Friends / Block / Users ----
      if (path === "/api/friends/toggle" && method === "POST") {
        const b = await readJson();
        const targetId = String(b.userId || "").trim();
        const target = this.getDoc("users", targetId);
        if (!target || targetId === uid) return bad("User not found", 404, origin);
        const cur = Array.isArray(user.friends) ? user.friends : [];
        const isFriend = !cur.includes(targetId);
        const nextFriends = isFriend ? [...new Set([...cur, targetId])] : cur.filter((id) => id !== targetId);
        const updated = this.updateDoc("users", uid, { friends: nextFriends });
        const dm = this.findOneDoc("chats", (c) => c.type === "dm" && (c.members || []).includes(uid) && (c.members || []).includes(targetId));
        if (dm) {
          if (isFriend && !(dm.acceptedBy || []).includes(uid)) {
            this.updateDoc("chats", dm.id, (c) => { c.acceptedBy = [...new Set([...(c.acceptedBy || [c.ownerId]), uid])]; });
          }
          const freshDm = this.getDoc("chats", dm.id);
          if (freshDm) this.sendToUser(uid, { type: "chat:upsert", chat: this.chatView(freshDm, uid) });
        }
        const self = this.selfUser(updated);
        this.sendToUser(uid, { type: "user:self", user: self });
        return json({ ok: true, isFriend, friends: nextFriends, user: self }, 200, origin);
      }

      if (path === "/api/users/block" && method === "POST") {
        const b = await readJson();
        const targetId = String(b.userId || "").trim();
        const cur = Array.isArray(user.blockedUsers) ? user.blockedUsers : [];
        const isBlocked = !cur.includes(targetId);
        const nextBlocked = isBlocked ? [...new Set([...cur, targetId])] : cur.filter((id) => id !== targetId);
        const nextFriends = isBlocked ? (user.friends || []).filter((id) => id !== targetId) : (user.friends || []);
        const updated = this.updateDoc("users", uid, { blockedUsers: nextBlocked, friends: nextFriends });
        const self = this.selfUser(updated);
        this.sendToUser(uid, { type: "user:self", user: self });
        return json({ ok: true, isBlocked, blockedUsers: nextBlocked, friends: nextFriends, user: self }, 200, origin);
      }

      if (path === "/api/users" && method === "GET") {
        const q = String(url.searchParams.get("q") || "").trim().toLowerCase();
        const all = this.listDocs("users").filter((u) => u.id !== uid);
        const filtered = q ? all.filter((u) => (u.name || "").toLowerCase().includes(q) || (u.username || "").toLowerCase().includes(q) || (u.email || "").toLowerCase().includes(q)) : all;
        return json(filtered.slice(0, 60).map((u) => this.publicUser(u)), 200, origin);
      }
      if (path === "/api/users/lookup" && method === "POST") {
        const b = await readJson();
        const ids = Array.isArray(b.ids) ? b.ids : [];
        return json(ids.map((id) => this.publicUser(this.getDoc("users", id))).filter(Boolean), 200, origin);
      }
      if (path.startsWith("/api/users/by-username/") && method === "GET") {
        const uname = decodeURIComponent(path.slice("/api/users/by-username/".length)).toLowerCase().replace(/^@+/, "");
        const u = this.findOneDoc("users", (x) => String(x.username || "").toLowerCase() === uname);
        if (!u) return bad("User not found", 404, origin);
        return json(this.publicUser(u), 200, origin);
      }

      // ---- Chat Lock PIN ----
      if (path === "/api/users/chat-lock/setup" && method === "POST") {
        const b = await readJson();
        const pin = String(b.pin || "").trim();
        if (pin.length < 4) return bad("PIN must be at least 4 digits", 400, origin);
        const salt = randHex(16);
        const hash = await hmacSha256Hex(salt, pin);
        const updated = this.updateDoc("users", uid, {
          chatLockSalt: salt,
          chatLockHash: hash,
          chatLockClientSalt: b.clientSalt || null,
          chatLockClientVerifier: b.clientVerifier || null,
        });
        return json({ ok: true, user: this.selfUser(updated) }, 200, origin);
      }
      if (path === "/api/users/chat-lock/verify" && method === "POST") {
        const b = await readJson();
        if (!user.chatLockSalt || !user.chatLockHash) return json({ ok: true }, 200, origin);
        const h = await hmacSha256Hex(user.chatLockSalt, String(b.pin || "").trim());
        if (!timingSafeEqual(h, user.chatLockHash)) return bad("Incorrect PIN", 403, origin);
        return json({ ok: true }, 200, origin);
      }

      // ---- Chats, Groups & Channels (ZovioCasts) ----
      if (path === "/api/chats" && method === "GET") {
        const chats = this.findDocs("chats", (c) => {
          if ((c.deletedBy || []).includes(uid)) return false;
          if (c.type === "channel") return (c.followers || []).includes(uid) || this.isAdmin(c, uid);
          return (c.members || []).includes(uid);
        });
        return json(chats.map((c) => this.chatView(c, uid)).sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0)), 200, origin);
      }

      if (path === "/api/chats/self" && method === "POST") {
        const b = await readJson();
        let c = this.findOneDoc("chats", (x) => x.type === "self" && x.ownerId === uid);
        if (!c) {
          c = this.putDoc("chats", {
            type: "self", name: "Saved Messages", ownerId: uid, members: [uid], admins: [uid],
            acceptedBy: [uid], keyVersion: 1, keys: b.keys || {}, createdAt: now(),
          }, "c");
        }
        return json(this.chatView(c, uid), 200, origin);
      }

      if (path === "/api/chats/dm" && method === "POST") {
        const b = await readJson();
        const peerId = String(b.peerId || b.userId || "").trim();
        const peer = this.getDoc("users", peerId);
        if (!peer || peerId === uid) return bad("Contact not found", 404, origin);
        let c = this.findOneDoc("chats", (x) => x.type === "dm" && (x.members || []).includes(uid) && (x.members || []).includes(peerId));
        if (!c) {
          c = this.putDoc("chats", {
            type: "dm", ownerId: uid, members: [uid, peerId], admins: [uid, peerId],
            acceptedBy: [uid], keyVersion: 1, keys: b.keys ? { 1: b.keys } : {}, createdAt: now(),
          }, "c");
        } else if ((c.deletedBy || []).includes(uid)) {
          c = this.updateDoc("chats", c.id, (x) => { x.deletedBy = (x.deletedBy || []).filter((id) => id !== uid); });
        }
        this.pushChat(c);
        return json(this.chatView(c, uid), 200, origin);
      }

      if (path === "/api/chats/group" && method === "POST") {
        const b = await readJson();
        const members = [...new Set([uid, ...(Array.isArray(b.members) ? b.members : [])])];
        const c = this.putDoc("chats", {
          type: "group", name: String(b.name || "New Group").slice(0, 80), description: String(b.description || "").slice(0, 300),
          avatar: b.avatar || null, avatarColor: colorFor(b.name || "group"),
          ownerId: uid, members, admins: [uid], acceptedBy: [uid],
          keyVersion: 1, keys: b.keys ? { 1: b.keys } : {}, settings: {}, createdAt: now(),
        }, "c");
        this.pushChat(c);
        return json(this.chatView(c, uid), 200, origin);
      }

      if (path === "/api/channels" && method === "GET") {
        const chans = this.findDocs("chats", (c) => c.type === "channel");
        return json(chans.map((c) => this.chatView(c, uid)), 200, origin);
      }
      if (path === "/api/channels" && method === "POST") {
        const b = await readJson();
        const name = String(b.name || "ZovioCast").trim().slice(0, 80);
        const handle = String(b.handle || name.toLowerCase().replace(/[^a-z0-9_]/g, "") || randHex(4)).toLowerCase().replace(/^@+/, "");
        const c = this.putDoc("chats", {
          type: "channel", name, handle, description: String(b.description || "").slice(0, 300),
          avatar: b.avatar || null, avatarColor: colorFor(name),
          ownerId: uid, admins: [uid], followers: [uid], members: [uid], acceptedBy: [uid], createdAt: now(),
        }, "ch");
        this.pushChat(c);
        return json(this.chatView(c, uid), 200, origin);
      }
      if (path.startsWith("/api/channels/by-handle/") && method === "GET") {
        const h = decodeURIComponent(path.slice("/api/channels/by-handle/".length)).toLowerCase().replace(/^@+/, "");
        const c = this.findOneDoc("chats", (x) => x.type === "channel" && String(x.handle || "").toLowerCase() === h);
        if (!c) return bad("ZovioCast not found", 404, origin);
        return json(this.chatView(c, uid), 200, origin);
      }

      // Channel actions (`/api/channels/:id/...`)
      const chMatch = path.match(/^\/api\/channels\/([^/]+)\/(follow|views|followers)$/);
      if (chMatch) {
        const [, cid, act] = chMatch;
        const c = this.getDoc("chats", cid);
        if (!c || c.type !== "channel") return bad("Channel not found", 404, origin);
        if (act === "follow" && method === "POST") {
          const updated = this.updateDoc("chats", cid, (x) => {
            const f = new Set(x.followers || []);
            if (f.has(uid) && !this.isAdmin(x, uid)) f.delete(uid);
            else f.add(uid);
            x.followers = [...f];
          });
          this.pushChat(updated, [uid]);
          return json(this.chatView(updated, uid), 200, origin);
        }
        if (act === "views" && method === "POST") {
          const b = await readJson();
          const ids = Array.isArray(b.messageIds) ? b.messageIds : [];
          for (const mid of ids) {
            this.updateDoc("messages", mid, (m) => {
              if (!Array.isArray(m.viewers)) m.viewers = [];
              if (!m.viewers.includes(uid)) m.viewers.push(uid);
            });
          }
          return json({ ok: true }, 200, origin);
        }
        if (act === "followers" && method === "GET") {
          const list = (c.followers || []).map((fid) => {
            const pu = this.publicUser(this.getDoc("users", fid));
            return pu ? { ...pu, isAdmin: this.isAdmin(c, fid), isOwner: c.ownerId === fid } : null;
          }).filter(Boolean);
          return json(list, 200, origin);
        }
      }

      // Chat-specific routes (`/api/chats/:id/...`)
      const chatBase = path.match(/^\/api\/chats\/([^/]+)(?:\/([a-z-]+))?$/);
      if (chatBase) {
        const [, cid, sub] = chatBase;
        const c = this.getDoc("chats", cid);
        if (!c) return bad("Chat not found", 404, origin);

        if (!sub && method === "PATCH") {
          const b = await readJson();
          const updated = this.updateDoc("chats", cid, (x) => {
            if (b.name !== undefined) x.name = String(b.name).slice(0, 80);
            if (b.description !== undefined) x.description = String(b.description).slice(0, 300);
            if (b.avatar !== undefined) x.avatar = b.avatar;
            if (b.settings !== undefined) x.settings = { ...(x.settings || {}), ...b.settings };
          });
          this.pushChat(updated);
          return json(this.chatView(updated, uid), 200, origin);
        }
        if (!sub && method === "DELETE") {
          const updated = this.updateDoc("chats", cid, (x) => {
            x.deletedBy = [...new Set([...(x.deletedBy || []), uid])];
          });
          this.sendToUser(uid, { type: "chat:removed", chatId: cid });
          return json({ ok: true, chat: this.chatView(updated, uid) }, 200, origin);
        }
        if (sub === "repair-keys" && method === "POST") {
          const b = await readJson();
          const ver = Number(b.keyVersion || (c.keyVersion || 1) + 1);
          const updated = this.updateDoc("chats", cid, (x) => {
            x.keyVersion = ver;
            x.keys = { ...(x.keys || {}), [ver]: b.keys || {} };
          });
          this.pushChat(updated);
          return json(this.chatView(updated, uid), 200, origin);
        }
        if (sub === "accept" && method === "POST") {
          const updated = this.updateDoc("chats", cid, (x) => {
            x.acceptedBy = [...new Set([...(x.acceptedBy || [x.ownerId]), uid])];
          });
          this.sendToUser(uid, { type: "chat:upsert", chat: this.chatView(updated, uid) });
          return json(this.chatView(updated, uid), 200, origin);
        }
        if (sub === "pin-chat" || sub === "mute" || sub === "lock" || sub === "hide") {
          const field = sub === "pin-chat" ? "pinnedChats" : sub === "mute" ? "mutedChats" : sub === "lock" ? "lockedChats" : "hiddenChats";
          const cur = Array.isArray(user[field]) ? user[field] : [];
          const has = cur.includes(cid);
          const next = has ? cur.filter((x) => x !== cid) : [...cur, cid];
          const u2 = this.updateDoc("users", uid, { [field]: next });
          this.sendToUser(uid, { type: "user:self", user: this.selfUser(u2) });
          return json(this.chatView(c, uid), 200, origin);
        }
        if (sub === "clear" && method === "POST") {
          for (const m of this.messagesOf(cid)) {
            this.updateDoc("messages", m.id, (x) => { x.deletedFor = [...new Set([...(x.deletedFor || []), uid])]; });
          }
          return json({ ok: true }, 200, origin);
        }
        if (sub === "members" && method === "POST") {
          const b = await readJson();
          const addIds = Array.isArray(b.members) ? b.members : (b.userId ? [b.userId] : []);
          const updated = this.updateDoc("chats", cid, (x) => {
            x.members = [...new Set([...(x.members || []), ...addIds])];
            if (b.keys) {
              const v = x.keyVersion || 1;
              x.keys = { ...(x.keys || {}), [v]: { ...(x.keys?.[v] || {}), ...b.keys } };
            }
          });
          this.pushChat(updated, addIds);
          return json(this.chatView(updated, uid), 200, origin);
        }
        if (sub === "remove" && method === "POST") {
          const b = await readJson();
          const remId = String(b.userId || uid);
          const updated = this.updateDoc("chats", cid, (x) => {
            x.members = (x.members || []).filter((id) => id !== remId);
            x.admins = (x.admins || []).filter((id) => id !== remId);
          });
          this.pushChat(updated);
          this.sendToUser(remId, { type: "chat:removed", chatId: cid });
          return json(this.chatView(updated, uid), 200, origin);
        }
        if (sub === "admins" && method === "POST") {
          if (!this.isAdmin(c, uid)) return bad("Admin access required", 403, origin);
          const b = await readJson();
          const targetId = String(b.userId || "");
          const makeAdmin = Boolean(b.admin);
          if (targetId === c.ownerId && !makeAdmin) return bad("The owner is always an admin", 400, origin);
          const updated = this.updateDoc("chats", cid, (x) => {
            x.admins = makeAdmin ? [...new Set([...(x.admins || []), targetId])] : (x.admins || []).filter((a) => a !== targetId);
            if (x.type === "channel" && makeAdmin && !(x.followers || []).includes(targetId)) {
              x.followers = [...(x.followers || []), targetId];
            }
          });
          this.pushChat(updated, [targetId, uid]);
          this.sendToUser(targetId, {
            type: "chat:admin-changed",
            chatId: updated.id,
            chatType: updated.type,
            chatName: updated.name || "Channel",
            isAdmin: makeAdmin,
            chat: this.chatView(updated, targetId),
          });
          return json(this.chatView(updated, uid), 200, origin);
        }
        if (sub === "read" && method === "POST") {
          const ids = [];
          for (const m of this.messagesOf(cid)) {
            if (m.senderId !== uid && !(m.readBy || []).includes(uid)) {
              this.updateDoc("messages", m.id, (x) => { x.readBy = [...(x.readBy || []), uid]; });
              ids.push(m.id);
            }
          }
          if (ids.length) {
            this.audience(c).forEach((memberId) => this.sendToUser(memberId, { type: "chat:read-ack", chatId: cid, readerId: uid, messageIds: ids }));
          }
          return json({ ok: true, count: ids.length }, 200, origin);
        }
        if (sub === "messages" && method === "GET") {
          const before = Number(url.searchParams.get("before")) || Infinity;
          const limit = Math.min(1000, Math.max(1, Number(url.searchParams.get("limit") || 500)));
          const msgs = this.messagesOf(cid).filter((m) => (m.ts || 0) < before && !(m.deletedFor || []).includes(uid));
          return json(msgs.slice(-limit).map((m) => this.msgView(m)), 200, origin);
        }
        if (sub === "messages" && method === "POST") {
          const b = await readJson();
          const m = this.putDoc("messages", {
            chatId: cid,
            senderId: uid,
            kind: b.kind || "text",
            iv: b.iv || null,
            ct: b.ct || null,
            body: b.body || null,
            keyVersion: b.keyVersion || c.keyVersion || 1,
            replyTo: b.replyTo || null,
            forwardedFrom: b.forwardedFrom || null,
            viewOnce: Boolean(b.viewOnce),
            clientNonce: b.clientNonce || null,
            reactions: {},
            readBy: [uid],
            deletedFor: [],
            ts: now(),
          }, "msg");
          this.pushChat(c);
          this.pushMsg(c, m, "msg:new");
          return json(this.msgView(m), 200, origin);
        }
      }

      // ---- Messages Mutations (`/api/messages/:id/...`) ----
      const msgMatch = path.match(/^\/api\/messages\/([^/]+)(?:\/([a-z-]+))?$/);
      if (msgMatch) {
        const [, mid, act] = msgMatch;
        const m = this.getDoc("messages", mid);
        if (!m) return bad("Message not found", 404, origin);
        const c = this.getDoc("chats", m.chatId);
        if (!act && method === "DELETE") {
          const updated = this.updateDoc("messages", mid, { deleted: true, deletedForEveryone: true, ct: null, body: null });
          if (c) this.pushMsg(c, updated);
          return json({ ok: true }, 200, origin);
        }
        if (act === "delete-for-me" && method === "POST") {
          this.updateDoc("messages", mid, (x) => { x.deletedFor = [...new Set([...(x.deletedFor || []), uid])]; });
          return json({ ok: true }, 200, origin);
        }
        if (act === "delete-for-everyone" && method === "POST") {
          const updated = this.updateDoc("messages", mid, { deleted: true, deletedForEveryone: true, ct: null, body: null });
          if (c) { this.pushMsg(c, updated); this.pushChat(c); }
          return json(this.msgView(updated), 200, origin);
        }
        if (act === "react" && method === "POST") {
          const b = await readJson();
          const emoji = String(b.emoji || "").trim();
          const updated = this.updateDoc("messages", mid, (x) => {
            if (!x.reactions) x.reactions = {};
            const set = new Set(x.reactions[emoji] || []);
            if (set.has(uid)) set.delete(uid); else set.add(uid);
            if (set.size) x.reactions[emoji] = [...set]; else delete x.reactions[emoji];
          });
          if (c) this.pushMsg(c, updated);
          return json(this.msgView(updated), 200, origin);
        }
        if (act === "star" && method === "POST") {
          const updated = this.updateDoc("messages", mid, (x) => {
            const set = new Set(x.starredBy || []);
            if (set.has(uid)) set.delete(uid); else set.add(uid);
            x.starredBy = [...set];
          });
          return json(this.msgView(updated), 200, origin);
        }
        if (act === "pin" && method === "POST" && c) {
          const isPinned = c.pinnedMessageId !== mid;
          const uc = this.updateDoc("chats", c.id, { pinnedMessageId: isPinned ? mid : null });
          this.pushChat(uc);
          return json({ ok: true, isPinned, pinnedMessageId: uc.pinnedMessageId }, 200, origin);
        }
        if (act === "edit" && method === "POST") {
          const b = await readJson();
          const updated = this.updateDoc("messages", mid, { iv: b.iv ?? m.iv, ct: b.ct ?? m.ct, body: b.body ?? m.body, editedAt: now() });
          if (c) this.pushMsg(c, updated);
          return json(this.msgView(updated), 200, origin);
        }
      }

      // ---- Encrypted Chunked File Uploads / Downloads (Stored in SQLite BLOBs!) ----
      if (path === "/api/files" && method === "POST") {
        const b = await readJson();
        const f = this.putDoc("files", {
          ownerId: uid,
          name: String(b.name || "file"),
          mime: String(b.mime || "application/octet-stream"),
          size: Number(b.size || 0),
          chunks: Number(b.chunks || 1),
          complete: false,
          createdAt: now(),
        }, "f");
        return json({ id: f.id, fileId: f.id }, 200, origin);
      }
      const fileChunkMatch = path.match(/^\/api\/files\/([^/]+)\/(\d+)$/);
      if (fileChunkMatch) {
        const [, fid, idxStr] = fileChunkMatch;
        const idx = Number(idxStr);
        if (method === "PUT") {
          const buf = new Uint8Array(await request.arrayBuffer());
          this.sql.exec("INSERT OR REPLACE INTO file_chunks (file_id, idx, chunk) VALUES (?, ?, ?)", fid, idx, buf);
          return json({ ok: true, idx, bytes: buf.byteLength }, 200, origin);
        }
        if (method === "GET") {
          const row = this.sql.exec("SELECT chunk FROM file_chunks WHERE file_id = ? AND idx = ?", fid, idx).toArray()[0];
          if (!row) return bad("File chunk not found", 404, origin);
          return new Response(row.chunk, {
            status: 200,
            headers: { "Content-Type": "application/octet-stream", ...corsHeaders(origin) },
          });
        }
      }
      const fileActMatch = path.match(/^\/api\/files\/([^/]+)\/(complete|cached|viewed)$/);
      if (fileActMatch && method === "POST") {
        const [, fid, act] = fileActMatch;
        if (act === "complete") this.updateDoc("files", fid, { complete: true });
        return json({ ok: true, id: fid }, 200, origin);
      }

      // ---- ZovioStatus ----
      if (path === "/api/statuses" && method === "GET") {
        const cutoff = now() - 24 * 3600 * 1000;
        const active = this.findDocs("statuses", (s) => (s.createdAt || 0) > cutoff);
        const enriched = active.map((s) => ({ ...s, owner: this.publicUser(this.getDoc("users", s.ownerId)) }));
        return json(enriched, 200, origin);
      }
      if (path === "/api/statuses" && method === "POST") {
        const b = await readJson();
        const st = this.putDoc("statuses", {
          ownerId: uid, kind: b.kind || "text", text: b.text || "", bg: b.bg || "", media: b.media || null,
          caption: b.caption || "", viewers: [], likes: [], reactions: {}, createdAt: now(),
        }, "st");
        const full = { ...st, owner: this.publicUser(user) };
        this.broadcastAll({ type: "status:new", status: full });
        return json(full, 200, origin);
      }
      const stMatch = path.match(/^\/api\/statuses\/([^/]+)(?:\/(view|like|react))?$/);
      if (stMatch) {
        const [, sid, act] = stMatch;
        if (!act && method === "DELETE") {
          this.removeDoc("statuses", sid);
          this.broadcastAll({ type: "statuses:refresh" });
          return json({ ok: true }, 200, origin);
        }
        if (act === "view" && method === "POST") {
          const updated = this.updateDoc("statuses", sid, (x) => { x.viewers = [...new Set([...(x.viewers || []), uid])]; });
          return json(updated || { ok: true }, 200, origin);
        }
        if (act === "like" && method === "POST") {
          const updated = this.updateDoc("statuses", sid, (x) => {
            const set = new Set(x.likes || []);
            if (set.has(uid)) set.delete(uid); else set.add(uid);
            x.likes = [...set];
          });
          return json(updated || { ok: true }, 200, origin);
        }
      }

      // ---- ZovioSpace Workspace (Notes, Tasks, Calendar, Whiteboards) ----
      if (path === "/api/workspace" && method === "GET") {
        return json(this.findDocs("workspace", (w) => w.ownerId === uid), 200, origin);
      }
      if (path === "/api/workspace" && method === "POST") {
        const b = await readJson();
        if (!["task", "note", "event", "board"].includes(b.type) || !b.iv || !b.ct) return bad("Encrypted item required", 400, origin);
        const item = this.putDoc("workspace", { ownerId: uid, type: b.type, iv: b.iv, ct: b.ct, createdAt: now(), updatedAt: now() }, "w");
        this.sendToUser(uid, { type: "ws:upsert", item });
        return json(item, 200, origin);
      }
      const wsMatch = path.match(/^\/api\/workspace\/([^/]+)$/);
      if (wsMatch) {
        const wid = wsMatch[1];
        const w = this.getDoc("workspace", wid);
        if (!w || w.ownerId !== uid) return bad("Not found", 404, origin);
        if (method === "PUT") {
          const b = await readJson();
          const updated = this.updateDoc("workspace", wid, { iv: b.iv, ct: b.ct, updatedAt: now() });
          this.sendToUser(uid, { type: "ws:upsert", item: updated });
          return json(updated, 200, origin);
        }
        if (method === "DELETE") {
          this.removeDoc("workspace", wid);
          this.sendToUser(uid, { type: "ws:removed", id: wid });
          return json({ ok: true }, 200, origin);
        }
      }

      // ---- ZovioCalls & Meetings ----
      if (path === "/api/meetings" && method === "GET") {
        const list = this.findDocs("meetings", (m) => m.hostId === uid || (m.invitees || []).includes(uid) || (m.joined || []).includes(uid));
        return json(list.map((m) => this.meetingView(m)), 200, origin);
      }
      if (path === "/api/meetings" && method === "POST") {
        const b = await readJson();
        let code = normalizeMeetingCode(b.code);
        if (!code || code.replace(/-/g, "").length < 6) code = genMeetingCode();
        const m = this.putDoc("meetings", {
          code, title: String(b.title || `${user.name}'s Call`).slice(0, 100),
          hostId: uid, scheduledAt: b.scheduledAt ? Number(b.scheduledAt) : null,
          duration: Math.min(Number(b.duration || 30), 480),
          invitees: Array.isArray(b.invitees) ? b.invitees : [],
          joined: [uid], chatId: b.chatId || null, callMode: b.mode || "audio", createdAt: now(),
        }, "m");
        const mv = this.meetingView(m);
        [uid, ...m.invitees].forEach((id) => this.sendToUser(id, { type: "meeting:upsert", meeting: mv }));
        return json(mv, 200, origin);
      }
      if (path.startsWith("/api/meetings/code/") && method === "GET") {
        const code = normalizeMeetingCode(decodeURIComponent(path.slice("/api/meetings/code/".length)));
        const flat = code.replace(/-/g, "");
        if (!code || flat.length < 4) return bad("Please enter a valid room code (e.g. abc-defg-hij)", 400, origin);
        let m = this.findOneDoc("meetings", (x) => String(x.code || "").toLowerCase() === code || String(x.code || "").replace(/-/g, "").toLowerCase() === flat);
        if (!m) {
          m = this.putDoc("meetings", { code, title: `${user.name}'s Call`, hostId: uid, scheduledAt: null, duration: 60, invitees: [], joined: [uid], createdAt: now() }, "m");
        } else if (!(m.joined || []).includes(uid)) {
          m = this.updateDoc("meetings", m.id, (x) => { x.joined = [...(x.joined || []), uid]; });
        }
        return json(this.meetingView(m), 200, origin);
      }
      const meetDel = path.match(/^\/api\/meetings\/([^/]+)$/);
      if (meetDel && method === "DELETE") {
        const m = this.getDoc("meetings", meetDel[1]);
        if (m && m.hostId === uid) {
          this.removeDoc("meetings", m.id);
          [m.hostId, ...(m.invitees || [])].forEach((id) => this.sendToUser(id, { type: "meeting:removed", id: m.id }));
        }
        return json({ ok: true }, 200, origin);
      }

      if (path === "/api/calls/history" && method === "GET") {
        const list = this.findDocs("calls", (c) => (c.participants || []).includes(uid) || c.callerId === uid || c.calleeId === uid);
        return json(list.sort((a, b) => (b.startedAt || 0) - (a.startedAt || 0)).slice(0, 100), 200, origin);
      }
      if (path === "/api/calls/history" && method === "DELETE") {
        for (const c of this.findDocs("calls", (x) => x.callerId === uid || x.calleeId === uid)) this.removeDoc("calls", c.id);
        return json({ ok: true }, 200, origin);
      }

      // ---- Billing & AI Plans (Hardened SpendTrace Razorpay) ----
      if (path === "/api/billing/plans" && method === "GET") {
        const plan = this.getUserPlanInfo(user);
        const gw = this.getRazorpay();
        return json({
          plans: Object.values(ZOVIO_PLANS), currentPlan: plan.id, planExpiresAt: user.planExpiresAt || null,
          usage: this.computeCloudUsage(uid), quotaBytes: plan.quotaBytes,
          razorpayKeyId: gw.keyId, testMode: gw.testMode, serverOrderEnabled: gw.serverOrderEnabled, liveGatewayConfigured: Boolean(gw.keyId),
        }, 200, origin);
      }
      if (path === "/api/billing/create-order" && method === "POST") {
        const b = await readJson();
        const plan = ZOVIO_PLANS[String(b.planId || "").toLowerCase()];
        if (!plan || plan.priceInr <= 0) return bad("Select Zovio Plus (₹199/mo) or Zovio Pro (₹499/mo)", 400, origin);
        const gw = this.getRazorpay();
        const amountPaise = plan.priceInr * 100;
        const sid = randHex(20);
        const desc = `${Number((plan.quotaBytes / GB_BYTES).toFixed(1))} GB Cloud Storage`;
        let order = { id: null, amount: amountPaise, currency: "INR" };
        if (gw.keyId && gw.keySecret) {
          const rr = await fetch("https://api.razorpay.com/v1/orders", {
            method: "POST",
            headers: { Authorization: `Basic ${btoa(`${gw.keyId}:${gw.keySecret}`)}`, "Content-Type": "application/json" },
            body: JSON.stringify({ amount: amountPaise, currency: "INR", receipt: `zv_${uid}_${Date.now()}`.slice(0, 40), notes: { uid, plan_id: plan.id } }),
          });
          const oj = await rr.json();
          if (!rr.ok || !oj?.id) return bad(oj?.error?.description || "Unable to create Razorpay order", 502, origin);
          order = oj;
        } else if (!gw.testMode) {
          return bad("Server secret required for Live Mode payments", 500, origin);
        }
        this.setEphemeral("checkout", sid, {
          sid, uid, planId: plan.id, planName: plan.name, planDesc: desc,
          orderId: order.id, keyId: gw.keyId, amount: order.amount, currency: order.currency || "INR",
          name: user.name || "", email: user.email || "", paid: false,
        }, 1800000);
        return json({ live: true, testMode: gw.testMode, serverOrderEnabled: gw.serverOrderEnabled, keyId: gw.keyId, order, plan, sessionId: sid }, 200, origin);
      }
      if (path.startsWith("/api/billing/checkout-session/") && method === "GET") {
        const sid = decodeURIComponent(path.slice("/api/billing/checkout-session/".length));
        const sess = this.getEphemeral("checkout", sid);
        if (!sess || sess.uid !== uid) return bad("Session not found", 404, origin);
        return json({ paid: Boolean(sess.paid), user: sess.user || this.selfUser(user) }, 200, origin);
      }
      if (path === "/api/billing/activate" && method === "POST") {
        const b = await readJson();
        const plan = ZOVIO_PLANS[String(b.planId || "").toLowerCase()];
        if (!plan) return bad("Invalid plan", 400, origin);
        if (plan.priceInr > 0) {
          const check = await this.verifyRazorpayStrict({
            planId: plan.id, expectedInr: plan.priceInr,
            paymentId: b.razorpay_payment_id, orderId: b.razorpay_order_id, signature: b.razorpay_signature,
          });
          if (!check.verified) return bad(check.error, check.status || 403, origin);
        }
        const expiresAt = plan.id === "free" ? null : now() + 30 * 86400000;
        const updated = this.updateDoc("users", uid, { plan: plan.id, planUpdatedAt: now(), planExpiresAt: expiresAt });
        const self = this.selfUser(updated);
        this.sendToUser(uid, { type: "user:self", user: self });
        return json({ ok: true, verified: true, user: self }, 200, origin);
      }

      // ---- Zovio AI (Native Gemini + 5/day Free Quota) ----
      const customGemKey = String(request.headers.get("X-Zovio-Gemini-Key") || "").trim();
      const activeGemKey = customGemKey || String(this.env.GEMINI_API_KEY || "").trim();

      if (path === "/api/ai/status" || path === "/api/ai/plans") {
        const gw = this.getRazorpay();
        const quota = this.getAiQuotaSummary(user, Boolean(customGemKey));
        return json({
          ok: true, configured: Boolean(activeGemKey), provider: activeGemKey ? "gemini" : "none",
          model: "gemini-2.5-flash", quota, currentPlan: quota.planId, plans: Object.values(ZOVIO_AI_PLANS),
          razorpayKeyId: gw.keyId, liveGatewayConfigured: Boolean(gw.keyId),
        }, 200, origin);
      }
      if (path === "/api/ai/billing/create-order" && method === "POST") {
        const b = await readJson();
        const plan = ZOVIO_AI_PLANS[String(b.planId || "").toLowerCase()];
        if (!plan || plan.priceInr <= 0) return bad("Select Zovio AI Plus or Pro", 400, origin);
        const gw = this.getRazorpay();
        const amountPaise = plan.priceInr * 100;
        const sid = randHex(20);
        const desc = `${plan.dailyLimit}/day · ${plan.monthlyLimit}/month AI Requests`;
        let order = { id: null, amount: amountPaise, currency: "INR" };
        if (gw.keyId && gw.keySecret) {
          const rr = await fetch("https://api.razorpay.com/v1/orders", {
            method: "POST",
            headers: { Authorization: `Basic ${btoa(`${gw.keyId}:${gw.keySecret}`)}`, "Content-Type": "application/json" },
            body: JSON.stringify({ amount: amountPaise, currency: "INR", receipt: `zv_ai_${uid}_${Date.now()}`.slice(0, 40), notes: { uid, kind: "ai", plan_id: plan.id } }),
          });
          const oj = await rr.json();
          if (!rr.ok || !oj?.id) return bad(oj?.error?.description || "Unable to create AI order", 502, origin);
          order = oj;
        } else if (!gw.testMode) return bad("Server secret required for Live Mode", 500, origin);
        this.setEphemeral("checkout", sid, {
          sid, kind: "ai", uid, planId: plan.id, planName: plan.name, planDesc: desc,
          orderId: order.id, keyId: gw.keyId, amount: order.amount, currency: "INR",
          name: user.name || "", email: user.email || "", paid: false,
        }, 1800000);
        return json({ live: true, testMode: gw.testMode, serverOrderEnabled: gw.serverOrderEnabled, keyId: gw.keyId, order, plan, sessionId: sid }, 200, origin);
      }
      if (path === "/api/ai/billing/activate" && method === "POST") {
        const b = await readJson();
        const plan = ZOVIO_AI_PLANS[String(b.planId || "").toLowerCase()];
        if (!plan) return bad("Invalid AI plan", 400, origin);
        if (plan.priceInr > 0) {
          const check = await this.verifyRazorpayStrict({
            planId: plan.id, expectedInr: plan.priceInr,
            paymentId: b.razorpay_payment_id, orderId: b.razorpay_order_id, signature: b.razorpay_signature,
          });
          if (!check.verified) return bad(check.error, check.status || 403, origin);
        }
        const expiresAt = plan.id === "free" ? null : now() + 30 * 86400000;
        const updated = this.updateDoc("users", uid, { aiPlan: plan.id, aiPlanUpdatedAt: now(), aiPlanExpiresAt: expiresAt });
        const self = this.selfUser(updated);
        this.sendToUser(uid, { type: "user:self", user: self });
        return json({ ok: true, verified: true, user: self, quota: self.aiQuota }, 200, origin);
      }

      if ((path === "/api/ai/chat" || path === "/api/ai/summarize" || path === "/api/ai/test" || path === "/api/ai/extract-event") && method === "POST") {
        if (!activeGemKey) return bad("Add your free Google Gemini API key in Settings → Zovio AI.", 503, origin);
        const quota = this.getAiQuotaSummary(user, Boolean(customGemKey));
        if (!customGemKey && (quota.dailyRemaining <= 0 || quota.monthlyRemaining <= 0)) {
          return json({ error: "Daily Zovio AI free limit (5/day) reached. Upgrade or add your own Gemini API key.", code: "AI_QUOTA_EXCEEDED", quota }, 429, origin);
        }
        const b = await readJson();
        const promptText = path === "/api/ai/test"
          ? "Reply with: Zovio AI connected."
          : String(b.prompt || b.question || b.text || b.content || "Help the user.");
        const res = await callGemini(activeGemKey, promptText, "You are Zovio AI, a concise helpful assistant.");
        if (!customGemKey && path !== "/api/ai/test") {
          const d = new Date();
          const dayKey = d.toISOString().slice(0, 10);
          const monthKey = d.toISOString().slice(0, 7);
          const prev = user.aiUsage || {};
          this.updateDoc("users", uid, {
            aiUsage: {
              dayKey, monthKey,
              dailyUsed: (prev.dayKey === dayKey ? Number(prev.dailyUsed || 0) : 0) + 1,
              monthlyUsed: (prev.monthKey === monthKey ? Number(prev.monthlyUsed || 0) : 0) + 1,
            },
          });
        }
        const freshQuota = this.getAiQuotaSummary(this.getDoc("users", uid), Boolean(customGemKey));
        return json({ ok: true, answer: res.text, reply: res.text, provider: "gemini", model: res.model, quota: freshQuota }, 200, origin);
      }

      return bad("Not found", 404, origin);
    } catch (err) {
      return json({ error: err?.message || "Server error" }, 500, origin);
    }
  }

  // ---- WebSocket Hibernation Handlers ----
  async webSocketMessage(ws, message) {
    // Binary relay for call media frames
    if (message instanceof ArrayBuffer || ArrayBuffer.isView(message)) {
      const att = ws.deserializeAttachment() || {};
      if (att.room) {
        for (const peer of this.ctx.getWebSockets()) {
          if (peer !== ws && peer.deserializeAttachment()?.room === att.room) {
            try { peer.send(message); } catch {}
          }
        }
      }
      return;
    }

    let msg;
    try { msg = JSON.parse(typeof message === "string" ? message : new TextDecoder().decode(message)); } catch { return; }
    if (!msg || !msg.type) return;

    if (msg.type === "ping") {
      try { ws.send(JSON.stringify({ type: "pong", ts: now() })); } catch {}
      return;
    }

    const att = ws.deserializeAttachment() || {};
    if (msg.type === "auth") {
      const uid = await verifyToken(msg.token, this.getSecret());
      const user = uid ? this.getDoc("users", uid) : null;
      if (!uid || !user) {
        try { ws.send(JSON.stringify({ type: "auth:failed", code: "SESSION_INVALID" })); } catch {}
        return;
      }
      // Note: Hibernation tags can't be mutated after acceptWebSocket, so store uid in attachment & maintain lookup
      ws.serializeAttachment({ ...att, uid, active: msg.active !== false, deviceRole: msg.deviceRole, deviceId: msg.deviceId, deviceLabel: msg.deviceLabel });
      this.updateDoc("users", uid, { lastSeen: now() });
      const ver = this.env.APP_VERSION || APP_VERSION;
      try { ws.send(JSON.stringify({ type: "auth:ok", connId: att.connId, version: ver, buildHash: `zovio-v${ver}` })); } catch {}
      this.broadcastAll({ type: "presence", userId: uid, online: true, lastSeen: now() }, uid);
      return;
    }

    const uid = att.uid;
    if (!uid) return;

    const sendUid = (targetUid, payload) => {
      const raw = JSON.stringify(payload);
      for (const s of this.ctx.getWebSockets()) {
        try {
          if (s.deserializeAttachment()?.uid === targetUid) s.send(raw);
        } catch {}
      }
    };

    switch (msg.type) {
      case "presence:status": {
        ws.serializeAttachment({ ...att, active: Boolean(msg.active) });
        this.broadcastAll({ type: "presence", userId: uid, online: Boolean(msg.active), lastSeen: now() }, uid);
        break;
      }
      case "typing": {
        const c = this.getDoc("chats", msg.chatId);
        if (c) {
          this.audience(c).forEach((memberId) => {
            if (memberId !== uid) sendUid(memberId, { type: "typing", chatId: c.id, userId: uid, active: Boolean(msg.active) });
          });
        }
        break;
      }
      case "call:start": {
        const c = msg.chatId ? this.getDoc("chats", msg.chatId) : null;
        const targets = msg.targetId ? [msg.targetId] : (c ? (c.members || []).filter((id) => id !== uid) : []);
        const code = msg.code || genMeetingCode();
        const caller = this.publicUser(this.getDoc("users", uid));
        targets.forEach((tid) => sendUid(tid, { type: "call:incoming", code, callId: msg.callId || code, chatId: msg.chatId, mode: msg.mode || "audio", from: caller, caller }));
        break;
      }
      case "call:ringing":
      case "call:response":
      case "call:end": {
        if (msg.targetId) sendUid(msg.targetId, { ...msg, fromId: uid });
        else this.broadcastAll({ ...msg, fromId: uid }, uid);
        break;
      }
      case "meet:join": {
        const code = normalizeMeetingCode(msg.code || msg.room) || msg.code;
        ws.serializeAttachment({ ...att, room: code });
        const peers = [];
        for (const s of this.ctx.getWebSockets()) {
          if (s === ws) continue;
          const a = s.deserializeAttachment();
          if (a?.room === code && a.uid) {
            peers.push({ id: a.uid, user: this.publicUser(this.getDoc("users", a.uid)) });
            try { s.send(JSON.stringify({ type: "meet:peer-joined", code, user: this.publicUser(this.getDoc("users", uid)), peerId: uid })); } catch {}
          }
        }
        try { ws.send(JSON.stringify({ type: "meet:joined", code, peers })); } catch {}
        break;
      }
      case "meet:signal":
      case "meet:state":
      case "meet:media":
      case "meet:reaction": {
        if (msg.to) {
          sendUid(msg.to, { ...msg, from: uid });
        } else if (att.room) {
          const raw = JSON.stringify({ ...msg, from: uid });
          for (const s of this.ctx.getWebSockets()) {
            if (s !== ws && s.deserializeAttachment()?.room === att.room) {
              try { s.send(raw); } catch {}
            }
          }
        }
        break;
      }
      case "meet:leave": {
        const prevRoom = att.room;
        ws.serializeAttachment({ ...att, room: null });
        if (prevRoom) {
          const raw = JSON.stringify({ type: "meet:peer-left", code: prevRoom, peerId: uid });
          for (const s of this.ctx.getWebSockets()) {
            if (s !== ws && s.deserializeAttachment()?.room === prevRoom) {
              try { s.send(raw); } catch {}
            }
          }
        }
        break;
      }
      case "lan-sync:signal":
      case "lan-sync:notify": {
        sendUid(uid, { ...msg, fromConnId: att.connId });
        break;
      }
    }
  }

  async webSocketClose(ws) {
    try {
      const att = ws.deserializeAttachment();
      if (att?.uid) {
        this.updateDoc("users", att.uid, { lastSeen: now() });
        this.broadcastAll({ type: "presence", userId: att.uid, online: false, lastSeen: now() }, att.uid);
      }
      ws.close(1000, "closed");
    } catch {}
  }

  // Override sendToUser so Hibernation-hydrated sockets match attachment.uid reliably
  sendToUser(uid, eventObj) {
    const raw = JSON.stringify(eventObj);
    for (const ws of this.ctx.getWebSockets()) {
      try {
        if (ws.deserializeAttachment()?.uid === uid) ws.send(raw);
      } catch {}
    }
  }

  isOnline(uid) {
    for (const ws of this.ctx.getWebSockets()) {
      try {
        const a = ws.deserializeAttachment();
        if (a?.uid === uid && a.active !== false) return true;
      } catch {}
    }
    return false;
  }
}

export class ZovioBillingSession extends DurableObject {
  constructor(ctx, env) { super(ctx, env); }
  async fetch() { return json({ ok: true }); }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const isWs = request.headers.get("Upgrade")?.toLowerCase() === "websocket";

    // Same-Origin Firebase Auth Proxy (`/__/auth/*`, `/__/firebase/*`)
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

    // Route all API calls & WebSocket upgrades to the persistent SQLite Durable Object
    if (isWs || url.pathname.startsWith("/api/")) {
      const stub = env.ZOVIO_HUB.getByName("zovio-primary-v1");
      return stub.fetch(request);
    }

    // Serve static web assets directly from Edge
    if (env.ASSETS) return env.ASSETS.fetch(request);
    return new Response("Zovio Edge Backend Running", { status: 200 });
  },
};
