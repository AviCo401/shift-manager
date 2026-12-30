/**
 * Shift-manager push server (Cloudflare Worker, plain JS, Web Crypto only).
 *
 * Endpoints (CORS limited to the GitHub Pages origin):
 *   GET  /vapid-public-key   -> { publicKey }
 *   POST /register           -> store this device's push subscription
 *   POST /sync               -> replace this device's scheduled alerts
 *   POST /test               -> send an immediate test push to this device
 * Cron (every minute): send due alerts, advance recurring ones,
 * delete subscriptions the push service reports as gone (404/410).
 *
 * Auth: the app generates a random device token locally and sends it as
 * "Authorization: Bearer <token>". Only its SHA-256 hash is stored.
 * Secrets: VAPID_PRIVATE_KEY is a Worker secret, never in code.
 * Vars:    VAPID_PUBLIC_KEY, VAPID_SUBJECT, ALLOWED_ORIGIN.
 * KV:      binding PUSH_KV, one key per device: "device:<deviceId>".
 */

const DEFAULT_ALLOWED_ORIGIN = "https://avico401.github.io";
const MAX_ALERTS = 200;
const DEVICE_ID_RE = /^[A-Za-z0-9_-]{8,128}$/;

/* ---------------- small helpers ---------------- */

export function b64urlToBytes(s) {
  s = String(s).replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToB64url(bytes) {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function concatBytes(...parts) {
  const len = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/* ---------------- VAPID (RFC 8292) ---------------- */

async function importVapidPrivateKey(env) {
  const pub = b64urlToBytes(env.VAPID_PUBLIC_KEY); // 65-byte uncompressed point
  if (pub.length !== 65 || pub[0] !== 0x04) throw new Error("VAPID_PUBLIC_KEY must be a 65-byte uncompressed P-256 point, base64url");
  let d;
  const raw = String(env.VAPID_PRIVATE_KEY || "").trim();
  if (raw.startsWith("{")) {
    d = JSON.parse(raw).d; // JWK form
  } else {
    d = raw; // base64url 32-byte scalar
  }
  if (!d) throw new Error("VAPID_PRIVATE_KEY secret is not set");
  const jwk = {
    kty: "EC", crv: "P-256",
    x: bytesToB64url(pub.subarray(1, 33)),
    y: bytesToB64url(pub.subarray(33, 65)),
    d, ext: true,
  };
  return crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
}

export async function vapidJwt(env, endpoint, nowMs = Date.now()) {
  const aud = new URL(endpoint).origin;
  const header = bytesToB64url(new TextEncoder().encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const payload = bytesToB64url(new TextEncoder().encode(JSON.stringify({
    aud,
    exp: Math.floor(nowMs / 1000) + 12 * 3600,
    sub: env.VAPID_SUBJECT || "mailto:push@example.com",
  })));
  const unsigned = `${header}.${payload}`;
  const key = await importVapidPrivateKey(env);
  const sig = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" }, key, new TextEncoder().encode(unsigned));
  return `${unsigned}.${bytesToB64url(new Uint8Array(sig))}`;
}

/* ---------------- Payload encryption (RFC 8291, aes128gcm) ---------------- */

async function hkdf(ikm, salt, info, length) {
  const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info }, key, length * 8);
  return new Uint8Array(bits);
}

export async function encryptPayload(subscription, plaintext) {
  const uaPublic = b64urlToBytes(subscription.keys.p256dh); // 65 bytes
  const authSecret = b64urlToBytes(subscription.keys.auth); // 16 bytes
  const asKeys = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const asPublic = new Uint8Array(await crypto.subtle.exportKey("raw", asKeys.publicKey));
  const uaKey = await crypto.subtle.importKey(
    "raw", uaPublic, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits(
    { name: "ECDH", public: uaKey }, asKeys.privateKey, 256));

  const enc = new TextEncoder();
  const keyInfo = concatBytes(enc.encode("WebPush: info\0"), uaPublic, asPublic);
  const ikm = await hkdf(shared, authSecret, keyInfo, 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(ikm, salt, enc.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdf(ikm, salt, enc.encode("Content-Encoding: nonce\0"), 12);

  // Plaintext record: payload + 0x02 final-record delimiter (no extra padding).
  const record = concatBytes(enc.encode(plaintext), new Uint8Array([2]));
  const aesKey = await crypto.subtle.importKey("raw", cek, { name: "AES-GCM" }, false, ["encrypt"]);
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce }, aesKey, record));

  const rs = new Uint8Array(4);
  new DataView(rs.buffer).setUint32(0, 4096, false);
  const header = concatBytes(salt, rs, new Uint8Array([asPublic.length]), asPublic);
  return concatBytes(header, ciphertext);
}

export async function sendPush(env, subscription, payloadObj, fetchFn = fetch) {
  /* Declarative Web Push (iOS 18.4+): Apple shows the notification
     straight from the payload, including banners while unlocked.
     Older systems ignore these fields and use the service worker. */
  const payload = {
    ...payloadObj,
    web_push: 8030,
    notification: {
      title: payloadObj.title || "ניהול משמרות וצוותים",
      body: payloadObj.body || "",
      navigate: payloadObj.url || "./",
      silent: false,
    },
  };
  const body = await encryptPayload(subscription, JSON.stringify(payload));
  const jwt = await vapidJwt(env, subscription.endpoint);
  const res = await fetchFn(subscription.endpoint, {
    method: "POST",
    headers: {
      "Authorization": `vapid t=${jwt}, k=${env.VAPID_PUBLIC_KEY}`,
      "Content-Encoding": "aes128gcm",
      "Content-Type": "application/octet-stream",
      "TTL": "86400",
      "Urgency": "high",
    },
    body,
  });
  return res.status;
}

/* ---------------- storage ---------------- */

async function getDevice(env, deviceId) {
  const raw = await env.PUSH_KV.get(`device:${deviceId}`);
  return raw ? JSON.parse(raw) : null;
}

async function putDevice(env, deviceId, device) {
  await env.PUSH_KV.put(`device:${deviceId}`, JSON.stringify(device));
}

function sanitizeAlerts(alerts) {
  if (!Array.isArray(alerts)) return null;
  return alerts.slice(0, MAX_ALERTS).map((a) => ({
    id: String(a.id || "").slice(0, 128),
    at: Number(a.at),
    repeatMs: a.repeatMs ? Math.max(60000, Number(a.repeatMs)) : null,
    title: String(a.title || "תזכורת").slice(0, 120),
    body: String(a.body || "").slice(0, 400),
    url: String(a.url || "./").slice(0, 300),
  })).filter((a) => a.id && Number.isFinite(a.at));
}

/* ---------------- HTTP ---------------- */

function corsHeaders(env, request) {
  const allowed = env.ALLOWED_ORIGIN || DEFAULT_ALLOWED_ORIGIN;
  const origin = request.headers.get("Origin") || "";
  const ok = origin === allowed || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin);
  return {
    "Access-Control-Allow-Origin": ok ? origin : allowed,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin",
  };
}

function json(env, request, obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...corsHeaders(env, request) },
  });
}

async function authedDevice(env, request, body) {
  const deviceId = body && body.deviceId;
  if (!deviceId || !DEVICE_ID_RE.test(deviceId)) return { error: "bad deviceId", status: 400 };
  const auth = request.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (token.length < 16) return { error: "missing token", status: 401 };
  const tokenHash = await sha256Hex(token);
  const device = await getDevice(env, deviceId);
  if (device && !timingSafeEqual(device.tokenHash, tokenHash)) {
    return { error: "token mismatch", status: 401 };
  }
  return { deviceId, tokenHash, device };
}

export async function handleFetch(request, env, fetchFn = fetch) {
  const url = new URL(request.url);
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders(env, request) });
  }
  if (request.method === "GET" && url.pathname === "/") {
    return json(env, request, { ok: true, service: "shift-manager-push" });
  }
  if (request.method === "GET" && url.pathname === "/vapid-public-key") {
    if (!env.VAPID_PUBLIC_KEY) return json(env, request, { error: "VAPID_PUBLIC_KEY not set" }, 500);
    return json(env, request, { publicKey: env.VAPID_PUBLIC_KEY });
  }
  if (request.method === "GET" && url.pathname === "/vapid-check") {
    try {
      const jwt = await vapidJwt(env, "https://web.push.apple.com/");
      const parts = jwt.split(".");
      const pub = b64urlToBytes(env.VAPID_PUBLIC_KEY);
      const pubKey = await crypto.subtle.importKey("raw", pub,
        { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
      const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" },
        pubKey, b64urlToBytes(parts[2]),
        new TextEncoder().encode(parts[0] + "." + parts[1]));
      return json(env, request, { ok, keyPairMatches: ok });
    } catch (e) {
      return json(env, request, { ok: false, error: String(e && e.message || e) }, 500);
    }
  }
  if (request.method !== "POST") return json(env, request, { error: "not found" }, 404);

  let body;
  try { body = await request.json(); } catch { return json(env, request, { error: "bad json" }, 400); }
  const auth = await authedDevice(env, request, body);
  if (auth.error) return json(env, request, { error: auth.error }, auth.status);
  const { deviceId, tokenHash } = auth;
  let device = auth.device;

  if (url.pathname === "/register") {
    const sub = body.subscription;
    if (!sub || !sub.endpoint || !sub.keys || !sub.keys.p256dh || !sub.keys.auth) {
      return json(env, request, { error: "bad subscription" }, 400);
    }
    device = {
      tokenHash,
      subscription: { endpoint: String(sub.endpoint), keys: { p256dh: String(sub.keys.p256dh), auth: String(sub.keys.auth) } },
      alerts: device ? device.alerts || [] : [],
      updatedAt: Date.now(),
    };
    await putDevice(env, deviceId, device);
    return json(env, request, { ok: true, alerts: device.alerts.length });
  }

  if (!device) return json(env, request, { error: "device not registered" }, 404);

  if (url.pathname === "/sync") {
    const alerts = sanitizeAlerts(body.alerts);
    if (!alerts) return json(env, request, { error: "bad alerts" }, 400);
    device.alerts = alerts;
    device.updatedAt = Date.now();
    await putDevice(env, deviceId, device);
    return json(env, request, { ok: true, alerts: alerts.length });
  }

  if (url.pathname === "/test") {
    try {
      const status = await sendPush(env, device.subscription, {
        title: "בדיקת Push 🔔",
        body: "זה עובד! התראות יגיעו גם כשהאפליקציה סגורה.",
        url: body.url || "./",
        tag: "shift-manager-test-" + Date.now(),
      }, fetchFn);
      if (status === 404 || status === 410) {
        await env.PUSH_KV.delete(`device:${deviceId}`);
        return json(env, request, { error: "subscription gone, enable push again", status }, 410);
      }
      if (status < 200 || status >= 300) {
        return json(env, request, { error: "push service rejected: HTTP " + status, status }, 502);
      }
      return json(env, request, { ok: true, status });
    } catch (e) {
      return json(env, request, { error: String(e && e.message || e) }, 500);
    }
  }

  return json(env, request, { error: "not found" }, 404);
}

/* ---------------- cron ---------------- */

export async function handleScheduled(env, nowMs = Date.now(), fetchFn = fetch) {
  let cursor;
  let sent = 0, deleted = 0;
  do {
    const page = await env.PUSH_KV.list({ prefix: "device:", cursor });
    cursor = page.list_complete ? undefined : page.cursor;
    for (const key of page.keys) {
      const raw = await env.PUSH_KV.get(key.name);
      if (!raw) continue;
      const device = JSON.parse(raw);
      const alerts = device.alerts || [];
      const due = alerts.filter((a) => a.at <= nowMs);
      if (!due.length) continue;

      let gone = false;
      const remaining = alerts.filter((a) => a.at > nowMs);
      for (const alert of due) {
        let status = 0;
        try {
          status = await sendPush(env, device.subscription, {
            title: alert.title, body: alert.body, url: alert.url, tag: `shift-${alert.id}-${alert.at}`,
          }, fetchFn);
        } catch (e) {
          status = 0; // network error: retry below
        }
        if (status === 404 || status === 410) { gone = true; break; }
        if (status >= 200 && status < 300) sent++;
        if (alert.repeatMs) {
          let next = alert.at;
          while (next <= nowMs) next += alert.repeatMs;
          remaining.push({ ...alert, at: next });
        } else if (status === 0 || status >= 500) {
          // Transient failure: retry a one-time alert in 5 minutes.
          remaining.push({ ...alert, at: nowMs + 5 * 60000 });
        }
        // Other 4xx: drop the alert rather than spam.
      }

      if (gone) {
        await env.PUSH_KV.delete(key.name);
        deleted++;
      } else {
        device.alerts = remaining;
        device.updatedAt = nowMs;
        await env.PUSH_KV.put(key.name, JSON.stringify(device));
      }
    }
  } while (cursor);
  return { sent, deleted };
}

export default {
  fetch(request, env) { return handleFetch(request, env); },
  scheduled(event, env, ctx) { ctx.waitUntil(handleScheduled(env)); },
};
