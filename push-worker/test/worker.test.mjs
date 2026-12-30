import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import {
  handleFetch, handleScheduled, encryptPayload, vapidJwt,
  b64urlToBytes, bytesToB64url,
} from "../src/index.js";

/* --- fixtures --- */
function makeVapid() {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const pub = publicKey.export({ format: "jwk" });
  const priv = privateKey.export({ format: "jwk" });
  const uncompressed = Buffer.concat([
    Buffer.from([0x04]), Buffer.from(pub.x, "base64url"), Buffer.from(pub.y, "base64url"),
  ]);
  return { publicKey: uncompressed.toString("base64url"), privateKey: priv.d };
}

async function makeSubscription() {
  const keys = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", keys.publicKey));
  const auth = crypto.getRandomValues(new Uint8Array(16));
  return {
    keys,
    auth,
    subscription: {
      endpoint: "https://push.example.com/send/abc123",
      keys: { p256dh: bytesToB64url(pub), auth: bytesToB64url(auth) },
    },
  };
}

function mockKV() {
  const map = new Map();
  return {
    map,
    async get(k) { return map.has(k) ? map.get(k) : null; },
    async put(k, v) { map.set(k, v); },
    async delete(k) { map.delete(k); },
    async list({ prefix }) {
      return {
        keys: [...map.keys()].filter((k) => k.startsWith(prefix)).map((name) => ({ name })),
        list_complete: true,
      };
    },
  };
}

function makeEnv() {
  const vapid = makeVapid();
  return {
    PUSH_KV: mockKV(),
    VAPID_PUBLIC_KEY: vapid.publicKey,
    VAPID_PRIVATE_KEY: vapid.privateKey,
    VAPID_SUBJECT: "mailto:test@example.com",
    ALLOWED_ORIGIN: "https://avico401.github.io",
  };
}

function req(path, { method = "POST", token = "test-token-1234567890", body, origin = "https://avico401.github.io" } = {}) {
  return new Request(`https://worker.example.com${path}`, {
    method,
    headers: {
      Origin: origin,
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    body: body ? JSON.stringify(body) : undefined,
  });
}

/* Receiver-side decryption (RFC 8291) to prove the payload round-trips. */
async function decryptPayload(receiverKeys, authSecret, body) {
  const salt = body.subarray(0, 16);
  const idlen = body[20];
  const asPublic = body.subarray(21, 21 + idlen);
  const ciphertext = body.subarray(21 + idlen);
  const uaPublic = new Uint8Array(await crypto.subtle.exportKey("raw", receiverKeys.publicKey));
  const asKey = await crypto.subtle.importKey(
    "raw", asPublic, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits(
    { name: "ECDH", public: asKey }, receiverKeys.privateKey, 256));
  const enc = new TextEncoder();
  const concat = (...ps) => {
    const out = new Uint8Array(ps.reduce((n, p) => n + p.length, 0));
    let o = 0; for (const p of ps) { out.set(p, o); o += p.length; }
    return out;
  };
  async function hkdf(ikm, saltBytes, info, len) {
    const k = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
    return new Uint8Array(await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: saltBytes, info }, k, len * 8));
  }
  const ikm = await hkdf(shared, authSecret,
    concat(enc.encode("WebPush: info\0"), uaPublic, asPublic), 32);
  const cek = await hkdf(ikm, salt, enc.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdf(ikm, salt, enc.encode("Content-Encoding: nonce\0"), 12);
  const aesKey = await crypto.subtle.importKey("raw", cek, { name: "AES-GCM" }, false, ["decrypt"]);
  const plain = new Uint8Array(await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: nonce }, aesKey, ciphertext));
  assert.equal(plain[plain.length - 1], 2, "final-record delimiter");
  return new TextDecoder().decode(plain.subarray(0, -1));
}

test("payload encryption round-trips (aes128gcm)", async () => {
  const { keys, auth, subscription } = await makeSubscription();
  const body = await encryptPayload(subscription, JSON.stringify({ title: "שלום", body: "בדיקה" }));
  // header: salt16 + rs4 + idlen1 + key65
  assert.equal(body[20], 65);
  assert.equal(new DataView(body.buffer, body.byteOffset).getUint32(16, false), 4096);
  const text = await decryptPayload(keys, auth, body);
  assert.deepEqual(JSON.parse(text), { title: "שלום", body: "בדיקה" });
});

test("VAPID JWT is ES256-signed and verifiable", async () => {
  const env = makeEnv();
  const jwt = await vapidJwt(env, "https://push.example.com/send/x", 1700000000000);
  const [h, p, s] = jwt.split(".");
  assert.deepEqual(JSON.parse(Buffer.from(h, "base64url")), { typ: "JWT", alg: "ES256" });
  const payload = JSON.parse(Buffer.from(p, "base64url"));
  assert.equal(payload.aud, "https://push.example.com");
  assert.equal(payload.sub, "mailto:test@example.com");
  const pub = b64urlToBytes(env.VAPID_PUBLIC_KEY);
  const key = await crypto.subtle.importKey("jwk", {
    kty: "EC", crv: "P-256",
    x: bytesToB64url(pub.subarray(1, 33)), y: bytesToB64url(pub.subarray(33, 65)),
  }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" }, key,
    b64urlToBytes(s), new TextEncoder().encode(`${h}.${p}`));
  assert.equal(ok, true);
});

test("register + sync + cron sends due, advances recurring, drops one-time", async () => {
  const env = makeEnv();
  const { subscription } = await makeSubscription();
  let res = await handleFetch(req("/register", { body: { deviceId: "dev-test-1", subscription } }), env);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("Access-Control-Allow-Origin"), "https://avico401.github.io");

  const now = Date.now();
  res = await handleFetch(req("/sync", {
    body: {
      deviceId: "dev-test-1",
      alerts: [
        { id: "rem-1", at: now - 1000, repeatMs: null, title: "תזכורת", body: "ביקורת כלים", url: "./" },
        { id: "job-1", at: now - 1000, repeatMs: 15 * 60000, title: "בדיקת מצב", body: "מה קורה", url: "./" },
        { id: "rem-2", at: now + 3600000, repeatMs: null, title: "עתיד", body: "", url: "./" },
      ],
    },
  }), env);
  assert.equal(res.status, 200);

  const sent = [];
  const fakeFetch = async (url, opts) => {
    sent.push({ url, headers: opts.headers, body: opts.body });
    return { status: 201 };
  };
  const result = await handleScheduled(env, now, fakeFetch);
  assert.equal(result.sent, 2);
  assert.equal(sent.length, 2);
  assert.match(sent[0].headers.Authorization, /^vapid t=.+, k=.+/);
  assert.equal(sent[0].headers["Content-Encoding"], "aes128gcm");

  const device = JSON.parse(env.PUSH_KV.map.get("device:dev-test-1"));
  const ids = device.alerts.map((a) => a.id).sort();
  assert.deepEqual(ids, ["job-1", "rem-2"]);
  const job = device.alerts.find((a) => a.id === "job-1");
  assert.ok(job.at > now && job.at <= now + 15 * 60000, "recurring advanced");
});

test("cron deletes dead subscription (410)", async () => {
  const env = makeEnv();
  const { subscription } = await makeSubscription();
  await handleFetch(req("/register", { body: { deviceId: "dev-test-2", subscription } }), env);
  await handleFetch(req("/sync", {
    body: { deviceId: "dev-test-2", alerts: [{ id: "a", at: Date.now() - 1, title: "x", body: "y" }] },
  }), env);
  const result = await handleScheduled(env, Date.now(), async () => ({ status: 410 }));
  assert.equal(result.deleted, 1);
  assert.equal(env.PUSH_KV.map.has("device:dev-test-2"), false);
});

test("auth: wrong token rejected, vapid key endpoint public", async () => {
  const env = makeEnv();
  const { subscription } = await makeSubscription();
  await handleFetch(req("/register", { body: { deviceId: "dev-test-3", subscription } }), env);
  const res = await handleFetch(
    req("/sync", { token: "wrong-token-123456789", body: { deviceId: "dev-test-3", alerts: [] } }), env);
  assert.equal(res.status, 401);
  const keyRes = await handleFetch(req("/vapid-public-key", { method: "GET" }), env);
  assert.equal(keyRes.status, 200);
  assert.equal((await keyRes.json()).publicKey, env.VAPID_PUBLIC_KEY);
});
