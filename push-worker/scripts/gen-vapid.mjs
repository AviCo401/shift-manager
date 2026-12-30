#!/usr/bin/env node
/**
 * Generate a VAPID key pair for the push worker.
 *   node scripts/gen-vapid.mjs
 * Prints the public key (goes in wrangler.toml [vars] / dashboard vars)
 * and the private key (goes ONLY into the Worker secret
 * VAPID_PRIVATE_KEY — never commit it, never put it in the app).
 * Generating a new pair invalidates existing push subscriptions:
 * devices must enable push again afterwards.
 */
import { generateKeyPairSync } from "node:crypto";

function b64url(buf) {
  return Buffer.from(buf).toString("base64url");
}

const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const pubJwk = publicKey.export({ format: "jwk" });
const privJwk = privateKey.export({ format: "jwk" });
const uncompressed = Buffer.concat([
  Buffer.from([0x04]),
  Buffer.from(pubJwk.x, "base64url"),
  Buffer.from(pubJwk.y, "base64url"),
]);

console.log("VAPID_PUBLIC_KEY (var, safe to commit):");
console.log(b64url(uncompressed));
console.log("");
console.log("VAPID_PRIVATE_KEY (SECRET — wrangler secret put VAPID_PRIVATE_KEY):");
console.log(privJwk.d);
