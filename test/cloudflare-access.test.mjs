import test from "node:test";
import assert from "node:assert/strict";
import { verifyCloudflareAccessJwt, requireCloudflareAccess } from "../src/cloudflare-access.mjs";

const now = 1_798_455_600;
let pair;
let jwk;

function b64url(value) {
  const bytes = typeof value === "string" ? new TextEncoder().encode(value) : value;
  return btoa(String.fromCharCode(...bytes)).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

async function token(claims, alg = "RS256") {
  const header = b64url(JSON.stringify({ alg, typ: "JWT", kid: "access-key-1" }));
  const payload = b64url(JSON.stringify(claims));
  const input = header + "." + payload;
  const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", pair.privateKey, new TextEncoder().encode(input));
  return input + "." + b64url(new Uint8Array(signature));
}

test("Cloudflare Access verifier accepts a correctly signed app assertion", async () => {
  pair = await crypto.subtle.generateKey({
    name: "RSASSA-PKCS1-v1_5", modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256"
  }, true, ["sign", "verify"]);
  jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  jwk.kid = "access-key-1";
  jwk.use = "sig";
  const jwt = await token({
    iss: "https://team.cloudflareaccess.com", aud: ["app-a"],
    exp: now + 300, nbf: now - 10, iat: now - 10,
    email: "operator@example.com"
  });
  const claims = await verifyCloudflareAccessJwt(jwt, {
    ACCESS_TEAM_DOMAIN: "https://team.cloudflareaccess.com",
    ACCESS_AUD: "app-a"
  }, {
    nowSeconds: now,
    fetchImpl: async () => Response.json({ keys: [jwk] })
  });
  assert.equal(claims.email, "operator@example.com");
});

test("Access verifier rejects wrong audience and expired assertions", async () => {
  const env = {
    ACCESS_TEAM_DOMAIN: "https://team.cloudflareaccess.com",
    ACCESS_AUD: "app-a"
  };
  const fetchImpl = async () => Response.json({ keys: [jwk] });
  const wrongAudience = await token({
    iss: "https://team.cloudflareaccess.com", aud: "other-app", exp: now + 300
  });
  await assert.rejects(verifyCloudflareAccessJwt(wrongAudience, env, { nowSeconds: now, fetchImpl }), /ACCESS_JWT_INVALID/);
  const expired = await token({
    iss: "https://team.cloudflareaccess.com", aud: "app-a", exp: now - 1
  });
  await assert.rejects(verifyCloudflareAccessJwt(expired, env, { nowSeconds: now, fetchImpl }), /ACCESS_JWT_INVALID/);
});

test("Access verifier rejects algorithm substitution and malformed issuer configuration", async () => {
  const env = {
    ACCESS_TEAM_DOMAIN: "https://team.cloudflareaccess.com",
    ACCESS_AUD: "app-a"
  };
  const jwt = await token({
    iss: "https://team.cloudflareaccess.com", aud: "app-a", exp: now + 300
  }, "none");
  await assert.rejects(verifyCloudflareAccessJwt(jwt, env, {
    nowSeconds: now, fetchImpl: async () => Response.json({ keys: [jwk] })
  }), /ACCESS_JWT_INVALID/);
  await assert.rejects(verifyCloudflareAccessJwt(jwt, {
    ACCESS_TEAM_DOMAIN: "http://team.cloudflareaccess.com", ACCESS_AUD: "app-a"
  }, { nowSeconds: now }), /ACCESS_TRUST_NOT_CONFIGURED/);
});

test("Access middleware requires the Cloudflare assertion header", async () => {
  await assert.rejects(requireCloudflareAccess(new Request("https://gateway.example/v1/sessions/a"), {
    ACCESS_TEAM_DOMAIN: "https://team.cloudflareaccess.com", ACCESS_AUD: "app-a"
  }), /ACCESS_JWT_REQUIRED/);
});
