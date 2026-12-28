const encoder = new TextEncoder();
let jwksCache = new Map();
let jwksCacheUntil = 0;

function decodeSegment(value, label) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error("ACCESS_JWT_INVALID");
  }
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - normalized.length % 4) % 4);
  const bytes = Uint8Array.from(atob(padded), character => character.charCodeAt(0));
  if (btoa(String.fromCharCode(...bytes)).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_") !== value) {
    throw new Error("ACCESS_JWT_INVALID");
  }
  try { return label === "signature" ? bytes : JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)); }
  catch { throw new Error("ACCESS_JWT_INVALID"); }
}

async function loadKeys(teamDomain, fetchImpl, now) {
  if (now < jwksCacheUntil && jwksCache.size) return jwksCache;
  const url = new URL("/cdn-cgi/access/certs", teamDomain);
  const response = await fetchImpl(url, { headers: { accept: "application/json" } });
  if (!response.ok) throw new Error("ACCESS_JWKS_UNAVAILABLE");
  const document = await response.json();
  if (!Array.isArray(document?.keys) || document.keys.length < 1) throw new Error("ACCESS_JWKS_INVALID");
  const next = new Map();
  for (const jwk of document.keys) {
    if (jwk?.kty !== "RSA" || typeof jwk.kid !== "string" ||
        !/^[A-Za-z0-9._-]{1,128}$/.test(jwk.kid) || jwk.use && jwk.use !== "sig") continue;
    const key = await crypto.subtle.importKey(
      "jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]
    );
    next.set(jwk.kid, key);
  }
  if (!next.size) throw new Error("ACCESS_JWKS_INVALID");
  jwksCache = next;
  jwksCacheUntil = now + 300_000;
  return jwksCache;
}

export async function verifyCloudflareAccessJwt(token, env, {
  nowSeconds = Math.floor(Date.now() / 1000),
  fetchImpl = fetch
} = {}) {
  if (typeof token !== "string" || token.length > 16_384) throw new Error("ACCESS_JWT_REQUIRED");
  const teamDomain = env?.ACCESS_TEAM_DOMAIN;
  const audience = env?.ACCESS_AUD;
  if (typeof teamDomain !== "string" || typeof audience !== "string" || !audience) {
    throw new Error("ACCESS_TRUST_NOT_CONFIGURED");
  }
  const issuerUrl = new URL(teamDomain);
  if (issuerUrl.protocol !== "https:" || issuerUrl.pathname !== "/" ||
      issuerUrl.search || issuerUrl.hash) throw new Error("ACCESS_TRUST_NOT_CONFIGURED");
  const issuer = issuerUrl.origin;

  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("ACCESS_JWT_INVALID");
  const header = decodeSegment(parts[0], "header");
  const claims = decodeSegment(parts[1], "claims");
  const signature = decodeSegment(parts[2], "signature");
  if (!header || header.alg !== "RS256" || header.typ !== "JWT" ||
      typeof header.kid !== "string" || !/^[A-Za-z0-9._-]{1,128}$/.test(header.kid) ||
      Object.keys(header).some(key => !["alg", "typ", "kid"].includes(key))) {
    throw new Error("ACCESS_JWT_INVALID");
  }
  if (!claims || claims.iss !== issuer ||
      !(claims.aud === audience || Array.isArray(claims.aud) && claims.aud.includes(audience)) ||
      !Number.isSafeInteger(claims.exp) || claims.exp <= nowSeconds ||
      claims.nbf !== undefined && (!Number.isSafeInteger(claims.nbf) || claims.nbf > nowSeconds + 30) ||
      claims.iat !== undefined && (!Number.isSafeInteger(claims.iat) || claims.iat > nowSeconds + 30)) {
    throw new Error("ACCESS_JWT_INVALID");
  }
  const keys = await loadKeys(issuer, fetchImpl, nowSeconds * 1000);
  const key = keys.get(header.kid);
  if (!key) throw new Error("ACCESS_JWT_INVALID");
  const valid = await crypto.subtle.verify(
    { name: "RSASSA-PKCS1-v1_5" }, key, signature, encoder.encode(parts[0] + "." + parts[1])
  );
  if (!valid) throw new Error("ACCESS_JWT_INVALID");
  return claims;
}

export async function requireCloudflareAccess(request, env, options = {}) {
  const assertion = request.headers.get("cf-access-jwt-assertion");
  if (!assertion) throw new Error("ACCESS_JWT_REQUIRED");
  return verifyCloudflareAccessJwt(assertion, env, options);
}
