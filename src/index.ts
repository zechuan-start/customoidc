interface Env {
  AUTH_CODES: KVNamespace;
  LOGIN_REDIRECT_URI?: string;
  OIDC_ALLOWED_EMAIL_DOMAIN?: string;
  OIDC_CLIENT_ID?: string;
  OIDC_CLIENT_SECRET?: string;
  OIDC_ISSUER?: string;
  OIDC_LOGIN_PASSWORD?: string;
  OIDC_PASSWORD_SHA256?: string;
  OIDC_PRIVATE_JWK?: string;
  OIDC_USER_EMAIL?: string;
  OIDC_USER_FAMILY_NAME?: string;
  OIDC_USER_GIVEN_NAME?: string;
  OIDC_USER_SUB?: string;
  OIDC_USERS_JSON?: string;
}

type OidcUser = {
  sub: string;
  email: string;
  given_name: string;
  family_name: string;
  password?: string;
  password_sha256?: string;
};

type AuthRequest = {
  client_id: string;
  code_challenge?: string;
  code_challenge_method?: string;
  nonce?: string;
  redirect_uri: string;
  scope: string;
  state?: string;
};

type CodeRecord = AuthRequest & {
  auth_time: number;
  user: OidcUser;
};

type RuntimeConfig = {
  clientId: string;
  clientSecret: string;
  issuer: string;
  redirectUri: string;
};

type RsaPrivateJwk = JsonWebKey & {
  alg: "RS256";
  d: string;
  e: string;
  kid: string;
  kty: "RSA";
  n: string;
  use: "sig";
};

type RsaPublicJwk = JsonWebKey & {
  alg: "RS256";
  e: string;
  kid: string;
  kty: "RSA";
  n: string;
  use: "sig";
};

const DEFAULT_CLIENT_ID = "custom-oidc-openai";
const CODE_TTL_SECONDS = 300;
const TX_TTL_SECONDS = 600;
const TOKEN_TTL_SECONDS = 3600;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    try {
      if (request.method === "GET" && url.pathname === "/.well-known/openid-configuration") {
        return jsonResponse(discoveryDocument(request, env));
      }

      if (request.method === "GET" && url.pathname === "/jwks") {
        return jsonResponse(await jwksDocument(env));
      }

      if (request.method === "GET" && url.pathname === "/authorize") {
        return handleAuthorize(request, env);
      }

      if (request.method === "POST" && url.pathname === "/login") {
        return handleLogin(request, env);
      }

      if (request.method === "POST" && url.pathname === "/token") {
        return handleToken(request, env);
      }

      if (request.method === "GET" && url.pathname === "/userinfo") {
        return handleUserinfo(request, env);
      }

      if (request.method === "GET" && url.pathname === "/healthz") {
        return jsonResponse({ ok: true });
      }

      return textResponse("Not found", 404);
    } catch (error) {
      const message = error instanceof Error ? error.message : "Unknown error";
      return jsonResponse({ error: "server_error", error_description: message }, 500);
    }
  }
};

async function handleAuthorize(request: Request, env: Env): Promise<Response> {
  const config = getRuntimeConfig(request, env);
  const url = new URL(request.url);
  const params = url.searchParams;

  const clientId = params.get("client_id") ?? "";
  const redirectUri = params.get("redirect_uri") ?? "";
  const scope = params.get("scope") ?? "";
  const state = params.get("state") ?? undefined;

  if (clientId !== config.clientId || redirectUri !== config.redirectUri) {
    return htmlResponse(errorPage("Invalid client or redirect URI."), 400);
  }

  if (params.get("response_type") !== "code") {
    return redirectWithError(redirectUri, state, "unsupported_response_type", "Only code is supported.");
  }

  if (!scope.split(/\s+/).includes("openid")) {
    return redirectWithError(redirectUri, state, "invalid_scope", "The openid scope is required.");
  }

  const codeChallengeMethod = params.get("code_challenge_method") ?? undefined;
  if (codeChallengeMethod && !["S256", "plain"].includes(codeChallengeMethod)) {
    return redirectWithError(
      redirectUri,
      state,
      "invalid_request",
      "Only S256 and plain PKCE methods are supported."
    );
  }

  const tx = randomToken();
  const authRequest: AuthRequest = {
    client_id: clientId,
    redirect_uri: redirectUri,
    scope,
    state,
    nonce: params.get("nonce") ?? undefined,
    code_challenge: params.get("code_challenge") ?? undefined,
    code_challenge_method: codeChallengeMethod
  };

  await env.AUTH_CODES.put(txKey(tx), JSON.stringify(authRequest), { expirationTtl: TX_TTL_SECONDS });
  return htmlResponse(loginPage(tx, getLoginEmailHint(env)));
}

async function handleLogin(request: Request, env: Env): Promise<Response> {
  const form = await request.formData();
  const tx = stringFromForm(form, "tx");
  const email = stringFromForm(form, "email").trim().toLowerCase();
  const password = stringFromForm(form, "password");

  if (!tx) {
    return htmlResponse(errorPage("Missing login transaction."), 400);
  }

  const authRequest = await readJson<AuthRequest>(env.AUTH_CODES, txKey(tx));
  if (!authRequest) {
    return htmlResponse(errorPage("Login transaction expired. Start sign-in again."), 400);
  }

  const user = await authenticateUser(env, email, password);
  if (!user) {
    return htmlResponse(loginPage(tx, email, "Email or password is incorrect."), 401);
  }

  const code = randomToken();
  const record: CodeRecord = {
    ...authRequest,
    auth_time: nowSeconds(),
    user
  };

  await env.AUTH_CODES.put(codeKey(code), JSON.stringify(record), { expirationTtl: CODE_TTL_SECONDS });
  await env.AUTH_CODES.delete(txKey(tx));

  const redirectUrl = new URL(authRequest.redirect_uri);
  redirectUrl.searchParams.set("code", code);
  if (authRequest.state) {
    redirectUrl.searchParams.set("state", authRequest.state);
  }

  return Response.redirect(redirectUrl.toString(), 302);
}

async function handleToken(request: Request, env: Env): Promise<Response> {
  const config = getRuntimeConfig(request, env);
  const params = new URLSearchParams(await request.text());
  const clientAuth = parseClientAuth(request, params);

  if (
    clientAuth.clientId !== config.clientId ||
    !constantTimeEqual(clientAuth.clientSecret, config.clientSecret)
  ) {
    return tokenError("invalid_client", "Client authentication failed.", 401);
  }

  if (params.get("grant_type") !== "authorization_code") {
    return tokenError("unsupported_grant_type", "Only authorization_code is supported.", 400);
  }

  const code = params.get("code") ?? "";
  const redirectUri = params.get("redirect_uri") ?? "";
  const record = await readJson<CodeRecord>(env.AUTH_CODES, codeKey(code));

  if (!record) {
    return tokenError("invalid_grant", "Authorization code is invalid or expired.", 400);
  }

  if (redirectUri !== record.redirect_uri) {
    return tokenError("invalid_grant", "Redirect URI does not match authorization request.", 400);
  }

  if (!(await verifyPkce(record, params.get("code_verifier") ?? ""))) {
    return tokenError("invalid_grant", "PKCE verification failed.", 400);
  }

  await env.AUTH_CODES.delete(codeKey(code));

  const issuedAt = nowSeconds();
  const expiresAt = issuedAt + TOKEN_TTL_SECONDS;
  const claims = userClaims(record.user);
  const idToken = await signJwt(env, {
    iss: config.issuer,
    sub: record.user.sub,
    aud: config.clientId,
    exp: expiresAt,
    iat: issuedAt,
    auth_time: record.auth_time,
    nonce: record.nonce,
    ...claims
  });
  const accessToken = await signJwt(env, {
    iss: config.issuer,
    sub: record.user.sub,
    aud: config.issuer,
    exp: expiresAt,
    iat: issuedAt,
    scope: record.scope,
    token_use: "access",
    ...claims
  });

  return jsonResponse({
    access_token: accessToken,
    expires_in: TOKEN_TTL_SECONDS,
    id_token: idToken,
    scope: record.scope,
    token_type: "Bearer"
  });
}

async function handleUserinfo(request: Request, env: Env): Promise<Response> {
  const config = getRuntimeConfig(request, env);
  const auth = request.headers.get("authorization") ?? "";
  const match = auth.match(/^Bearer\s+(.+)$/i);

  if (!match) {
    return jsonResponse({ error: "invalid_token" }, 401);
  }

  const payload = await verifyJwt(match[1], env, config.issuer);
  if (payload.token_use !== "access") {
    return jsonResponse({ error: "invalid_token" }, 401);
  }

  return jsonResponse({
    sub: payload.sub,
    email: payload.email,
    email_verified: payload.email_verified,
    given_name: payload.given_name,
    family_name: payload.family_name,
    name: payload.name
  });
}

function discoveryDocument(request: Request, env: Env): Record<string, unknown> {
  const issuer = issuerFor(request, env);

  return {
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    userinfo_endpoint: `${issuer}/userinfo`,
    jwks_uri: `${issuer}/jwks`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code"],
    subject_types_supported: ["public"],
    id_token_signing_alg_values_supported: ["RS256"],
    token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
    scopes_supported: ["openid", "email", "profile"],
    claims_supported: ["sub", "email", "email_verified", "given_name", "family_name", "name"],
    code_challenge_methods_supported: ["S256", "plain"]
  };
}

async function jwksDocument(env: Env): Promise<{ keys: RsaPublicJwk[] }> {
  const publicJwk = publicJwkFromPrivate(getPrivateJwk(env));
  return { keys: [publicJwk] };
}

function getRuntimeConfig(request: Request, env: Env): RuntimeConfig {
  const clientSecret = requiredEnv(env.OIDC_CLIENT_SECRET, "OIDC_CLIENT_SECRET");

  return {
    clientId: env.OIDC_CLIENT_ID || DEFAULT_CLIENT_ID,
    clientSecret,
    issuer: issuerFor(request, env),
    redirectUri: requiredEnv(env.LOGIN_REDIRECT_URI, "LOGIN_REDIRECT_URI")
  };
}

function issuerFor(request: Request, env: Env): string {
  return (env.OIDC_ISSUER || new URL(request.url).origin).replace(/\/+$/, "");
}

async function authenticateUser(env: Env, email: string, password: string): Promise<OidcUser | null> {
  const domainUser = authenticateDomainUser(env, email, password);
  if (domainUser || hasAllowedEmailDomain(env)) {
    return domainUser;
  }

  const users = getUsers(env);
  const user = users.find((candidate) => candidate.email.toLowerCase() === email);

  if (!user) {
    return null;
  }

  if (user.password_sha256) {
    const digest = await sha256Hex(password);
    return constantTimeEqual(digest, user.password_sha256.toLowerCase()) ? stripPassword(user) : null;
  }

  if (user.password) {
    return constantTimeEqual(password, user.password) ? stripPassword(user) : null;
  }

  const envDigest = env.OIDC_PASSWORD_SHA256?.toLowerCase();
  if (envDigest) {
    const digest = await sha256Hex(password);
    return constantTimeEqual(digest, envDigest) ? stripPassword(user) : null;
  }

  const envPassword = requiredEnv(env.OIDC_LOGIN_PASSWORD, "OIDC_LOGIN_PASSWORD");
  return constantTimeEqual(password, envPassword) ? stripPassword(user) : null;
}

function authenticateDomainUser(env: Env, email: string, password: string): OidcUser | null {
  const allowedDomain = allowedEmailDomain(env);
  if (!allowedDomain) {
    return null;
  }

  const [localPart, domain, ...rest] = email.split("@");
  if (!localPart || !domain || rest.length > 0) {
    return null;
  }

  if (domain.toLowerCase() !== allowedDomain || !constantTimeEqual(password, localPart)) {
    return null;
  }

  const names = namePartsFromLocalPart(localPart);
  return {
    sub: `email:${email}`,
    email,
    given_name: names.givenName,
    family_name: names.familyName
  };
}

function hasAllowedEmailDomain(env: Env): boolean {
  return Boolean(allowedEmailDomain(env));
}

function allowedEmailDomain(env: Env): string {
  return env.OIDC_ALLOWED_EMAIL_DOMAIN?.trim().toLowerCase().replace(/^@/, "") || "";
}

function getUsers(env: Env): OidcUser[] {
  if (env.OIDC_USERS_JSON) {
    const parsed = JSON.parse(env.OIDC_USERS_JSON) as Array<Partial<OidcUser>>;
    if (!Array.isArray(parsed) || parsed.length === 0) {
      throw new Error("OIDC_USERS_JSON must be a non-empty JSON array.");
    }

    return parsed.map(normalizeUser);
  }

  return [
    normalizeUser({
      sub: env.OIDC_USER_SUB || env.OIDC_USER_EMAIL,
      email: env.OIDC_USER_EMAIL,
      given_name: env.OIDC_USER_GIVEN_NAME,
      family_name: env.OIDC_USER_FAMILY_NAME
    })
  ];
}

function namePartsFromLocalPart(localPart: string): { givenName: string; familyName: string } {
  const parts = localPart
    .split(/[._+-]+/)
    .map((part) => part.trim())
    .filter(Boolean);

  if (parts.length >= 2) {
    return {
      givenName: titleCase(parts[0]),
      familyName: titleCase(parts.slice(1).join(" "))
    };
  }

  return {
    givenName: titleCase(parts[0] || localPart),
    familyName: "User"
  };
}

function titleCase(value: string): string {
  return value ? value.charAt(0).toUpperCase() + value.slice(1) : value;
}

function normalizeUser(input: Partial<OidcUser>): OidcUser {
  const email = requiredEnv(input.email, "OIDC_USER_EMAIL");
  const givenName = requiredEnv(input.given_name, "OIDC_USER_GIVEN_NAME");
  const familyName = requiredEnv(input.family_name, "OIDC_USER_FAMILY_NAME");

  return {
    sub: input.sub || email,
    email,
    given_name: givenName,
    family_name: familyName,
    password: input.password,
    password_sha256: input.password_sha256
  };
}

function stripPassword(user: OidcUser): OidcUser {
  return {
    sub: user.sub,
    email: user.email,
    given_name: user.given_name,
    family_name: user.family_name
  };
}

function userClaims(user: OidcUser): Record<string, unknown> {
  return {
    email: user.email,
    email_verified: true,
    given_name: user.given_name,
    family_name: user.family_name,
    name: `${user.given_name} ${user.family_name}`
  };
}

async function signJwt(env: Env, payload: Record<string, unknown>): Promise<string> {
  const privateJwk = getPrivateJwk(env);
  const header = {
    alg: "RS256",
    kid: privateJwk.kid,
    typ: "JWT"
  };
  const signingInput = `${base64UrlJson(header)}.${base64UrlJson(removeUndefined(payload))}`;
  const key = await crypto.subtle.importKey(
    "jwk",
    privateJwk,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signature = await crypto.subtle.sign(
    { name: "RSASSA-PKCS1-v1_5" },
    key,
    encoder.encode(signingInput)
  );

  return `${signingInput}.${base64UrlBytes(new Uint8Array(signature))}`;
}

async function verifyJwt(
  token: string,
  env: Env,
  expectedIssuer: string
): Promise<Record<string, string | number | boolean>> {
  const [encodedHeader, encodedPayload, encodedSignature] = token.split(".");
  if (!encodedHeader || !encodedPayload || !encodedSignature) {
    throw new Error("Malformed JWT.");
  }

  const header = jsonFromBase64Url<Record<string, string>>(encodedHeader);
  if (header.alg !== "RS256") {
    throw new Error("Unsupported JWT algorithm.");
  }

  const privateJwk = getPrivateJwk(env);
  if (header.kid && privateJwk.kid && header.kid !== privateJwk.kid) {
    throw new Error("Unknown JWT key.");
  }

  const publicKey = await crypto.subtle.importKey(
    "jwk",
    publicJwkFromPrivate(privateJwk),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"]
  );
  const isValid = await crypto.subtle.verify(
    { name: "RSASSA-PKCS1-v1_5" },
    publicKey,
    base64UrlToBytes(encodedSignature),
    encoder.encode(`${encodedHeader}.${encodedPayload}`)
  );

  if (!isValid) {
    throw new Error("Invalid JWT signature.");
  }

  const payload = jsonFromBase64Url<Record<string, string | number | boolean>>(encodedPayload);
  const exp = typeof payload.exp === "number" ? payload.exp : 0;

  if (payload.iss !== expectedIssuer || exp <= nowSeconds()) {
    throw new Error("Invalid JWT claims.");
  }

  return payload;
}

function getPrivateJwk(env: Env): RsaPrivateJwk {
  const raw = requiredEnv(env.OIDC_PRIVATE_JWK, "OIDC_PRIVATE_JWK");
  const jwk = JSON.parse(raw) as Partial<RsaPrivateJwk>;
  if (jwk.kty !== "RSA" || !jwk.n || !jwk.e || !jwk.d || !jwk.kid) {
    throw new Error("OIDC_PRIVATE_JWK must be an RSA private JWK.");
  }

  return {
    ...jwk,
    alg: "RS256",
    d: jwk.d,
    e: jwk.e,
    kid: jwk.kid,
    kty: "RSA",
    n: jwk.n,
    use: "sig"
  };
}

function publicJwkFromPrivate(privateJwk: RsaPrivateJwk): RsaPublicJwk {
  return {
    kty: privateJwk.kty,
    n: privateJwk.n,
    e: privateJwk.e,
    kid: privateJwk.kid,
    alg: "RS256",
    use: "sig",
    key_ops: ["verify"]
  };
}

function parseClientAuth(
  request: Request,
  params: URLSearchParams
): { clientId: string; clientSecret: string } {
  const auth = request.headers.get("authorization") ?? "";
  const basic = auth.match(/^Basic\s+(.+)$/i);

  if (basic) {
    const decoded = atob(basic[1]);
    const splitAt = decoded.indexOf(":");
    return {
      clientId: decodeURIComponent(decoded.slice(0, splitAt)),
      clientSecret: decodeURIComponent(decoded.slice(splitAt + 1))
    };
  }

  return {
    clientId: params.get("client_id") ?? "",
    clientSecret: params.get("client_secret") ?? ""
  };
}

async function verifyPkce(record: CodeRecord, verifier: string): Promise<boolean> {
  if (!record.code_challenge) {
    return true;
  }

  if (!verifier) {
    return false;
  }

  if ((record.code_challenge_method || "plain") === "plain") {
    return constantTimeEqual(verifier, record.code_challenge);
  }

  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(verifier));
  return constantTimeEqual(base64UrlBytes(new Uint8Array(digest)), record.code_challenge);
}

async function readJson<T>(kv: KVNamespace, key: string): Promise<T | null> {
  const raw = await kv.get(key);
  return raw ? (JSON.parse(raw) as T) : null;
}

function txKey(tx: string): string {
  return `tx:${tx}`;
}

function codeKey(code: string): string {
  return `code:${code}`;
}

function randomToken(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return base64UrlBytes(bytes);
}

function base64UrlJson(value: unknown): string {
  return base64UrlBytes(encoder.encode(JSON.stringify(value)));
}

function base64UrlBytes(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

function base64UrlToBytes(value: string): Uint8Array {
  const padded = value.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);

  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }

  return bytes;
}

function jsonFromBase64Url<T>(value: string): T {
  return JSON.parse(decoder.decode(base64UrlToBytes(value))) as T;
}

async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function constantTimeEqual(left: string, right: string): boolean {
  const maxLength = Math.max(left.length, right.length);
  let diff = left.length ^ right.length;

  for (let index = 0; index < maxLength; index += 1) {
    diff |= (left.charCodeAt(index) || 0) ^ (right.charCodeAt(index) || 0);
  }

  return diff === 0;
}

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

function requiredEnv(value: string | undefined, name: string): string {
  if (!value) {
    throw new Error(`${name} is required.`);
  }

  return value;
}

function stringFromForm(form: FormData, key: string): string {
  const value = form.get(key);
  return typeof value === "string" ? value : "";
}

function removeUndefined(value: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(value).filter(([, entry]) => entry !== undefined));
}

function getLoginEmailHint(env: Env): string {
  if (env.OIDC_USER_EMAIL) {
    return env.OIDC_USER_EMAIL;
  }

  if (!env.OIDC_USERS_JSON) {
    return "";
  }

  try {
    const users = JSON.parse(env.OIDC_USERS_JSON) as Array<Partial<OidcUser>>;
    return users[0]?.email ?? "";
  } catch {
    return "";
  }
}

function redirectWithError(
  redirectUri: string,
  state: string | undefined,
  error: string,
  description: string
): Response {
  const url = new URL(redirectUri);
  url.searchParams.set("error", error);
  url.searchParams.set("error_description", description);
  if (state) {
    url.searchParams.set("state", state);
  }

  return Response.redirect(url.toString(), 302);
}

function tokenError(error: string, description: string, status: number): Response {
  const headers = new Headers({
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    pragma: "no-cache"
  });

  if (status === 401) {
    headers.set("www-authenticate", 'Basic realm="customoidc"');
  }

  return new Response(JSON.stringify({ error, error_description: description }), { status, headers });
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store"
    }
  });
}

function textResponse(body: string, status = 200): Response {
  return new Response(body, {
    status,
    headers: { "content-type": "text/plain; charset=utf-8" }
  });
}

function htmlResponse(body: string, status = 200): Response {
  return new Response(body, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store"
    }
  });
}

function loginPage(tx: string, email = "", error?: string): string {
  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Sign in</title>
  <style>
    :root {
      color-scheme: light dark;
      font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }

    body {
      align-items: center;
      background: #f6f8fb;
      color: #17202c;
      display: flex;
      justify-content: center;
      margin: 0;
      min-height: 100vh;
    }

    main {
      background: #ffffff;
      border: 1px solid #d8e0ea;
      border-radius: 8px;
      box-shadow: 0 18px 45px rgba(20, 35, 55, 0.12);
      box-sizing: border-box;
      max-width: 420px;
      padding: 28px;
      width: calc(100% - 32px);
    }

    h1 {
      font-size: 22px;
      font-weight: 650;
      letter-spacing: 0;
      line-height: 1.2;
      margin: 0 0 20px;
    }

    label {
      display: block;
      font-size: 13px;
      font-weight: 600;
      margin: 16px 0 6px;
    }

    input {
      border: 1px solid #bcc8d6;
      border-radius: 6px;
      box-sizing: border-box;
      font: inherit;
      min-height: 44px;
      padding: 10px 12px;
      width: 100%;
    }

    button {
      background: #1164d8;
      border: 0;
      border-radius: 6px;
      color: white;
      cursor: pointer;
      font: inherit;
      font-weight: 650;
      margin-top: 22px;
      min-height: 44px;
      width: 100%;
    }

    .error {
      background: #fff1f1;
      border: 1px solid #ffc9c9;
      border-radius: 6px;
      color: #a01818;
      font-size: 13px;
      margin-bottom: 14px;
      padding: 10px 12px;
    }

    @media (prefers-color-scheme: dark) {
      body {
        background: #0d1117;
        color: #e6edf3;
      }

      main {
        background: #161b22;
        border-color: #30363d;
        box-shadow: none;
      }

      input {
        background: #0d1117;
        border-color: #3d4652;
        color: #e6edf3;
      }
    }
  </style>
</head>
<body>
  <main>
    <h1>Sign in</h1>
    ${error ? `<div class="error">${escapeHtml(error)}</div>` : ""}
    <form method="post" action="/login">
      <input type="hidden" name="tx" value="${escapeHtml(tx)}">
      <label for="email">Email</label>
      <input id="email" name="email" type="email" value="${escapeHtml(email)}" autocomplete="username" required>
      <label for="password">Password</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required autofocus>
      <button type="submit">Continue</button>
    </form>
  </main>
</body>
</html>`;
}

function errorPage(message: string): string {
  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Error</title>
</head>
<body>
  <main>
    <h1>Error</h1>
    <p>${escapeHtml(message)}</p>
  </main>
</body>
</html>`;
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}
