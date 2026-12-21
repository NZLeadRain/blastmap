// Blastmap Worker. Serves the static site in public/ and runs one small API:
// the GitHub sign-in token exchange, which needs the GitHub App's client secret and so
// cannot happen in the browser. Only /api/* reaches this code (see run_worker_first in
// wrangler.jsonc); everything else is served straight from the assets.
//
// The Worker stores nothing. It never sees designs: the browser talks to api.github.com
// directly with the user's token.

const GITHUB_TOKEN_URL = 'https://github.com/login/oauth/access_token';
const MAX_BODY = 4096;

// Static files get their headers from public/_headers; responses built here need their own.
const SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
  'Strict-Transport-Security': 'max-age=31536000',
  'Cross-Origin-Resource-Policy': 'same-origin',
};

const json = (status, body, extra = {}) =>
  new Response(JSON.stringify(body), { status, headers: { ...SECURITY_HEADERS, 'Content-Type': 'application/json', ...extra } });

const fail = (status, error, description) => json(status, { error, error_description: description });

const allowedOrigins = env => (env.ALLOWED_ORIGINS || '').split(/\s+/).filter(Boolean);

// Field formats. Anything else is rejected before GitHub is called.
const CODE = /^[A-Za-z0-9_-]{8,128}$/;
const VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/;
const REFRESH = /^ghr_[A-Za-z0-9_]{20,255}$/;

// Only these fields of GitHub's answer are passed on.
const TOKEN_FIELDS = ['access_token', 'expires_in', 'refresh_token', 'refresh_token_expires_in', 'token_type'];

async function readJson(request) {
  const type = request.headers.get('Content-Type') || '';
  if (!type.toLowerCase().startsWith('application/json')) return [null, fail(415, 'unsupported_media_type', 'Send application/json.')];
  const text = await request.text();
  if (text.length > MAX_BODY) return [null, fail(413, 'too_large', 'Request body is too large.')];
  try {
    const body = JSON.parse(text);
    if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error();
    return [body, null];
  } catch {
    return [null, fail(400, 'invalid_json', 'Request body is not a JSON object.')];
  }
}

async function exchange(env, params) {
  const form = new URLSearchParams({ client_id: env.GITHUB_CLIENT_ID, client_secret: env.GITHUB_CLIENT_SECRET, ...params });
  let res;
  try {
    res = await fetch(GITHUB_TOKEN_URL, {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded', 'User-Agent': 'Blastmap' },
      body: form,
    });
  } catch {
    return fail(502, 'github_unreachable', 'Could not reach GitHub.');
  }
  let data;
  try { data = await res.json(); } catch { data = null; }
  if (!res.ok || !data) return fail(502, 'github_error', 'GitHub returned an unexpected response.');
  // GitHub reports OAuth errors (bad or expired code, used refresh token) with 200 and an error field.
  if (data.error) return fail(400, String(data.error), String(data.error_description || 'GitHub refused the request.'));
  if (typeof data.access_token !== 'string') return fail(502, 'github_error', 'GitHub returned no token.');
  const out = {};
  for (const k of TOKEN_FIELDS) if (data[k] !== undefined) out[k] = data[k];
  return json(200, out);
}

export async function handleApi(request, env) {
  const url = new URL(request.url);
  const route = url.pathname;
  if (route !== '/api/github/token' && route !== '/api/github/refresh') return fail(404, 'not_found', 'No such endpoint.');
  if (request.method !== 'POST') return fail(405, 'method_not_allowed', 'Use POST.', { Allow: 'POST' });

  // Only Blastmap's own pages may use this. Browsers always send Origin on POST.
  const origin = request.headers.get('Origin');
  if (!origin || !allowedOrigins(env).includes(origin)) return fail(403, 'forbidden_origin', 'This origin may not use the sign-in API.');
  // Name what is missing (never a value), so a half-configured deployment is easy to fix.
  const missing = ['GITHUB_CLIENT_ID', 'GITHUB_CLIENT_SECRET'].filter(k => !env[k]);
  if (missing.length) return fail(503, 'not_configured', `GitHub sign-in is not configured on this server (missing ${missing.join(', ')}).`);

  const [body, err] = await readJson(request);
  if (err) return err;

  if (route === '/api/github/token') {
    const { code, code_verifier, redirect_uri } = body;
    if (typeof code !== 'string' || !CODE.test(code)) return fail(400, 'invalid_request', 'Missing or malformed code.');
    if (typeof code_verifier !== 'string' || !VERIFIER.test(code_verifier)) return fail(400, 'invalid_request', 'Missing or malformed code_verifier.');
    // The redirect must come back to the page that asked: same origin, app root.
    if (redirect_uri !== origin + '/') return fail(400, 'invalid_request', 'redirect_uri must be this site\u2019s root.');
    return exchange(env, { code, code_verifier, redirect_uri });
  }
  const { refresh_token } = body;
  if (typeof refresh_token !== 'string' || !REFRESH.test(refresh_token)) return fail(400, 'invalid_request', 'Missing or malformed refresh_token.');
  return exchange(env, { grant_type: 'refresh_token', refresh_token });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/')) return handleApi(request, env);
    return env.ASSETS.fetch(request);
  },
};
