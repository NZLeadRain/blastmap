// Tests for the Worker's GitHub token exchange. GitHub is replaced with a stub.
import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../worker/index.js';

const ORIGIN = 'https://blastmap.example';
const env = { GITHUB_CLIENT_ID: 'Iv23liTEST', GITHUB_CLIENT_SECRET: 'shh-secret', ALLOWED_ORIGINS: `${ORIGIN} http://localhost:8787`, ASSETS: { fetch: () => new Response('asset') } };
const VERIFIER = 'a'.repeat(43);

let calls = [];
function stubGitHub(reply, status = 200) {
  calls = [];
  globalThis.fetch = async (url, init) => { calls.push({ url, init, form: new URLSearchParams(init.body) }); return new Response(JSON.stringify(reply), { status }); };
}
const post = (path, body, headers = {}) => new Request(`${ORIGIN}${path}`, {
  method: 'POST',
  headers: { Origin: ORIGIN, 'Content-Type': 'application/json', ...headers },
  body: typeof body === 'string' ? body : JSON.stringify(body),
});
const good = { code: 'abc123def456', code_verifier: VERIFIER, redirect_uri: ORIGIN + '/' };

test('exchanges a code, sending the secret to GitHub but never back', async () => {
  stubGitHub({ access_token: 'ghu_x', expires_in: 28800, refresh_token: 'ghr_y', refresh_token_expires_in: 15897600, token_type: 'bearer', scope: '', extra: 'dropped' });
  const res = await worker.fetch(post('/api/github/token', good), env);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.deepEqual(body, { access_token: 'ghu_x', expires_in: 28800, refresh_token: 'ghr_y', refresh_token_expires_in: 15897600, token_type: 'bearer' });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://github.com/login/oauth/access_token');
  assert.equal(calls[0].form.get('client_secret'), 'shh-secret');
  assert.equal(calls[0].form.get('code_verifier'), VERIFIER);
  assert.equal(calls[0].form.get('redirect_uri'), ORIGIN + '/');
  assert.ok(!JSON.stringify(body).includes('shh-secret'));
  assert.equal(res.headers.get('Cache-Control'), 'no-store');
  assert.match(res.headers.get('Content-Security-Policy'), /default-src 'none'/);
});

test('refreshes a token', async () => {
  stubGitHub({ access_token: 'ghu_new', refresh_token: 'ghr_new', expires_in: 28800 });
  const res = await worker.fetch(post('/api/github/refresh', { refresh_token: 'ghr_' + 'b'.repeat(30) }), env);
  assert.equal(res.status, 200);
  assert.equal(calls[0].form.get('grant_type'), 'refresh_token');
  assert.equal((await res.json()).access_token, 'ghu_new');
});

test('passes GitHub OAuth errors on as 400 without the secret', async () => {
  stubGitHub({ error: 'bad_verification_code', error_description: 'The code passed is incorrect or expired.' });
  const res = await worker.fetch(post('/api/github/token', good), env);
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error, 'bad_verification_code');
});

test('GitHub failures become 502', async () => {
  stubGitHub({ message: 'down' }, 500);
  assert.equal((await worker.fetch(post('/api/github/token', good), env)).status, 502);
  globalThis.fetch = async () => { throw new Error('network'); };
  assert.equal((await worker.fetch(post('/api/github/token', good), env)).status, 502);
});

test('rejects requests from other origins or with no origin', async () => {
  stubGitHub({ access_token: 'ghu_x' });
  for (const o of ['https://evil.example', 'null', '']) {
    const res = await worker.fetch(post('/api/github/token', { ...good, redirect_uri: o + '/' }, { Origin: o }), env);
    assert.equal(res.status, 403, o);
  }
  assert.equal(calls.length, 0);
});

test('rejects malformed input before calling GitHub', async () => {
  stubGitHub({ access_token: 'ghu_x' });
  const cases = [
    [post('/api/github/token', { ...good, code: '' }), 400],
    [post('/api/github/token', { ...good, code: 'a b' }), 400],
    [post('/api/github/token', { ...good, code_verifier: 'short' }), 400],
    [post('/api/github/token', { ...good, redirect_uri: 'https://evil.example/' }), 400],
    [post('/api/github/token', { ...good, redirect_uri: ORIGIN + '/somewhere' }), 400],
    [post('/api/github/refresh', { refresh_token: 'ghu_notarefresh' }), 400],
    [post('/api/github/token', '{not json'), 400],
    [post('/api/github/token', '[1,2]'), 400],
    [post('/api/github/token', JSON.stringify({ ...good, pad: 'x'.repeat(5000) })), 413],
    [post('/api/github/token', good, { 'Content-Type': 'text/plain' }), 415],
    [new Request(`${ORIGIN}/api/github/token`, { headers: { Origin: ORIGIN } }), 405],
    [post('/api/github/other', good), 404],
  ];
  for (const [req, status] of cases) assert.equal((await worker.fetch(req, env)).status, status, `${req.url} ${status}`);
  assert.equal(calls.length, 0);
});

test('reports missing configuration instead of calling GitHub', async () => {
  stubGitHub({ access_token: 'ghu_x' });
  const res = await worker.fetch(post('/api/github/token', good), { ...env, GITHUB_CLIENT_SECRET: '' });
  assert.equal(res.status, 503);
  assert.equal(calls.length, 0);
});

test('everything outside /api/ is served from the static assets', async () => {
  const res = await worker.fetch(new Request(`${ORIGIN}/index.html`), env);
  assert.equal(await res.text(), 'asset');
});
