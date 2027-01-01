import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { createHmac } from 'node:crypto';
import { createKeyclognito } from '../src/keyclognito.mjs';
import { setup, request, jsonRequest } from './helpers.mjs';

const body = (res) => JSON.parse(res.body);
const settings = (extra = {}) => setup({ trust: 'proxy', proxySecret: Buffer.from('proxy'), refreshTokenRotation: true, ...extra });
async function initial(app) {
  const res = await request(app, 'POST', '/exchange', '', { 'x-proxy-secret': 'proxy', 'x-auth-user-id': 'u1', 'x-auth-user': 'ada' });
  assert.equal(res.statusCode, 200);
  return body(res).refresh_token;
}
const refresh = (app, token) => jsonRequest(app, 'GetTokensFromRefreshToken', { ClientId: 'app', RefreshToken: token });
const oauthRefresh = (app, token) => request(app, 'POST', '/oauth2/token', new URLSearchParams({ grant_type: 'refresh_token', client_id: 'app', refresh_token: token }).toString());
const next = (res) => body(res).AuthenticationResult.RefreshToken;
const pause = (ms) => new Promise(resolve => setTimeout(resolve, ms));

test('rotation serializes simultaneous requests, observes grace, persists and revokes the family', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kcg-rotation-'));
  const config = settings({ stateFile: path.join(dir, 'state.json'), refreshTokenGraceSeconds: 1 });
  let app;
  try {
    app = createKeyclognito(config);
    const first = await initial(app);
    const [a, b] = await Promise.all([refresh(app, first), refresh(app, first)]);
    assert.equal(a.statusCode, 200); assert.equal(b.statusCode, 200);
    assert.notEqual(next(a), next(b));
    assert.equal((await jsonRequest(app, 'InitiateAuth', { ClientId: 'app', AuthFlow: 'REFRESH_TOKEN_AUTH', AuthParameters: { REFRESH_TOKEN: first } })).statusCode, 400);
    app.close(); app = createKeyclognito(config);
    assert.equal((await refresh(app, first)).statusCode, 200);
    await pause(1100);
    const expired = await Promise.all([refresh(app, first), refresh(app, first)]);
    assert.deepEqual(expired.map(r => r.statusCode), [400, 400]);
    const branch = await refresh(app, next(b));
    assert.equal(branch.statusCode, 200);
    assert.equal((await jsonRequest(app, 'RevokeToken', { ClientId: 'app', Token: next(branch) })).statusCode, 200);
    app.close(); app = createKeyclognito(config);
    assert.equal((await refresh(app, next(a))).statusCode, 400);
    assert.equal((await refresh(app, next(b))).statusCode, 400);
  } finally { app?.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('zero grace allows only one simultaneous refresh and a failed trigger does not consume the token', async () => {
  let fail = true;
  const server = http.createServer(async (req, res) => {
    const chunks = []; for await (const chunk of req) chunks.push(chunk);
    const event = JSON.parse(Buffer.concat(chunks));
    if (fail) { res.statusCode = 400; res.end('rejected'); } else res.end(JSON.stringify(event));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const app = createKeyclognito(settings({ triggers: { PreTokenGeneration: `http://127.0.0.1:${server.address().port}` } }));
  try {
    const token = await initial(app);
    const failed = await refresh(app, token);
    assert.equal(body(failed).__type, 'UserLambdaValidationException');
    fail = false;
    const [a, b] = await Promise.all([refresh(app, token), refresh(app, token)]);
    assert.deepEqual([a.statusCode, b.statusCode].sort(), [200, 400]);
  } finally { app.close(); await new Promise(resolve => server.close(resolve)); }
});

test('rotation bounds family sessions without invalidating valid branches', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kcg-family-'));
  const stateFile = path.join(dir, 'state.json');
  const app = createKeyclognito(settings({ stateFile, refreshTokenGraceSeconds: 60 }));
  try {
    const root = await initial(app);
    let child;
    for (let i = 0; i < 99; i++) {
      const result = await refresh(app, root);
      assert.equal(result.statusCode, 200);
      child = next(result);
    }
    assert.equal(JSON.parse(fs.readFileSync(stateFile)).refresh.length, 100);
    assert.equal((await refresh(app, root)).statusCode, 400);
    assert.equal((await jsonRequest(app, 'RevokeToken', { ClientId: 'app', Token: child })).statusCode, 200);
    assert.equal((await refresh(app, root)).statusCode, 400);
  } finally { app.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('zero-grace rotations reclaim old sessions', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kcg-reclaim-'));
  const stateFile = path.join(dir, 'state.json');
  const app = createKeyclognito(settings({ stateFile }));
  try {
    let token = await initial(app);
    for (let i = 0; i < 105; i++) {
      const result = await refresh(app, token);
      assert.equal(result.statusCode, 200);
      token = next(result);
    }
    assert.equal(JSON.parse(fs.readFileSync(stateFile)).refresh.length, 1);
  } finally { app.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('revoking a family while its token trigger is running prevents issuance', async () => {
  let entered;
  const called = new Promise(resolve => { entered = resolve; });
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  const server = http.createServer(async (req, res) => {
    const chunks = []; for await (const chunk of req) chunks.push(chunk);
    entered(); await gate; res.end(Buffer.concat(chunks));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const app = createKeyclognito(settings({ triggers: { PreTokenGeneration: `http://127.0.0.1:${server.address().port}` } }));
  try {
    const token = await initial(app);
    const pending = refresh(app, token);
    await called;
    assert.equal((await jsonRequest(app, 'RevokeToken', { ClientId: 'app', Token: token })).statusCode, 200);
    release();
    assert.equal((await pending).statusCode, 400);
  } finally { release(); app.close(); await new Promise(resolve => server.close(resolve)); }
});

test('loads a 0.3 state file and rotates its refresh token across restart', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kcg-03-'));
  const stateFile = path.join(dir, 'state.json');
  const exp = Math.floor(Date.now() / 1000) + 3600;
  const user = { sub: 'u1', username: 'ada', email: '', email_verified: false, groups: [] };
  const payload = Buffer.from(JSON.stringify({ v: 1, rid: 'legacy-id', exp, clientId: 'app', user })).toString('base64url');
  const token = `${payload}.${createHmac('sha256', Buffer.alloc(32, 7)).update(payload).digest('base64url')}`;
  // Keyclognito 0.3 stored sessions without family or rotatedAt fields.
  fs.writeFileSync(stateFile, JSON.stringify({ revoked: [], refresh: [['legacy-id', { ...user, clientId: 'app', exp }]], confirmed: ['legacy-user'], verifiedEmails: [['legacy-user', true]] }));
  let app;
  try {
    app = createKeyclognito(settings({ stateFile }));
    const result = await refresh(app, token);
    assert.equal(result.statusCode, 200);
    app.close(); app = createKeyclognito(settings({ stateFile }));
    assert.equal((await refresh(app, token)).statusCode, 400);
    assert.equal((await refresh(app, next(result))).statusCode, 200);
    const saved = JSON.parse(fs.readFileSync(stateFile));
    assert.deepEqual(saved.confirmed, ['legacy-user']);
    assert.deepEqual(saved.verifiedEmails, [['legacy-user', true]]);
  } finally { app?.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('refresh without rotation does not issue a refresh token', async () => {
  const app = createKeyclognito(settings({ refreshTokenRotation: false }));
  try {
    const token = await initial(app);
    const result = await refresh(app, token);
    assert.equal(result.statusCode, 200);
    // GetTokensFromRefreshToken: without rotation only ID and access tokens are issued.
    assert.equal(body(result).AuthenticationResult.RefreshToken, undefined);
    assert.equal((await refresh(app, token)).statusCode, 200);
    assert.equal(body(await oauthRefresh(app, token)).refresh_token, undefined);
  } finally { app.close(); }
});

test('OAuth and API refresh share rotation state and retain the original expiration', async () => {
  const app = createKeyclognito(settings());
  try {
    const token = await initial(app);
    const [a, b] = await Promise.all([oauthRefresh(app, token), refresh(app, token)]);
    assert.deepEqual([a.statusCode, b.statusCode].sort(), [200, 400]);
    const successor = a.statusCode === 200 ? body(a).refresh_token : next(b);
    const payload = t => JSON.parse(Buffer.from(t.split('.')[0], 'base64url'));
    assert.equal(payload(successor).exp, payload(token).exp);
    const idToken = a.statusCode === 200 ? body(a).id_token : body(b).AuthenticationResult.IdToken;
    const claims = JSON.parse(Buffer.from(idToken.split('.')[1], 'base64url'));
    assert.equal(claims.origin_jti, payload(token).rid);
  } finally { app.close(); }
});
