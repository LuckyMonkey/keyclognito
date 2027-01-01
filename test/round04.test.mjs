import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { createKeyclognito } from '../src/keyclognito.mjs';
import { setup, request, startKeycloak, closeKeycloak } from './helpers.mjs';

test('invalid rotation grace does not acquire a state lock', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kcg-setup-'));
  try {
    const stateFile = path.join(dir, 'state.json');
    assert.throws(() => createKeyclognito(setup({ stateFile, refreshTokenGraceSeconds: 61 })), /refreshTokenGraceSeconds/);
    const app = createKeyclognito(setup({ stateFile }));
    app.close();
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('inbound mapping omits email and cannot inject reserved attributes', async () => {
  await startKeycloak();
  const seen = [];
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const event = JSON.parse(Buffer.concat(chunks));
    seen.push(event);
    if (event.triggerSource === 'InboundFederation_ExternalProvider') {
      event.response.userAttributesToMap = { sub: 'evil', iss: 'evil', team: 'blue' };
    }
    res.end(JSON.stringify(event));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  let app;
  try {
    const url = `http://127.0.0.1:${server.address().port}/invoke`;
    app = createKeyclognito(setup({ idpHints: { Google: 'google' }, triggers: { InboundFederation: url, PreSignUp: url } }));
    const start = await request(app, 'GET', '/oauth2/authorize?client_id=app&redirect_uri=http%3A%2F%2Fapp.test%2Fcb&identity_provider=Google');
    const kc = new URL(start.headers.location);
    const callback = await request(app, 'GET', `/oauth2/callback?${kc.searchParams}`);
    const code = new URL(callback.headers.location).searchParams.get('code');
    const result = await request(app, 'POST', '/oauth2/token', new URLSearchParams({ grant_type: 'authorization_code', client_id: 'app', code }).toString());
    const id = JSON.parse(Buffer.from(JSON.parse(result.body).id_token.split('.')[1], 'base64url'));
    assert.equal(id.email, undefined);
    assert.equal(id.email_verified, undefined);
    assert.equal(id.sub, 'u1');
    const attrs = seen.find(e => e.triggerSource === 'PreSignUp_ExternalProvider').request.userAttributes;
    assert.equal(attrs.sub, 'u1');
    assert.equal(attrs.iss, undefined);
    assert.equal(attrs.email, undefined);
    assert.equal(attrs.team, 'blue');
  } finally {
    app?.close();
    await new Promise(resolve => server.close(resolve));
    await closeKeycloak();
  }
});
