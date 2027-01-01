import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fork, spawn } from 'node:child_process';
import { once } from 'node:events';
import { createKeyclognito } from '../src/keyclognito.mjs';
import { setup, keycloakPrivate, request, startKeycloak, closeKeycloak } from './helpers.mjs';

const worker = new URL('./fixtures/lock-worker.mjs', import.meta.url);
function child(stateFile, extra = {}) {
  return fork(worker, [], { env: { ...process.env, STATE_FILE: stateFile, ...extra }, stdio: ['ignore', 'ignore', 'inherit', 'ipc'] });
}
const message = async (p) => (await once(p, 'message'))[0];
const exit = async (p) => p.exitCode !== null || p.signalCode !== null ? [p.exitCode, p.signalCode] : once(p, 'exit');
function temp() { const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kcg-lock-')); return [dir, path.join(dir, 'state')]; }
function age(file) { const record = JSON.parse(fs.readFileSync(file)); record.renewed = Date.now() - 31000; fs.writeFileSync(file, JSON.stringify(record)); }

test('owner record renews and a live owner prevents a second instance', async () => {
  const [dir, stateFile] = temp(); let app;
  try {
    app = createKeyclognito(setup({ stateFile }));
    const lock = `${stateFile}.lock`;
    const first = JSON.parse(fs.readFileSync(lock));
    assert.match(first.id, /^[\da-f-]{36}$/); assert.equal(first.hostname, os.hostname());
    assert.throws(() => createKeyclognito(setup({ stateFile })), /already in use/);
    await new Promise(resolve => setTimeout(resolve, 5200));
    const next = JSON.parse(fs.readFileSync(lock));
    assert.equal(next.id, first.id); assert.ok(next.renewed > first.renewed);
  } finally { app?.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('renewal does not keep a process alive', async () => {
  const [dir, stateFile] = temp(); const p = child(stateFile, { EXIT_NATURALLY: '1' });
  try { assert.equal(await message(p), 'ready'); p.send('go'); assert.equal(await message(p), 'acquired'); assert.deepEqual(await exit(p), [0, null]); }
  finally { p.kill(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a crashed process 1 can be replaced by a new process 1 after expiry', async () => {
  const [dir, stateFile] = temp(); const first = child(stateFile, { PRETEND_PID_ONE: '1' }); let second;
  try {
    assert.equal(await message(first), 'ready'); first.send('go'); assert.equal(await message(first), 'acquired');
    const old = JSON.parse(fs.readFileSync(`${stateFile}.lock`));
    first.kill('SIGKILL'); await exit(first);
    const fresh = child(stateFile, { PRETEND_PID_ONE: '1' });
    assert.equal(await message(fresh), 'ready'); fresh.send('go');
    assert.match(await message(fresh), /^error:State file already in use/); await exit(fresh);
    // Age the recorded lease so the test does not need to wait 30 seconds.
    age(`${stateFile}.lock`);
    second = child(stateFile, { PRETEND_PID_ONE: '1' }); assert.equal(await message(second), 'ready'); second.send('go');
    assert.equal(await message(second), 'acquired'); assert.notEqual(JSON.parse(fs.readFileSync(`${stateFile}.lock`)).id, old.id);
    second.send('close'); await exit(second);
  } finally { first.kill(); second?.kill(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('two child processes racing for a stale lock cannot both acquire it', async () => {
  const [dir, stateFile] = temp();
  fs.writeFileSync(`${stateFile}.lock`, JSON.stringify({ id: 'old', hostname: 'old', renewed: Date.now() - 31000 }));
  const a = child(stateFile); const b = child(stateFile);
  try {
    await Promise.all([message(a), message(b)]); const results = [message(a), message(b)]; a.send('go'); b.send('go');
    const outcomes = await Promise.all(results); assert.equal(outcomes.filter(x => x === 'acquired').length, 1);
    assert.equal(outcomes.filter(x => x.startsWith('error:State file already in use')).length, 1);
    const winner = outcomes[0] === 'acquired' ? a : b; winner.send('close'); await Promise.all([exit(a), exit(b)]);
  } finally { a.kill(); b.kill(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('setup errors after acquiring the lock release it', () => {
  const [dir, stateFile] = temp();
  try {
    fs.writeFileSync(stateFile, JSON.stringify({ revoked: 4 }));
    assert.throws(() => createKeyclognito(setup({ stateFile })));
    fs.writeFileSync(stateFile, '{}');
    assert.throws(() => createKeyclognito(setup({ stateFile, triggers: { CustomMessage: 'x' }, strictTriggers: true })), /Configured triggers/);
    assert.throws(() => createKeyclognito(setup({ stateFile, triggers: { CustomMessage: 'x' }, logger: { error() { throw new Error('logger'); } } })), /logger/);
    const app = createKeyclognito(setup({ stateFile })); app.close();
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('loss of ownership prevents subsequent state writes and close preserves the new owner', async () => {
  const [dir, stateFile] = temp(); await startKeycloak(); let app;
  try {
    app = createKeyclognito(setup({ stateFile, idpHints: { Google: 'google' } }));
    const start = await request(app, 'GET', '/oauth2/authorize?client_id=app&redirect_uri=http%3A%2F%2Fapp.test%2Fcb&identity_provider=Google');
    const kc = new URL(start.headers.location);
    await request(app, 'GET', `/oauth2/callback?${kc.searchParams}`);
    const before = fs.readFileSync(stateFile, 'utf8');
    const replacement = { id: 'other', hostname: 'other', renewed: Date.now() };
    fs.writeFileSync(`${stateFile}.lock`, JSON.stringify(replacement));
    const again = await request(app, 'GET', '/oauth2/authorize?client_id=app&redirect_uri=http%3A%2F%2Fapp.test%2Fcb&identity_provider=Google');
    const cb = new URL(again.headers.location);
    const response = await request(app, 'GET', `/oauth2/callback?${cb.searchParams}`);
    // Force a save through token issuance, even when this user is already confirmed.
    const code = new URL(response.headers.location).searchParams.get('code');
    const result = await request(app, 'POST', '/oauth2/token', new URLSearchParams({ grant_type: 'authorization_code', client_id: 'app', code }).toString());
    assert.notEqual(result.statusCode, 200); assert.equal(fs.readFileSync(stateFile, 'utf8'), before);
    app.close(); app = null; assert.deepEqual(JSON.parse(fs.readFileSync(`${stateFile}.lock`)), replacement);
  } finally { app?.close(); await closeKeycloak(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('server releases the lock on SIGTERM and SIGINT', async () => {
  for (const signal of ['SIGTERM', 'SIGINT']) {
    const [dir, stateFile] = temp();
    const key = path.join(dir, 'key'); const secret = path.join(dir, 'secret');
    fs.writeFileSync(key, keycloakPrivate.export({ type: 'pkcs8', format: 'pem' })); fs.writeFileSync(secret, 'secret');
    const env = { ...process.env, KCG_ISSUER: 'http://localhost', KCG_USER_POOL_ID: 'pool', KCG_CLIENT_IDS: 'app', KCG_REDIRECT_URIS: 'http://app.test/cb', KCG_SIGNING_KEY_FILE: key, KCG_REFRESH_SECRET_FILE: secret, KCG_KEYCLOAK_ISSUER: 'http://localhost', KCG_KEYCLOAK_CLIENT_ID: 'app', KCG_KEYCLOAK_CLIENT_SECRET_FILE: secret, KCG_STATE_FILE: stateFile, KCG_PORT: '0' };
    const p = spawn(process.execPath, ['src/server.mjs'], { env, stdio: ['ignore', 'ignore', 'pipe'] });
    try {
      let output = ''; for await (const chunk of p.stderr) { output += chunk; if (output.includes('keyclognito listening')) break; }
      assert.match(output, /keyclognito listening/); p.kill(signal); assert.deepEqual(await exit(p), [0, null]);
      const app = createKeyclognito(setup({ stateFile })); app.close();
    } finally { p.kill(); fs.rmSync(dir, { recursive: true, force: true }); }
  }
});
