import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createKeyclognito } from '../src/keyclognito.mjs';
import { startKeycloak, closeKeycloak, setup, request, jsonRequest, jwt, claims, kcClaimOverrides } from './helpers.mjs';

before(startKeycloak);
after(closeKeycloak);
const decode = (token) => JSON.parse(Buffer.from(token.split('.')[1], 'base64url'));
const body = (response) => JSON.parse(response.body);
async function runner(handler) {
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    await handler(JSON.parse(Buffer.concat(chunks)), res);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { url: `http://127.0.0.1:${server.address().port}/invoke`, close: () => new Promise((resolve) => server.close(resolve)) };
}
async function login(app, query = 'identity_provider=Google') {
  const start = await request(app, 'GET', `/oauth2/authorize?client_id=app&redirect_uri=http%3A%2F%2Fapp.test%2Fcb&state=keep&${query}`);
  const kc = new URL(start.headers.location);
  assert.equal(kc.searchParams.get('kc_idp_hint'), 'google');
  return new URL((await request(app, 'GET', `/oauth2/callback?${kc.searchParams}`)).headers.location);
}
async function redeem(app, code) {
  return request(app, 'POST', '/oauth2/token', new URLSearchParams({ grant_type: 'authorization_code', client_id: 'app', code }).toString());
}

test('federated lifecycle events run once and token overrides apply on hosted and refresh flows', async () => {
  const seen = [];
  const server = await runner((event, res) => {
    seen.push(structuredClone(event));
    if (event.triggerSource === 'PreSignUp_ExternalProvider') event.response.autoVerifyEmail = true;
    if (event.triggerSource.startsWith('TokenGeneration_')) event.response.claimsOverrideDetails = {
      claimsToAddOrOverride: { 'custom:role': 'editor' }, claimsToSuppress: ['email'],
      groupOverrideDetails: { groupsToOverride: ['editors'], iamRolesToOverride: ['role'], preferredRole: 'role' },
    };
    res.end(JSON.stringify(event));
  });
  kcClaimOverrides.email_verified = false;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kcg-trigger-'));
  const config = setup({ stateFile: path.join(dir, 'state.json'), idpHints: { Google: 'google' },
    idpIdentifiers: { 'example.test': 'Google' }, triggers: Object.fromEntries(['InboundFederation', 'PreSignUp', 'PostConfirmation', 'PreAuthentication', 'PostAuthentication', 'PreTokenGeneration'].map((name) => [name, server.url])) });
  try {
    let app = createKeyclognito(config);
    const first = await login(app, 'idp_identifier=example.test');
    assert.equal(first.searchParams.get('state'), 'keep');
    const tokens = body(await redeem(app, first.searchParams.get('code')));
    const id = decode(tokens.id_token);
    assert.equal(id['custom:role'], 'editor');
    assert.equal(id.email, undefined);
    assert.deepEqual(id['cognito:groups'], ['editors']);
    assert.deepEqual(id['cognito:roles'], ['role']);
    assert.equal(id['cognito:preferred_role'], 'role');
    assert.deepEqual(decode(tokens.access_token)['cognito:groups'], ['editors']);
    const pre = seen.find((e) => e.triggerSource === 'PreSignUp_ExternalProvider');
    assert.equal(pre.version, '1'); assert.equal(pre.region, 'us-east-1'); assert.equal(pre.userPoolId, 'local_pool');
    assert.equal(pre.userName, 'ada'); assert.equal(pre.callerContext.clientId, 'app');
    assert.equal(pre.request.userAttributes.email, 'ada@example.test');
    assert.equal(pre.request.userAttributes.email_verified, 'false');
    // Customizing user pool workflows with Lambda triggers: first federated sign-in has no authentication triggers.
    assert.deepEqual(seen.map((e) => e.triggerSource), ['InboundFederation_ExternalProvider', 'PreSignUp_ExternalProvider', 'PostConfirmation_ConfirmSignUp', 'TokenGeneration_HostedAuth']);
    app.close(); app = createKeyclognito(config);
    const second = await login(app);
    const secondTokens = body(await redeem(app, second.searchParams.get('code')));
    assert.equal(decode(secondTokens.id_token).email_verified, true);
    assert.deepEqual(seen.slice(4).map((e) => e.triggerSource), ['InboundFederation_ExternalProvider', 'PreAuthentication_Authentication', 'PostAuthentication_Authentication', 'TokenGeneration_HostedAuth']);
    assert.equal(seen.find((e) => e.triggerSource === 'PostAuthentication_Authentication').request.userAttributes.email_verified, 'true');
    const refreshed = await request(app, 'POST', '/oauth2/token', new URLSearchParams({ grant_type: 'refresh_token', client_id: 'app', refresh_token: tokens.refresh_token }).toString());
    assert.equal(decode(body(refreshed).id_token)['custom:role'], 'editor');
    assert.equal(seen.filter((e) => e.triggerSource === 'PostConfirmation_ConfirmSignUp').length, 1);
    assert.equal(seen.filter((e) => e.triggerSource === 'PostAuthentication_Authentication').length, 1);
    assert.equal(seen.at(-1).triggerSource, 'TokenGeneration_RefreshTokens');
    assert.equal((await jsonRequest(app, 'RevokeToken', { Token: tokens.refresh_token })).statusCode, 200);
    app.close(); app = createKeyclognito(config);
    const denied = await request(app, 'POST', '/oauth2/token', new URLSearchParams({ grant_type: 'refresh_token', client_id: 'app', refresh_token: tokens.refresh_token }).toString());
    assert.equal(body(denied).__type, 'NotAuthorizedException');
    app.close();
  } finally { delete kcClaimOverrides.email_verified; await server.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('V2 trigger can change access claims, scopes, and ID claims', async () => {
  const server = await runner((event, res) => {
    assert.equal(event.version, '2'); assert.deepEqual(event.request.scopes, ['openid']);
    event.response.claimsAndScopeOverrideDetails = { idTokenGeneration: { claimsToAddOrOverride: { idExtra: 'yes' } }, accessTokenGeneration: { claimsToAddOrOverride: { accessExtra: 42 }, claimsToSuppress: ['username'], scopesToAdd: ['write'], scopesToSuppress: ['openid'] } };
    res.end(JSON.stringify(event));
  });
  try {
    const app = createKeyclognito(setup({ idpHints: { Google: 'google' }, triggers: { PreTokenGeneration: { url: server.url, lambdaVersion: 'V2_0' } } }));
    const redirect = await login(app);
    const tokens = body(await redeem(app, redirect.searchParams.get('code')));
    assert.equal(decode(tokens.id_token).idExtra, 'yes');
    const access = decode(tokens.access_token);
    assert.equal(access.accessExtra, 42); assert.notEqual(access.username, undefined, 'username is reserved: suppressing it is refused, as on Cognito'); assert.equal(access.scope, 'write');
    app.close();
  } finally { await server.close(); }
});

test('trigger failures and timeouts refuse sign-in and refresh with Cognito errors', async () => {
  let mode = 'error';
  const server = await runner((event, res) => {
    if (mode === 'ok') return res.end(JSON.stringify(event));
    if (mode === 'timeout') return;
    res.statusCode = 400; res.end(JSON.stringify({ errorMessage: 'rejected' }));
  });
  try {
    for (const name of ['PreSignUp', 'PostAuthentication', 'PostConfirmation']) {
      const app = createKeyclognito(setup({ idpHints: { Google: 'google' }, triggers: { [name]: server.url }, triggerTimeoutMs: 40 }));
      // Customizing user pool workflows with Lambda triggers: post authentication starts on subsequent sign-ins.
      if (name === 'PostAuthentication') { mode = 'ok'; assert.ok((await login(app)).searchParams.get('code')); mode = 'error'; }
      const target = await login(app);
      assert.match(target.searchParams.get('error_description'), new RegExp(`${name} failed with error rejected`));
      app.close();
    }
    mode = 'timeout';
    const app = createKeyclognito(setup({ idpHints: { Google: 'google' }, triggers: { PreSignUp: server.url }, triggerTimeoutMs: 40 }));
    assert.match((await login(app)).searchParams.get('error_description'), /PreSignUp failed with error timeout/);
    app.close();
    mode = 'error';
    const tokenApp = createKeyclognito(setup({ idpHints: { Google: 'google' }, triggers: { PreTokenGeneration: server.url } }));
    const redirect = await login(tokenApp);
    assert.equal(body(await redeem(tokenApp, redirect.searchParams.get('code'))).__type, 'UserLambdaValidationException');
    const issued = await request(tokenApp, 'POST', '/exchange', '', { authorization: `Bearer ${jwt(claims())}` });
    const refresh = await request(tokenApp, 'POST', '/oauth2/token', new URLSearchParams({ grant_type: 'refresh_token', client_id: 'app', refresh_token: body(issued).refresh_token }).toString());
    assert.equal(body(refresh).__type, 'UserLambdaValidationException');
    assert.match(body(refresh).message, /PreTokenGeneration failed with error rejected/);
    tokenApp.close();
  } finally { await server.close(); }
});

test('unknown identifiers and unsupported trigger names are reported', async () => {
  const logs = [];
  const app = createKeyclognito(setup({ triggers: { CustomMessage: 'http://unused' }, logger: { error: (value) => logs.push(value) } }));
  assert.match(logs[0], /CustomMessage/);
  const result = await request(app, 'GET', '/oauth2/authorize?client_id=app&redirect_uri=http%3A%2F%2Fapp.test%2Fcb&idp_identifier=missing&state=keep');
  const target = new URL(result.headers.location);
  assert.equal(target.searchParams.get('error'), 'invalid_request'); assert.equal(target.searchParams.get('state'), 'keep');
  app.close();
});

test('strict trigger configuration rejects unsupported triggers and releases the state lock', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kcg-strict-'));
  const stateFile = path.join(dir, 'state.json');
  const unsupported = { UserMigration: 'unused', CustomMessage: 'unused', DefineAuthChallenge: 'unused', MadeUp: 'unused' };
  try {
    assert.throws(() => createKeyclognito(setup({ stateFile, triggers: unsupported, strictTriggers: true })), (error) => {
      assert.match(error.message, /UserMigration: password and recovery stay in Keycloak/);
      assert.match(error.message, /CustomMessage: messages stay in Keycloak/);
      assert.match(error.message, /DefineAuthChallenge: custom challenges require a password or challenge path in Keycloak/);
      assert.match(error.message, /MadeUp: unknown trigger/);
      return true;
    });
    const logs = [];
    const app = createKeyclognito(setup({ stateFile, triggers: unsupported, logger: { error: (line) => logs.push(line) } }));
    assert.match(logs[0], /UserMigration: password and recovery stay in Keycloak/);
    assert.match(logs[0], /MadeUp: unknown trigger/);
    app.close();
    const strictApp = createKeyclognito(setup({ stateFile, strictTriggers: true, triggers: { PreSignUp: 'unused' } }));
    strictApp.close();
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('hostile trigger responses fail closed and redirects are not followed', async () => {
  let mode = 'large';
  let redirectHits = 0;
  const target = await runner((event, res) => { redirectHits++; res.end(JSON.stringify(event)); });
  const server = await runner((event, res) => {
    if (mode === 'large') res.end('x'.repeat(65537));
    else if (mode === 'json') res.end('not JSON');
    else if (mode === 'redirect') { res.writeHead(302, { location: target.url }); res.end(); }
    else setTimeout(() => res.end(JSON.stringify(event)), 150);
  });
  try {
    const app = createKeyclognito(setup({ idpHints: { Google: 'google' }, triggers: { PreSignUp: server.url }, triggerTimeoutMs: 40 }));
    for (const [next, error] of [['large', /response too large/], ['json', /JSON|Unexpected token/], ['redirect', /HTTP 302/], ['slow', /timeout/]]) {
      mode = next;
      const result = await login(app);
      assert.equal(result.searchParams.get('error'), 'invalid_request');
      assert.match(result.searchParams.get('error_description'), error);
      assert.equal(result.searchParams.get('code'), null);
    }
    assert.equal(redirectHits, 0);
    app.close();
  } finally { await server.close(); await target.close(); }
});

test('trigger overrides cannot rewrite reserved claims (iss, sub, aud, exp, token_use)', async () => {
  const server = await runner((event, res) => {
    event.response.claimsOverrideDetails = {
      claimsToAddOrOverride: { iss: 'https://evil.test', sub: 'someone-else', aud: 'other-app', exp: 9999999999, token_use: 'access', team: 'blue' },
      claimsToSuppress: ['iat', 'auth_time'],
    };
    res.end(JSON.stringify(event));
  });
  try {
    const app = createKeyclognito(setup({ idpHints: { Google: 'google' }, triggers: { PreTokenGeneration: server.url } }));
    const redirect = await login(app);
    const id = decode(body(await redeem(app, redirect.searchParams.get('code'))).id_token);
    assert.equal(id.team, 'blue');
    assert.notEqual(id.iss, 'https://evil.test'); assert.notEqual(id.sub, 'someone-else'); assert.notEqual(id.aud, 'other-app');
    assert.notEqual(id.exp, 9999999999); assert.equal(id.token_use, 'id');
    assert.notEqual(id.iat, undefined); assert.notEqual(id.auth_time, undefined);
    app.close();
  } finally { await server.close(); }
});
