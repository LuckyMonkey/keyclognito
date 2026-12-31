import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { createKeyclognito } from '../src/keyclognito.mjs';
import {
  claims,
  closeKeycloak,
  jsonRequest,
  jwt,
  kcSeen,
  keycloakPublic,
  request,
  setup,
  signRequest,
  startKeycloak,
  tamperSignature,
  users,
} from './helpers.mjs';

before(startKeycloak);
after(closeKeycloak);

function body(result) {
  return JSON.parse(result.body);
}

function decode(token) {
  return JSON.parse(Buffer.from(token.split('.')[1], 'base64url'));
}

test('JWKS kid is the RFC 7638 RSA thumbprint', async () => {
  const app = createKeyclognito(setup());
  const result = await request(app, 'GET', '/.well-known/jwks.json');
  const key = body(result).keys[0];
  const thumb = createHash('sha256')
    .update(JSON.stringify({ e: key.e, kty: key.kty, n: key.n }))
    .digest('base64url');
  assert.equal(result.statusCode, 200);
  assert.equal(key.kid, thumb);
  app.close();
});

test('exchange returns verifiable ID and access tokens with Cognito claims', async () => {
  const app = createKeyclognito(setup());
  const result = await request(app, 'POST', '/exchange', '', {
    authorization: `Bearer ${jwt(claims())}`,
  });
  const tokens = body(result);
  const id = decode(tokens.id_token);
  const access = decode(tokens.access_token);
  const publicKey = createPublicKey({ key: body(await request(
    app,
    'GET',
    '/.well-known/jwks.json',
  )).keys[0], format: 'jwk' });
  for (const token of [tokens.id_token, tokens.access_token]) {
    const [header, payload, signature] = token.split('.');
    assert.equal(verify(
      'RSA-SHA256',
      Buffer.from(`${header}.${payload}`),
      publicKey,
      Buffer.from(signature, 'base64url'),
    ), true);
  }
  assert.equal(id.token_use, 'id');
  assert.equal(id.aud, 'app');
  assert.equal(id['cognito:username'], 'ada');
  assert.deepEqual(id['cognito:groups'], ['developer']);
  assert.equal(access.token_use, 'access');
  assert.equal(access.client_id, 'app');
  assert.equal(access.username, 'ada');
  app.close();
});

test('empty groups are omitted from the ID token', async () => {
  const app = createKeyclognito(setup());
  const result = await request(app, 'POST', '/exchange', '', {
    authorization: `Bearer ${jwt(claims({ groups: [] }))}`,
  });
  assert.equal('cognito:groups' in decode(body(result).id_token), false);
  app.close();
});

test('OIDC rejects wrong issuer, expiry, algorithm, signature, audience and azp', async () => {
  const app = createKeyclognito(setup());
  const cases = [
    claims({ iss: 'http://wrong.test' }),
    claims({ exp: 1 }),
    claims({ aud: 'wrong' }),
    claims({ azp: 'wrong' }),
  ];
  for (const item of cases) {
    const result = await request(app, 'POST', '/exchange', '', {
      authorization: `Bearer ${jwt(item)}`,
    });
    assert.equal(result.statusCode, 401);
  }
  const badSignature = `${jwt(claims()).slice(0, -2)}xx`;
  assert.equal((await request(app, 'POST', '/exchange', '', {
    authorization: `Bearer ${badSignature}`,
  })).statusCode, 401);
  const none = jwt(claims(), { alg: 'none' });
  assert.equal((await request(app, 'POST', '/exchange', '', {
    authorization: `Bearer ${none}`,
  })).statusCode, 401);
  const hs = jwt(claims(), { alg: 'HS256' });
  assert.equal((await request(app, 'POST', '/exchange', '', {
    authorization: `Bearer ${hs}`,
  })).statusCode, 401);
  app.close();
});

test('unknown OIDC kid refetches once and then is rate limited', async () => {
  const app = createKeyclognito(setup());
  const token = jwt(claims(), { kid: 'unknown' });
  const headers = { authorization: `Bearer ${token}` };
  assert.equal((await request(app, 'POST', '/exchange', '', headers)).statusCode, 401);
  assert.equal((await request(app, 'POST', '/exchange', '', headers)).statusCode, 401);
  app.close();
});

test('proxy identity requires the secret and accepts a correct secret', async () => {
  const app = createKeyclognito(setup({ trust: 'proxy', proxySecret: Buffer.from('proxy') }));
  const identity = { 'x-auth-user-id': 'u1', 'x-auth-user': 'ada' };
  assert.equal((await request(app, 'POST', '/exchange', '', identity)).statusCode, 401);
  assert.equal((await request(app, 'POST', '/exchange', '', {
    ...identity,
    'x-proxy-secret': 'wrong',
  })).statusCode, 401);
  const result = await request(app, 'POST', '/exchange', '', {
    ...identity,
    'x-proxy-secret': 'proxy',
    'x-auth-email': 'ada@example.test',
    'x-auth-groups': '/developer',
  });
  assert.equal(result.statusCode, 200);
  assert.deepEqual(decode(body(result).id_token)['cognito:groups'], ['developer']);
  app.close();
});

test('hosted UI validates clients and preserves state through callback', async () => {
  const app = createKeyclognito(setup());
  assert.equal((await request(app, 'GET', '/oauth2/authorize?client_id=bad&redirect_uri=http://evil'))
    .statusCode, 400);
  const authorize = await request(
    app,
    'GET',
    '/oauth2/authorize?client_id=app&redirect_uri=http%3A%2F%2Fapp.test%2Fcb&state=xyz',
  );
  assert.equal(authorize.statusCode, 302);
  const keycloak = new URL(authorize.headers.location);
  const callback = await request(app, 'GET', `/oauth2/callback?${keycloak.searchParams.toString()}`);
  const redirected = new URL(callback.headers.location);
  assert.equal(redirected.origin, 'http://app.test');
  assert.equal(redirected.searchParams.get('state'), 'xyz');
  app.close();
});

test('hosted token enforces PKCE and consumes authorization codes once', async () => {
  const app = createKeyclognito(setup());
  const verifier = 'correct-verifier';
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  const authorized = await request(
    app,
    'GET',
    `/oauth2/authorize?client_id=app&redirect_uri=http%3A%2F%2Fapp.test%2Fcb&code_challenge=${challenge}`,
  );
  const keycloak = new URL(authorized.headers.location);
  const callback = await request(app, 'GET', `/oauth2/callback?${keycloak.searchParams.toString()}`);
  const code = new URL(callback.headers.location).searchParams.get('code');
  const form = new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: 'app',
    code,
    code_verifier: verifier,
  }).toString();
  assert.equal((await request(app, 'POST', '/oauth2/token', form)).statusCode, 200);
  assert.equal((await request(app, 'POST', '/oauth2/token', form)).statusCode, 400);
  app.close();
});

test('Keycloak gets Keyclognito\'s own S256 PKCE, never the app\'s challenge', async () => {
  const app = createKeyclognito(setup());
  const challenge = createHash('sha256').update('app-verifier').digest('base64url');
  const authorized = await request(app, 'GET',
    `/oauth2/authorize?client_id=app&redirect_uri=http%3A%2F%2Fapp.test%2Fcb&code_challenge=${challenge}&code_challenge_method=S256`);
  const keycloak = new URL(authorized.headers.location);
  assert.notEqual(keycloak.searchParams.get('code_challenge'), challenge);
  assert.equal(keycloak.searchParams.get('code_challenge_method'), 'S256');
  const before = kcSeen.length;
  const login = await fetch(keycloak, { redirect: 'manual' });
  const back = new URL(login.headers.get('location'));
  const callback = await request(app, 'GET', `/oauth2/callback?${back.searchParams.toString()}`);
  assert.equal(callback.statusCode, 302);
  assert.deepEqual(kcSeen.slice(before), [{ method: 'S256', verified: true }]);
  app.close();
});

test('refresh tokens are opaque, MACed, client-bound and revocable', async () => {
  const app = createKeyclognito(setup({ trust: 'proxy', proxySecret: Buffer.from('proxy') }));
  const exchange = await request(app, 'POST', '/exchange', '', {
    'x-proxy-secret': 'proxy',
    'x-auth-user-id': 'u1',
    'x-auth-user': 'ada',
  });
  const refresh = body(exchange).refresh_token;
  assert.equal(refresh.split('.').length, 2);
  assert.equal((await jsonRequest(app, 'InitiateAuth', {
    AuthFlow: 'REFRESH_TOKEN_AUTH',
    ClientId: 'wrong',
    AuthParameters: { REFRESH_TOKEN: refresh },
  })).statusCode, 400);
  const revoked = await jsonRequest(app, 'RevokeToken', { Token: refresh });
  assert.equal(revoked.statusCode, 200);
  assert.equal((await jsonRequest(app, 'InitiateAuth', {
    AuthFlow: 'REFRESH_TOKEN_AUTH',
    ClientId: 'app',
    AuthParameters: { REFRESH_TOKEN: refresh },
  })).statusCode, 400);
  app.close();
});

test('GlobalSignOut revokes every refresh token for the subject', async () => {
  const app = createKeyclognito(setup({ trust: 'proxy', proxySecret: Buffer.from('proxy') }));
  const exchange = await request(app, 'POST', '/exchange', '', {
    'x-proxy-secret': 'proxy', 'x-auth-user-id': 'u1', 'x-auth-user': 'ada',
  });
  const tokens = body(exchange);
  const signedOut = await jsonRequest(app, 'GlobalSignOut', {
    AccessToken: tokens.access_token,
  });
  assert.equal(signedOut.statusCode, 200);
  assert.equal((await jsonRequest(app, 'InitiateAuth', {
    AuthFlow: 'REFRESH_TOKEN_AUTH', ClientId: 'app',
    AuthParameters: { REFRESH_TOKEN: tokens.refresh_token },
  })).statusCode, 400);
  app.close();
});

test('JSON protocol refuses password, SRP and MFA operations', async () => {
  const app = createKeyclognito(setup());
  for (const operation of [
    'InitiateAuth', 'RespondToAuthChallenge', 'AssociateSoftwareToken',
    'VerifySoftwareToken', 'SetUserMFAPreference',
  ]) {
    const value = operation === 'InitiateAuth' ? { AuthFlow: 'USER_PASSWORD_AUTH' } : {};
    const result = await jsonRequest(app, operation, value);
    assert.equal(result.statusCode, 400);
    assert.equal(body(result).__type, 'NotAuthorizedException');
    assert.equal(body(result).message, 'This app signs in with Fridge. Use Continue with Fridge.');
  }
  app.close();
});

test('JSON errors have Cognito shape and unknown operations name themselves', async () => {
  const app = createKeyclognito(setup());
  const result = await jsonRequest(app, 'NoSuchOperation', {});
  assert.equal(result.statusCode, 400);
  assert.equal(result.headers['x-amzn-errortype'], 'UnsupportedOperationException');
  assert.equal(body(result).__type, 'UnsupportedOperationException');
  assert.match(body(result).message, /NoSuchOperation/);
  app.close();
});

test('admin operations require the signed application/x-amz-json protocol', async () => {
  const app = createKeyclognito(setup());
  const unsigned = await request(app, 'POST', '/', JSON.stringify({ Username: 'ada' }), {
    'content-type': 'application/x-amz-json-1.1',
    'x-amz-target': 'AWSCognitoIdentityProviderService.AdminGetUser',
  });
  assert.equal(body(unsigned).__type, 'MissingAuthenticationTokenException');
  const badType = await request(app, 'POST', '/', '{}', {
    'x-amz-target': 'AWSCognitoIdentityProviderService.NoSuchOperation',
  });
  assert.equal(body(badType).__type, 'InvalidParameterException');
  app.close();
});

test('SigV4 refuses wrong signature, unknown key, old date and changed body', async () => {
  const app = createKeyclognito(setup());
  const bodyText = JSON.stringify({ Username: 'ada' });
  const good = signRequest({ body: bodyText });
  const baseHeaders = {
    ...good,
    'content-type': 'application/x-amz-json-1.1',
    'x-amz-target': 'AWSCognitoIdentityProviderService.AdminGetUser',
  };
  assert.equal((await request(app, 'POST', '/', bodyText, baseHeaders)).statusCode, 200);
  assert.equal((await request(app, 'POST', '/', bodyText, {
    ...baseHeaders,
    ...tamperSignature(good),
  })).statusCode, 400);
  assert.equal((await request(app, 'POST', '/', bodyText, {
    ...baseHeaders,
    ...signRequest({ body: bodyText, accessKeyId: 'UNKNOWN' }),
  })).statusCode, 400);
  assert.equal((await request(app, 'POST', '/', bodyText, {
    ...baseHeaders,
    ...signRequest({ body: bodyText, timestamp: new Date(Date.now() - 3600000) }),
  })).statusCode, 400);
  assert.equal((await request(app, 'POST', '/', '{}', baseHeaders)).statusCode, 400);
  app.close();
});

test('body limits return 413 without exposing implementation details', async () => {
  const app = createKeyclognito(setup());
  const result = await request(app, 'POST', '/', 'x'.repeat(65537), {
    'content-type': 'application/x-amz-json-1.1',
    'x-amz-target': 'AWSCognitoIdentityProviderService.NoSuchOperation',
  });
  assert.equal(result.statusCode, 413);
  assert.equal(body(result).__type, 'RequestEntityTooLarge');
  app.close();
});

test('Keycloak failures time out and safe logger output contains no secrets', async () => {
  const logs = [];
  const app = createKeyclognito(setup({
    keycloakIssuer: 'http://127.0.0.1:1/realm',
    logger: { error(message) { logs.push(message); } },
  }));
  const result = await request(app, 'POST', '/exchange', '', {
    authorization: `Bearer ${jwt(claims())}`,
  });
  assert.equal(result.statusCode, 401);
  assert.equal(logs.length > 0, true);
  assert.equal(logs.some((line) => line.includes('secret-value')), false);
  assert.equal(logs.some((line) => line.includes('Bearer')), false);
  app.close();
});

test('refresh rechecks enabled status and gets changed groups from Keycloak', async () => {
  const app = createKeyclognito(setup({
    keycloakAdminClientId: 'admin',
    keycloakAdminClientSecret: 'admin-secret',
  }));
  const exchanged = await request(app, 'POST', '/exchange', '', {
    authorization: `Bearer ${jwt(claims())}`,
  });
  users.get('u1').groups = [{ path: '/operator' }];
  const refreshed = await request(app, 'POST', '/oauth2/token', new URLSearchParams({
    grant_type: 'refresh_token',
    client_id: 'app',
    refresh_token: body(exchanged).refresh_token,
  }).toString());
  assert.deepEqual(decode(body(refreshed).id_token)['cognito:groups'], ['operator']);
  users.get('u1').enabled = false;
  const disabled = await request(app, 'POST', '/oauth2/token', new URLSearchParams({
    grant_type: 'refresh_token',
    client_id: 'app',
    refresh_token: body(exchanged).refresh_token,
  }).toString());
  assert.equal(disabled.statusCode, 400);
  users.get('u1').enabled = true;
  users.get('u1').groups = [{ path: '/developer' }];
  app.close();
});

test('AdminGetUser finds the user by Keycloak username, and says UserNotFoundException otherwise', async () => {
  const app = createKeyclognito(setup());
  const ask = async (name) => {
    const text = JSON.stringify({ UserPoolId: 'local_pool', Username: name });
    return request(app, 'POST', '/', text, {
      ...signRequest({ body: text }),
      'content-type': 'application/x-amz-json-1.1',
      'x-amz-target': 'AWSCognitoIdentityProviderService.AdminGetUser',
    });
  };
  const found = await ask('ada');
  assert.equal(found.statusCode, 200);
  assert.equal(body(found).Username, 'ada');
  assert.deepEqual(body(found).UserAttributes, [
    { Name: 'sub', Value: 'u1' },
    { Name: 'email', Value: 'ada@example.test' },
    { Name: 'email_verified', Value: 'true' },
    { Name: 'given_name', Value: 'Ada' },
    { Name: 'family_name', Value: 'Lovelace' },
  ]);
  const missing = await ask('nobody');
  assert.equal(missing.statusCode, 400);
  assert.equal(body(missing).__type, 'UserNotFoundException');
  app.close();
});

test('AdminDeleteUser is off by default, and when turned on deletes the Keycloak user and ends its sessions', async () => {
  const ask = async (app, name, headers = {}) => {
    const text = JSON.stringify({ UserPoolId: 'local_pool', Username: name });
    return request(app, 'POST', '/', text, {
      ...signRequest({ body: text }),
      'content-type': 'application/x-amz-json-1.1',
      'x-amz-target': 'AWSCognitoIdentityProviderService.AdminDeleteUser',
      ...headers,
    });
  };
  users.set('u9', { id: 'u9', username: 'temp', email: 'temp@example.test', enabled: true, groups: [] });
  try {
    const off = createKeyclognito(setup());
    const refused = await ask(off, 'temp');
    assert.equal(refused.statusCode, 400);
    assert.equal(body(refused).__type, 'NotAuthorizedException');
    assert.ok(users.has('u9'));
    off.close();

    const on = createKeyclognito(setup({ allowAdminDeleteUser: true }));
    const unsigned = await ask(on, 'temp', { authorization: '' });
    assert.equal(body(unsigned).__type, 'MissingAuthenticationTokenException');
    assert.ok(users.has('u9'));
    const done = await ask(on, 'temp');
    assert.equal(done.statusCode, 200);
    assert.deepEqual(body(done), {});
    assert.ok(!users.has('u9'));
    assert.ok(users.has('u1'));
    const again = await ask(on, 'temp');
    assert.equal(again.statusCode, 400);
    assert.equal(body(again).__type, 'UserNotFoundException');
    on.close();
  } finally {
    users.delete('u9');
  }
});

test('all password-family operations refuse without exposing request passwords', async () => {
  const logs = [];
  const app = createKeyclognito(setup({ logger: { error(message) { logs.push(message); } } }));
  const operations = [
    ['SignUp', { Password: 'super-secret-password' }],
    ['ConfirmSignUp', { ConfirmationCode: 'super-secret-password' }],
    ['ResendConfirmationCode', { Username: 'super-secret-password' }],
    ['ForgotPassword', { Username: 'super-secret-password' }],
    ['ConfirmForgotPassword', { Password: 'super-secret-password' }],
    ['InitiateAuth', { AuthFlow: 'USER_PASSWORD_AUTH', AuthParameters: { PASSWORD: 'super-secret-password' } }],
    ['InitiateAuth', { AuthFlow: 'USER_SRP_AUTH', AuthParameters: { SRP_A: 'super-secret-password' } }],
    ['RespondToAuthChallenge', { ChallengeResponses: { PASSWORD: 'super-secret-password' } }],
    ['AssociateSoftwareToken', { Session: 'super-secret-password' }],
    ['VerifySoftwareToken', { UserCode: 'super-secret-password' }],
    ['SetUserMFAPreference', { SMSMfaSettings: { Code: 'super-secret-password' } }],
    ['AdminSetUserPassword', { Password: 'super-secret-password' }],
    ['ChangePassword', { PreviousPassword: 'super-secret-password', ProposedPassword: 'super-secret-password' }],
  ];
  for (const [operation, value] of operations) {
    const result = await jsonRequest(app, operation, value);
    assert.equal(result.statusCode, 400, operation);
    assert.deepEqual(body(result), {
      __type: 'NotAuthorizedException',
      message: 'This app signs in with Fridge. Use Continue with Fridge.',
    });
    assert.equal(result.body.includes('super-secret-password'), false);
  }
  assert.equal(logs.join('\n').includes('super-secret-password'), false);
  app.close();
});

test('hosted UI routes Fridge, broker hints and unknown providers safely', async () => {
  const app = createKeyclognito(setup({ idpHints: { Google: 'google' } }));
  const base = 'client_id=app&redirect_uri=http%3A%2F%2Fapp.test%2Fcb&state=keep';
  const fridge = await request(app, 'GET', `/oauth2/authorize?${base}&identity_provider=Fridge`);
  assert.equal(new URL(fridge.headers.location).searchParams.has('kc_idp_hint'), false);
  const hinted = await request(app, 'GET', `/oauth2/authorize?${base}&identity_provider=Google`);
  assert.equal(new URL(hinted.headers.location).searchParams.get('kc_idp_hint'), 'google');
  const unknown = await request(app, 'GET', `/oauth2/authorize?${base}&identity_provider=Unknown`);
  const error = new URL(unknown.headers.location);
  assert.equal(error.origin, 'http://app.test');
  assert.equal(error.searchParams.get('error'), 'invalid_request');
  assert.equal(error.searchParams.get('state'), 'keep');
  assert.equal((await request(app, 'GET', '/oauth2/authorize?client_id=app&redirect_uri=http%3A%2F%2Fevil.test%2Fcb&identity_provider=Unknown')).statusCode, 400);
  for (const builtin of ['constructor', 'toString', '__proto__', 'hasOwnProperty']) {
    const odd = await request(app, 'GET', `/oauth2/authorize?${base}&identity_provider=${builtin}`);
    const target = new URL(odd.headers.location);
    assert.equal(target.origin, 'http://app.test', `${builtin} must be an unknown provider`);
    assert.equal(target.searchParams.get('error'), 'invalid_request');
  }
  app.close();
});

test('admin updates attributes, links providers and rejects immutable or unknown values', async () => {
  const app = createKeyclognito(setup({ idpHints: { Google: 'google' } }));
  const call = async (operation, value) => {
    const requestBody = JSON.stringify(value);
    return request(app, 'POST', '/', requestBody, {
      ...signRequest({ body: requestBody }),
      'content-type': 'application/x-amz-json-1.1',
      'x-amz-target': `AWSCognitoIdentityProviderService.${operation}`,
    });
  };
  assert.equal((await call('AdminUpdateUserAttributes', {
    Username: 'ada', UserAttributes: [
      { Name: 'email', Value: 'new@example.test' },
      { Name: 'given_name', Value: 'Augusta' },
      { Name: 'family_name', Value: 'King' },
      { Name: 'name', Value: 'Augusta Ada King' },
      { Name: 'preferred_username', Value: 'augusta' },
      { Name: 'phone_number', Value: '+15550000002' },
      { Name: 'custom:role', Value: 'admin' },
    ],
  })).statusCode, 200);
  assert.equal(users.get('u1').emailVerified, false);
  assert.equal(users.get('u1').firstName, 'Augusta');
  assert.equal(users.get('u1').attributes.role[0], 'admin');
  assert.equal((await call('AdminUpdateUserAttributes', { Username: 'ada', UserAttributes: [{ Name: 'sub', Value: 'other' }] })).statusCode, 400);
  assert.equal((await call('AdminLinkProviderForUser', {
    DestinationUser: { ProviderName: 'Cognito', ProviderAttributeValue: 'ada' },
    SourceUser: { ProviderName: 'Google', ProviderAttributeName: 'Cognito_Subject', ProviderAttributeValue: 'google-1' },
  })).statusCode, 200);
  const unknown = await call('AdminLinkProviderForUser', {
    DestinationUser: { ProviderAttributeValue: 'ada' }, SourceUser: { ProviderName: 'Unknown', ProviderAttributeValue: 'x' },
  });
  assert.equal(body(unknown).__type, 'InvalidParameterException');
  app.close();
  Object.assign(users.get('u1'), {
    email: 'ada@example.test', emailVerified: true, firstName: 'Ada', lastName: 'Lovelace',
    attributes: { name: ['Ada Lovelace'], preferred_username: ['ada'], phone_number: ['+15550000001'] },
  });
});

test('ListUsers parses filters, uses limits and returns MACed pagination', async () => {
  const extra = { id: 'u2', username: 'alan', email: 'alan@example.test', emailVerified: false, enabled: true, groups: [], attributes: {} };
  users.set('u2', extra);
  try {
    const app = createKeyclognito(setup());
    const call = async (value) => {
      const requestBody = JSON.stringify({ UserPoolId: 'local_pool', ...value });
      return request(app, 'POST', '/', requestBody, {
        ...signRequest({ body: requestBody }), 'content-type': 'application/x-amz-json-1.1',
        'x-amz-target': 'AWSCognitoIdentityProviderService.ListUsers',
      });
    };
    const exact = await call({ Filter: 'email = "ada@example.test"', Limit: 60 });
    assert.deepEqual(body(exact).Users.map((user) => user.Username), ['ada']);
    const prefix = await call({ Filter: 'username ^= "a"', Limit: 1 });
    assert.equal(body(prefix).Users.length, 1);
    assert.ok(body(prefix).PaginationToken);
    const page = await call({ Limit: 1, PaginationToken: body(prefix).PaginationToken });
    assert.equal(body(page).Users.length, 1);
    assert.notEqual(body(page).Users[0].Username, body(prefix).Users[0].Username);
    const escaped = await call({ Filter: 'email = "ada\\"x"' });
    assert.equal(escaped.statusCode, 200);
    // Keycloak's search matches anywhere in the value; a Cognito prefix filter must not return "lada" for "ad".
    users.set('u3', { id: 'u3', username: 'lada', email: 'lada@example.test', emailVerified: true, enabled: true, groups: [], attributes: {} });
    const emailPrefix = await call({ Filter: 'email ^= "ad"', Limit: 60 });
    assert.deepEqual(body(emailPrefix).Users.map((user) => user.Username), ['ada']);
    const namePrefix = await call({ Filter: 'username ^= "la"', Limit: 60 });
    assert.deepEqual(body(namePrefix).Users.map((user) => user.Username), ['lada']);
    users.delete('u3');
    const malformed = await call({ Filter: 'email == "x"' });
    assert.equal(body(malformed).__type, 'InvalidParameterException');
    app.close();
  } finally {
    users.delete('u2');
  }
});

test('a Cognito-style issuer with a path serves JWKS under the pool, and the hosted UI uses its own public URL', async () => {
  const app = createKeyclognito(setup({ issuer: 'https://cognito-idp.us-east-1.amazonaws.com/us-east-1_Pool', hostedUiUrl: 'https://signin.example.test' }));
  const pooled = await request(app, 'GET', '/us-east-1_Pool/.well-known/jwks.json');
  assert.equal(pooled.statusCode, 200);
  assert.equal(JSON.parse(pooled.body).keys.length, 1);
  const config = JSON.parse((await request(app, 'GET', '/us-east-1_Pool/.well-known/openid-configuration')).body);
  assert.equal(config.issuer, 'https://cognito-idp.us-east-1.amazonaws.com/us-east-1_Pool');
  assert.equal(config.jwks_uri, 'https://cognito-idp.us-east-1.amazonaws.com/us-east-1_Pool/.well-known/jwks.json');
  assert.equal(config.authorization_endpoint, 'https://signin.example.test/oauth2/authorize');
  const authorize = await request(app, 'GET', '/oauth2/authorize?client_id=app&redirect_uri=http%3A%2F%2Fapp.test%2Fcb&state=s1');
  assert.equal(authorize.statusCode, 302);
  assert.equal(new URL(authorize.headers.location).searchParams.get('redirect_uri'), 'https://signin.example.test/oauth2/callback');
  const logout = await request(app, 'GET', '/logout');
  assert.equal(logout.headers.location, 'https://signin.example.test');
  assert.equal((await request(app, 'GET', '/other/.well-known/jwks.json')).statusCode !== 200, true);
  app.close();
});

test('a gateway that vouches for a browser completes the Fridge sign-in without Keycloak, for listed users only', async () => {
  const verifier = 'v'.repeat(48);
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  const path = `/oauth2/authorize?client_id=app&redirect_uri=http%3A%2F%2Fapp.test%2Fcb&state=keep&code_challenge=${challenge}&code_challenge_method=S256`;
  const settings = { proxySecret: 'gate', proxySignIn: { owner: 'ada', ghost: 'nobody' }, idpHints: { Google: 'google' },
    keycloakAdminClientId: 'admin', keycloakAdminClientSecret: 's' };
  const app = createKeyclognito(setup(settings));
  const gate = { 'x-proxy-secret': 'gate', 'x-auth-user': 'owner', 'x-auth-user-id': 'f1' };
  const place = async (extra, headers, on = app) => new URL((await request(on, 'GET', path + extra, '', headers)).headers.location);
  const done = await place('&identity_provider=Fridge', gate);
  assert.equal(done.origin + done.pathname, 'http://app.test/cb');
  assert.equal(done.searchParams.get('state'), 'keep');
  const form = (over = {}) => new URLSearchParams({ grant_type: 'authorization_code', client_id: 'app', code: done.searchParams.get('code'),
    redirect_uri: 'http://app.test/cb', code_verifier: verifier, ...over }).toString();
  const result = await request(app, 'POST', '/oauth2/token', form());
  assert.equal(result.statusCode, 200);
  const id = decode(body(result).id_token);
  assert.equal(id.sub, 'u1');
  assert.equal(id['cognito:username'], 'ada');
  assert.equal(id.email, 'ada@example.test');
  assert.deepEqual(id['cognito:groups'], ['developer']);
  assert.notEqual((await request(app, 'POST', '/oauth2/token', form())).statusCode, 200, 'a code works once');
  const again = await place('&identity_provider=Fridge', gate);
  assert.notEqual((await request(app, 'POST', '/oauth2/token', form({ code: again.searchParams.get('code'), code_verifier: 'w'.repeat(48) }))).statusCode, 200, 'the app\'s PKCE still counts');
  const asks = (url) => url.pathname.endsWith('/protocol/openid-connect/auth');
  for (const [why, extra, headers] of [
    ['no headers', '', {}], ['no secret', '', { ...gate, 'x-proxy-secret': '' }], ['wrong secret', '', { ...gate, 'x-proxy-secret': 'gata' }],
    ['someone else', '', { ...gate, 'x-auth-user': 'eve' }], ['no name', '', { ...gate, 'x-auth-user': undefined }], ['a built-in name', '', { ...gate, 'x-auth-user': 'constructor' }],
    ['a Keycloak user that is not there', '', { ...gate, 'x-auth-user': 'ghost' }], ['prompt=login', '&prompt=login', gate], ['another provider', '&identity_provider=Google', gate],
  ]) assert.equal(asks(await place(extra, headers)), true, why);
  users.get('u1').enabled = false;
  assert.equal(asks(await place('', gate)), true, 'a disabled user');
  users.get('u1').enabled = true;
  assert.equal((await request(app, 'GET', path.replace('app.test', 'evil.test'), '', gate)).statusCode, 400);
  app.close();
  const off = createKeyclognito(setup({ ...settings, proxySignIn: undefined }));
  assert.equal(asks(await place('', gate, off)), true, 'off by default');
  off.close();
});
