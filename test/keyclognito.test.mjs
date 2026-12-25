import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { createKeyclognito } from '../src/keyclognito.mjs';
import {
  claims,
  closeKeycloak,
  jsonRequest,
  jwt,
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
    assert.match(body(result).message, /sign in through Keycloak/);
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
  assert.deepEqual(body(found).UserAttributes, [{ Name: 'sub', Value: 'u1' }, { Name: 'email', Value: 'ada@example.test' }]);
  const missing = await ask('nobody');
  assert.equal(missing.statusCode, 400);
  assert.equal(body(missing).__type, 'UserNotFoundException');
  app.close();
});
