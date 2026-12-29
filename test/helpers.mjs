import {
  createHash,
  createHmac,
  generateKeyPairSync,
  sign,
  timingSafeEqual,
} from 'node:crypto';
import http from 'node:http';
import { createKeyclognito } from '../src/keyclognito.mjs';

export const { privateKey: keycloakPrivate, publicKey: keycloakPublic } =
  generateKeyPairSync('rsa', { modulusLength: 2048 });

export const users = new Map([
  ['u1', {
    id: 'u1',
    username: 'ada',
    preferred_username: 'ada',
    email: 'ada@example.test',
    email_verified: true,
    emailVerified: true,
    firstName: 'Ada',
    lastName: 'Lovelace',
    attributes: { name: ['Ada Lovelace'], preferred_username: ['ada'], phone_number: ['+15550000001'] },
    enabled: true,
    groups: [{ path: '/developer' }],
  }],
]);

export function jwt(payload, overrides = {}) {
  const header = Buffer.from(JSON.stringify({
    alg: 'RS256',
    kid: 'kc-test',
    typ: 'JWT',
    ...overrides,
  })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const input = `${header}.${body}`;
  const signature = sign('RSA-SHA256', Buffer.from(input), keycloakPrivate);
  return `${input}.${signature.toString('base64url')}`;
}

export function claims(extra = {}) {
  return {
    iss: currentKeycloakIssuer,
    sub: 'u1',
    preferred_username: 'ada',
    email: 'ada@example.test',
    email_verified: true,
    groups: ['/developer'],
    aud: 'app',
    exp: Math.floor(Date.now() / 1000) + 600,
    iat: Math.floor(Date.now() / 1000),
    ...extra,
  };
}

let currentKeycloakIssuer = '';
let kcServer;
let keycloakUsers = 0;

function response(res, status, value) {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(value));
}

const kcChallenges = new Map();
export const kcSeen = [];
export const kcClaimOverrides = {};

export async function startKeycloak() {
  keycloakUsers += 1;
  if (kcServer) return;
  const publicJwk = keycloakPublic.export({ format: 'jwk' });
  kcServer = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://keycloak.test');
    if (url.pathname.endsWith('/certs')) {
      response(res, 200, { keys: [{ ...publicJwk, kid: 'kc-test', alg: 'RS256' }] });
      return;
    }
    if (url.pathname.endsWith('/auth')) {
      // Like Keycloak: a code issued with a PKCE challenge only redeems with its verifier (S256, or plain by default).
      kcChallenges.set('kc-code', url.searchParams.get('code_challenge')
        ? { challenge: url.searchParams.get('code_challenge'), method: url.searchParams.get('code_challenge_method') || 'plain' }
        : null);
      const target = new URL(url.searchParams.get('redirect_uri'));
      target.searchParams.set('code', 'kc-code');
      target.searchParams.set('state', url.searchParams.get('state'));
      res.writeHead(302, { location: target.toString() });
      res.end();
      return;
    }
    if (url.pathname.endsWith('/token')) {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const form = new URLSearchParams(Buffer.concat(chunks).toString());
      const pkce = form.get('code') ? kcChallenges.get(form.get('code')) : null;
      if (form.get('code')) kcChallenges.delete(form.get('code'));
      if (pkce) {
        const verifier = form.get('code_verifier') || '';
        const expected = pkce.method === 'S256' ? createHash('sha256').update(verifier).digest('base64url') : verifier;
        kcSeen.push({ method: pkce.method, verified: !!verifier && expected === pkce.challenge });
        if (!verifier || expected !== pkce.challenge) { response(res, 400, { error: 'invalid_grant', error_description: 'PKCE verification failed' }); return; }
      }
      if (url.searchParams.get('grant_type') === 'client_credentials' || form.get('grant_type') === 'client_credentials') {
        response(res, 200, { access_token: 'admin-token' });
      } else {
        response(res, 200, { id_token: jwt(claims(kcClaimOverrides)) });
      }
      return;
    }
    // Like Keycloak: the admin REST API is only at the server root.
    if (url.pathname.includes('/admin/') && !url.pathname.startsWith('/admin/realms/')) {
      response(res, 404, { error: 'not found' });
      return;
    }
    const federation = url.pathname.match(/\/users\/([^/]+)\/federated-identity\/([^/]+)$/);
    if (federation && req.method === 'POST') {
      const user = users.get(federation[1]);
      if (!user) response(res, 404, {});
      else response(res, 204, {});
      return;
    }
    const remove = url.pathname.match(/\/users\/([^/]+)$/);
    if (remove && req.method === 'DELETE') {
      response(res, users.delete(remove[1]) ? 204 : 404, {});
      return;
    }
    const update = url.pathname.match(/\/users\/([^/]+)$/);
    if (update && req.method === 'PUT') {
      const user = users.get(update[1]);
      if (!user) response(res, 404, {});
      else {
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        Object.assign(user, JSON.parse(Buffer.concat(chunks)));
        response(res, 204, {});
      }
      return;
    }
    const match = url.pathname.match(/\/users\/([^/]+)(?:\/(groups))?$/);
    if (match) {
      const user = users.get(match[1]);
      if (!user) {
        response(res, 404, {});
      } else if (match[2]) {
        response(res, 200, user.groups);
      } else {
        response(res, 200, user);
      }
      return;
    }
    if (url.pathname.endsWith('/users')) {
      if (req.method === 'POST') {
        response(res, 201, { id: 'new', username: 'new' });
      } else {
        // Like Keycloak: ?username=X&exact=true filters by username; without it, every user.
        const wanted = url.searchParams.get('username');
        const emailWanted = url.searchParams.get('email');
        const exact = url.searchParams.get('exact') === 'true';
        const all = [...users.values()];
        const filtered = wanted === null && emailWanted === null ? all
          : all.filter((u) => {
            const candidate = wanted === null ? u.email : u.username;
            const query = wanted === null ? emailWanted : wanted;
            return exact ? candidate === query : candidate.includes(query);
          });
        const first = Number(url.searchParams.get('first') || 0);
        const max = Number(url.searchParams.get('max') || filtered.length);
        response(res, 200, filtered.slice(first, first + max));
      }
      return;
    }
    response(res, 404, {});
  });
  await new Promise((resolve) => kcServer.listen(0, '127.0.0.1', resolve));
  currentKeycloakIssuer = `http://127.0.0.1:${kcServer.address().port}/realms/test`;
}

export function setup(extra = {}) {
  return {
    issuer: 'http://keyclognito.test',
    keycloakIssuer: currentKeycloakIssuer,
    keycloakClientId: 'app',
    keycloakClientSecret: 'secret-value',
    userPoolId: 'local_pool',
    clientIds: ['app'],
    redirectUris: ['http://app.test/cb'],
    signingKey: keycloakPrivate,
    refreshSecret: Buffer.alloc(32, 7),
    trust: 'oidc',
    awsCredentials: [{ accessKeyId: 'AKID', secretAccessKey: 'aws-secret' }],
    ...extra,
  };
}

export function request(app, method, path, body = '', headers = {}) {
  const req = {
    method,
    url: path,
    headers: Object.fromEntries(Object.entries(headers).map(([key, value]) => [
      key.toLowerCase(), value,
    ])),
    async *[Symbol.asyncIterator]() {
      if (body) yield Buffer.from(body);
    },
  };
  const out = {
    headers: {},
    writeHead(status, responseHeaders) {
      this.statusCode = status;
      this.headers = responseHeaders;
    },
    end(value) {
      this.body = value || '';
    },
  };
  return app.handler(req, out).then(() => out);
}

export function jsonRequest(app, operation, value, headers = {}) {
  return request(
    app,
    'POST',
    '/',
    JSON.stringify(value),
    {
      'content-type': 'application/x-amz-json-1.1',
      'x-amz-target': `AWSCognitoIdentityProviderService.${operation}`,
      ...headers,
    },
  );
}

function awsEncode(value) {
  return encodeURIComponent(value).replace(/[!'()*]/g, (char) => (
    `%${char.charCodeAt(0).toString(16).toUpperCase()}`
  ));
}

function hash(value) {
  return createHash('sha256').update(value).digest('hex');
}

function hmac(key, value) {
  return createHmac('sha256', key).update(value).digest();
}

export function signRequest({ method = 'POST', path = '/', body = '', accessKeyId = 'AKID',
  secretAccessKey = 'aws-secret', timestamp = new Date() } = {}) {
  const date = timestamp.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z');
  const day = date.slice(0, 8);
  const host = 'keyclognito.test';
  const payloadHash = hash(body);
  const headers = {
    host,
    'x-amz-date': date,
    'x-amz-content-sha256': payloadHash,
  };
  const canonicalHeaders = `host:${host}\nx-amz-content-sha256:${payloadHash}\nx-amz-date:${date}\n`;
  const signedHeaders = 'host;x-amz-content-sha256;x-amz-date';
  const url = new URL(`http://${host}${path}`);
  const query = [...url.searchParams]
    .map(([key, value]) => [awsEncode(key), awsEncode(value)])
    .sort()
    .map(([key, value]) => `${key}=${value}`)
    .join('&');
  const canonical = [
    method,
    url.pathname,
    query,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join('\n');
  const scope = `${day}/us-east-1/cognito-idp/aws4_request`;
  const stringToSign = `AWS4-HMAC-SHA256\n${date}\n${scope}\n${hash(canonical)}`;
  const kDate = hmac(`AWS4${secretAccessKey}`, day);
  const kRegion = hmac(kDate, 'us-east-1');
  const kService = hmac(kRegion, 'cognito-idp');
  const signingKey = hmac(kService, 'aws4_request');
  const signature = hmac(signingKey, stringToSign).toString('hex');
  headers.authorization = [
    'AWS4-HMAC-SHA256',
    `Credential=${accessKeyId}/${scope},`,
    `SignedHeaders=${signedHeaders},`,
    `Signature=${signature}`,
  ].join(' ');
  return headers;
}

export function tamperSignature(headers) {
  return {
    ...headers,
    authorization: headers.authorization.replace(/[0-9a-f]$/, (char) => (char === '0' ? '1' : '0')),
  };
}

export function closeKeycloak() {
  keycloakUsers -= 1;
  if (keycloakUsers) return Promise.resolve();
  return new Promise((resolve) => kcServer.close(() => { kcServer = undefined; resolve(); }));
}
