import {
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  randomUUID,
  sign,
  timingSafeEqual,
  verify,
} from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import os from 'node:os';
import { spawnSync } from 'node:child_process';

const heldStateFiles = new Set();
import { verifySigV4 } from './sigv4.mjs';

const MAX_BODY = 64 * 1024;
const KC_TIMEOUT = 3000;
const LOCK_STALE_MS = 30000;
const LOCK_RENEW_MS = 5000;
const MAX_REFRESH_FAMILY_SESSIONS = 100;

// The lock file is deliberately persistent: unlinking it would let contenders lock
// different inodes. flock holds the inode until the last copy of the fd closes.
function acquireStateLock(stateFile) {
  const lockPath = `${path.resolve(stateFile)}.lock`;
  if (heldStateFiles.has(lockPath)) throw new Error(`State file already in use: ${stateFile}`);
  // not 'a+': on musl (Alpine) writing at a position into a file opened to append fails on many file systems
  const fd = fs.openSync(lockPath, fs.constants.O_RDWR | fs.constants.O_CREAT, 0o600);
  let timer;
  let lost = false;
  let initializing = false;
  const owner = { id: randomUUID(), hostname: os.hostname(), renewed: Date.now() };
  try {
    const result = spawnSync('flock', ['-n', '3'], { stdio: ['ignore', 'ignore', 'ignore', fd] });
    if (result.error) throw result.error;
    if (result.status !== 0) throw new Error(`State file already in use: ${stateFile}`);
    const opened = fs.fstatSync(fd);
    const named = fs.statSync(lockPath);
    if (opened.dev !== named.dev || opened.ino !== named.ino) throw new Error(`State file lock lost: ${stateFile}`);
    const previous = fs.readFileSync(lockPath, 'utf8');
    if (previous) {
      let renewed;
      try { renewed = JSON.parse(previous).renewed; } catch { /* legacy PID lock */ }
      if (!Number.isFinite(renewed)) renewed = fs.fstatSync(fd).mtimeMs;
      if (Date.now() - renewed < LOCK_STALE_MS) throw new Error(`State file already in use: ${stateFile}`);
    }
    function check() {
      if (lost) throw new Error(`State file lock lost: ${stateFile}`);
      try {
        const stat = fs.statSync(lockPath);
        const ours = fs.fstatSync(fd);
        const current = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
        // No look at the time here: while this descriptor is open nobody else gets the lock, so a computer that
        // slept for an hour still owns it. Only another file or another owner's id means it is lost.
        if (stat.dev !== ours.dev || stat.ino !== ours.ino || current.id !== owner.id) throw new Error('lost');
      } catch {
        lost = true;
        throw new Error(`State file lock lost: ${stateFile}`);
      }
    }
    function writeOwner() {
      owner.renewed = Date.now();
      const data = Buffer.from(text(owner));
      fs.ftruncateSync(fd, 0);
      fs.writeSync(fd, data, 0, data.length, 0);
      fs.fsyncSync(fd);
    }
    initializing = true;
    writeOwner();
    heldStateFiles.add(lockPath);
    timer = setInterval(() => {
      try { check(); writeOwner(); } catch { lost = true; clearInterval(timer); }
    }, LOCK_RENEW_MS);
    timer.unref();
    return {
      check,
      close() {
        clearInterval(timer);
        try { check(); fs.ftruncateSync(fd, 0); fs.fsyncSync(fd); } catch { /* Never alter a replacement lock. */ }
        finally { heldStateFiles.delete(lockPath); fs.closeSync(fd); }
      },
    };
  } catch (error) {
    clearInterval(timer);
    if (initializing) { try { fs.ftruncateSync(fd, 0); } catch { /* Preserve the original error. */ } }
    fs.closeSync(fd);
    throw error;
  }
}

function b64(value) {
  return Buffer.from(value).toString('base64url');
}

function text(value) {
  return JSON.stringify(value);
}

function clock() {
  return Math.floor(Date.now() / 1000);
}

function parseJson(value) {
  try {
    return JSON.parse(value.toString());
  } catch {
    return {};
  }
}

function request(url, options = {}) {
  return new Promise((resolve, reject) => {
    const target = new URL(url);
    const transport = target.protocol === 'https:' ? https : http;
    const req = transport.request(target, {
      method: options.method || 'GET',
      headers: options.headers || {},
    }, (res) => {
      const chunks = [];
      let size = 0;
      res.on('data', (chunk) => {
        size += chunk.length;
        if (options.maxResponse && size > options.maxResponse) req.destroy(new Error('response too large'));
        else chunks.push(chunk);
      });
      res.on('error', reject);
      res.on('end', () => resolve({
        status: res.statusCode,
        headers: res.headers,
        body: Buffer.concat(chunks),
      }));
    });
    const timer = setTimeout(() => req.destroy(new Error('timeout')), options.timeout || KC_TIMEOUT);
    req.on('close', () => clearTimeout(timer));
    req.on('error', reject);
    if (options.body) req.write(options.body);
    req.end();
  });
}

function publicJwk(privateKey) {
  const jwk = createPublicKey(privateKey).export({ format: 'jwk' });
  const canonical = text({ e: jwk.e, kty: jwk.kty, n: jwk.n });
  const kid = createHash('sha256').update(canonical).digest('base64url');
  return { ...jwk, alg: 'RS256', use: 'sig', kid };
}

function signJwt(privateKey, jwk, payload) {
  const header = b64(text({ alg: 'RS256', typ: 'JWT', kid: jwk.kid }));
  const body = b64(text(payload));
  const input = `${header}.${body}`;
  const signature = sign('RSA-SHA256', Buffer.from(input), privateKey);
  return `${input}.${b64(signature)}`;
}

function send(res, status, value, headers = {}) {
  const body = typeof value === 'string' ? value : text(value);
  res.writeHead(status, { 'content-type': 'application/json', ...headers });
  res.end(body);
}

function sendError(res, type, message, status = 400) {
  send(res, status, { __type: type, message }, { 'x-amzn-errortype': type });
}

function userFromClaims(claims, groups = []) {
  const username = claims.preferred_username || claims.username || claims.email || claims.sub;
  const normalized = groups.map((group) => group.replace(/^\//, ''));
  return {
    sub: claims.sub,
    username,
    email: claims.email || '',
    email_verified: claims.email_verified === true || claims.email_verified === 'true',
    groups: normalized,
  };
}

function formBody(body) {
  return new URLSearchParams(body.toString());
}

function constantTimeEqual(left, right) {
  const a = createHmac('sha256', 'keyclognito-compare').update(left).digest();
  const b = createHmac('sha256', 'keyclognito-compare').update(right).digest();
  return timingSafeEqual(a, b);
}

const PASSWORD_OPERATIONS = new Set([
  'SignUp', 'ConfirmSignUp', 'ResendConfirmationCode', 'ForgotPassword',
  'ConfirmForgotPassword', 'RespondToAuthChallenge', 'AssociateSoftwareToken',
  'VerifySoftwareToken', 'SetUserMFAPreference', 'AdminSetUserPassword',
  'ChangePassword',
]);

function passwordMessage(config) {
  return config.passwordMessage || 'This app signs in with Fridge. Use Continue with Fridge.';
}

function parseAttributeFilter(value) {
  if (value === undefined || value === null || value === '') return null;
  const match = /^\s*([A-Za-z][A-Za-z0-9:_-]*)\s*(=|\^=)\s*"((?:\\.|[^"\\])*)"\s*$/.exec(String(value));
  if (!match) throw Object.assign(new Error('filter'), { code: 'invalid-filter' });
  let parsed = '';
  for (let index = 0; index < match[3].length; index += 1) {
    const char = match[3][index];
    if (char !== '\\') parsed += char;
    else {
      index += 1;
      if (index >= match[3].length || !['\\', '"'].includes(match[3][index])) {
        throw Object.assign(new Error('filter'), { code: 'invalid-filter' });
      }
      parsed += match[3][index];
    }
  }
  const names = new Set([
    'username', 'email', 'sub', 'phone_number', 'name', 'given_name',
    'family_name', 'preferred_username', 'cognito:user_status',
  ]);
  if (!names.has(match[1])) throw Object.assign(new Error('filter'), { code: 'invalid-filter' });
  return { attribute: match[1], operator: match[2], value: parsed };
}

function userAttributes(user) {
  const attributes = [
    ['sub', user.id || user.sub],
    ['email', user.email],
    ['email_verified', user.emailVerified ?? user.email_verified],
    ['given_name', user.firstName ?? user.given_name],
    ['family_name', user.lastName ?? user.family_name],
  ];
  return attributes
    .filter(([, value]) => value !== undefined && value !== null && value !== '')
    .map(([Name, Value]) => ({ Name, Value: String(Value === true ? 'true' : Value === false ? 'false' : Value) }));
}

function cognitoUser(user) {
  return {
    Username: user.username,
    Enabled: user.enabled !== false,
    UserStatus: user.enabled === false ? 'DISABLED' : 'CONFIRMED',
    Attributes: userAttributes(user),
  };
}

export function createKeyclognito(config) {
  const privateKey = config.signingKey?.type
    ? config.signingKey
    : createPrivateKey(config.signingKey);
  const jwk = publicJwk(privateKey);
  const issuer = String(config.issuer).replace(/\/$/, '');
  // Browser-facing hosted UI (authorize, callback, logout) may live at a different URL than the issuer: a
  // Cognito-style issuer such as https://cognito-idp.<region>.amazonaws.com/<pool> is only reachable by the app's
  // servers, while browsers come in through the app's public sign-in URL. Unset, both are the issuer.
  const hostedUi = String(config.hostedUiUrl || issuer).replace(/\/$/, '');
  // Requests may arrive under either base's path (Cognito serves JWKS at /<pool>/.well-known/jwks.json).
  const basePaths = [...new Set([issuer, hostedUi].map((u) => new URL(u).pathname.replace(/\/+$/, '')).filter(Boolean))]
    .sort((a, b) => b.length - a.length);
  const keycloakIssuer = String(config.keycloakIssuer || '').replace(/\/$/, '');
  const clients = new Set(config.clientIds || config.clientIDs || []);
  const redirects = new Set(config.redirectUris || []);
  const region = config.region || 'us-east-1';
  const trust = config.trust || 'oidc';
  const logger = config.logger || { error() {} };
  const fridgeProvider = config.fridgeProvider || 'Fridge';
  const idpHints = config.idpHints || {};
  const refreshSecret = Buffer.isBuffer(config.refreshSecret)
    ? config.refreshSecret
    : Buffer.from(config.refreshSecret || '');
  const proxySecret = Buffer.isBuffer(config.proxySecret)
    ? config.proxySecret
    : Buffer.from(config.proxySecret || '');
  const codeStore = new Map();
  const refreshStore = new Map();
  const stateFile = config.stateFile;
  const rotation = Boolean(config.refreshTokenRotation);
  const grace = Number(config.refreshTokenGraceSeconds ?? 0);
  if (!Number.isInteger(grace) || grace < 0 || grace > 60) throw new Error('refreshTokenGraceSeconds must be an integer from 0 to 60');
  const stateLock = stateFile ? acquireStateLock(stateFile) : null;
  try {
  let saved = {};
  if (stateFile) {
    try { saved = JSON.parse(fs.readFileSync(stateFile, 'utf8')); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
  }
  const revoked = new Map(saved.revoked || []);
  for (const [id, user] of saved.refresh || []) if (user.exp > clock()) refreshStore.set(id, user);
  const confirmed = new Set(saved.confirmed || []);
  const verifiedEmails = new Map(saved.verifiedEmails || []);
  let callbackLock = Promise.resolve();
  let refreshLock = Promise.resolve();
  function saveState() {
    if (!stateFile) return;
    stateLock.check();
    for (const [id, expiry] of revoked) if (expiry <= clock()) revoked.delete(id);
    for (const [id, session] of refreshStore) if (session.exp <= clock()) refreshStore.delete(id);
    const temp = `${stateFile}.${process.pid}.${randomUUID()}.tmp`;
    try {
      const fd = fs.openSync(temp, 'wx', 0o600);
      try {
        fs.writeFileSync(fd, text({ revoked: [...revoked], refresh: [...refreshStore], confirmed: [...confirmed], verifiedEmails: [...verifiedEmails] }));
        fs.fsyncSync(fd);
      } finally { fs.closeSync(fd); }
      stateLock.check();
      fs.renameSync(temp, stateFile);
      const dir = fs.openSync(path.dirname(path.resolve(stateFile)), 'r');
      try { fs.fsyncSync(dir); } finally { fs.closeSync(dir); }
    } finally { if (fs.existsSync(temp)) fs.unlinkSync(temp); }
  }
  const triggers = config.triggers || {};
  const supportedTriggers = new Set(['PreSignUp', 'PostConfirmation', 'PreAuthentication', 'PreTokenGeneration', 'PostAuthentication', 'InboundFederation']);
  const unsupported = Object.keys(triggers).filter((name) => !supportedTriggers.has(name));
  const reasons = { UserMigration: 'password and recovery stay in Keycloak', CustomMessage: 'messages stay in Keycloak', CustomEmailSender: 'messages stay in Keycloak', CustomSMSSender: 'messages stay in Keycloak', DefineAuthChallenge: 'custom challenges require a password or challenge path in Keycloak', CreateAuthChallenge: 'custom challenges require a password or challenge path in Keycloak', VerifyAuthChallengeResponse: 'custom challenges require a password or challenge path in Keycloak' };
  if (unsupported.length) {
    const message = `Configured triggers not run: ${unsupported.map((name) => `${name}: ${reasons[name] || 'unknown trigger'}`).join(', ')}`;
    if (config.strictTriggers) throw new Error(message);
    (config.logger || console).error(message);
  }

  function attributes(user) {
    return { ...(user.attributes || {}), sub: user.sub,
      ...(user.email ? { email: user.email, email_verified: String(Boolean(user.email_verified)) } : {}) };
  }
  async function trigger(name, source, user, clientId, requestData, responseData = {}) {
    const setting = triggers[name];
    if (!setting) return responseData;
    const url = typeof setting === 'string' ? setting : setting.url;
    const lambdaVersion = setting.lambdaVersion || config.lambdaVersion;
    const version = name === 'PreTokenGeneration' && lambdaVersion === 'V3_0' ? '3'
      : name === 'PreTokenGeneration' && lambdaVersion === 'V2_0' ? '2' : '1';
    const event = { version, region, userPoolId: config.userPoolId, userName: user.username,
      callerContext: { awsSdkVersion: 'aws-sdk-unknown-unknown', clientId }, triggerSource: source,
      request: requestData, response: responseData };
    try {
      const result = await request(url, { method: 'POST', headers: { 'content-type': 'application/json' },
        body: text(event), timeout: Math.min(Number(config.triggerTimeoutMs || 5000), 5000), maxResponse: MAX_BODY });
      if (result.status < 200 || result.status >= 300) {
        const error = parseJson(result.body);
        throw new Error(error.errorMessage || error.message || `HTTP ${result.status}`);
      }
      const output = JSON.parse(result.body.toString());
      if (output?.errorMessage) throw new Error(output.errorMessage);
      if (!output || typeof output.response !== 'object' || !output.response || Array.isArray(output.response)) throw new Error('invalid response');
      return output.response;
    } catch (error) {
      throw Object.assign(new Error(`${name} failed with error ${error.message}.`), { code: 'lambda' });
    }
  }
  // Cognito refuses trigger edits to these claims; so do we (a trigger must not rewrite who issued the token,
  // for whom, about whom, or until when).
  const RESERVED_CLAIMS = new Set(['acr', 'amr', 'aud', 'auth_time', 'azp', 'exp', 'iat', 'identities', 'iss', 'sub',
    'token_use', 'nonce', 'at_hash', 'jti', 'origin_jti', 'event_id', 'client_id', 'username', 'cognito:username', 'scope']);
  function overrideClaims(claims, edits = {}) {
    for (const key of edits.claimsToSuppress || []) if (!RESERVED_CLAIMS.has(key)) delete claims[key];
    for (const [key, value] of Object.entries(edits.claimsToAddOrOverride || {})) if (!RESERVED_CLAIMS.has(key)) claims[key] = value;
  }
  function overrideGroups(id, access, groupOverride) {
    if (!groupOverride) return;
    if (Object.hasOwn(groupOverride, 'groupsToOverride')) {
      const groups = groupOverride.groupsToOverride;
      for (const claims of [id, access]) {
        if (groups?.length) claims['cognito:groups'] = groups;
        else delete claims['cognito:groups'];
      }
    }
    if (Object.hasOwn(groupOverride, 'iamRolesToOverride')) {
      if (groupOverride.iamRolesToOverride?.length) id['cognito:roles'] = groupOverride.iamRolesToOverride;
      else delete id['cognito:roles'];
    }
    if (Object.hasOwn(groupOverride, 'preferredRole')) {
      if (groupOverride.preferredRole) id['cognito:preferred_role'] = groupOverride.preferredRole;
      else delete id['cognito:preferred_role'];
    }
  }
  let jwksCache;
  let jwksAt = 0;
  let lastRefetch = 0;

  function paginationToken(first, max) {
    const payload = b64(text({ v: 1, first, max }));
    const mac = createHmac('sha256', refreshSecret).update(`page.${payload}`).digest('base64url');
    return `${payload}.${mac}`;
  }

  function decodePaginationToken(value) {
    const parts = String(value || '').split('.');
    if (parts.length !== 2) throw Object.assign(new Error('pagination'), { code: 'invalid-filter' });
    const expected = createHmac('sha256', refreshSecret).update(`page.${parts[0]}`).digest();
    const actual = Buffer.from(parts[1], 'base64url');
    if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
      throw Object.assign(new Error('pagination'), { code: 'invalid-filter' });
    }
    const parsed = parseJson(Buffer.from(parts[0], 'base64url'));
    if (!Number.isInteger(parsed.first) || !Number.isInteger(parsed.max) || parsed.first < 0) {
      throw Object.assign(new Error('pagination'), { code: 'invalid-filter' });
    }
    return parsed;
  }

  async function keycloak(path, options = {}) {
    return request(`${keycloakIssuer}${path}`, options);
  }

  async function fetchJwks(force = false) {
    if (!force && jwksCache && Date.now() - jwksAt < 300000) return jwksCache;
    if (force && Date.now() - lastRefetch < 1000) throw new Error('jwks rate limit');
    if (force) lastRefetch = Date.now();
    const response = await request(`${keycloakIssuer}/protocol/openid-connect/certs`);
    if (response.status !== 200) throw new Error('jwks request failed');
    jwksCache = parseJson(response.body).keys || [];
    jwksAt = Date.now();
    return jwksCache;
  }

  function decodeJwt(token) {
    const parts = String(token || '').split('.');
    if (parts.length !== 3) throw new Error('token');
    return {
      parts,
      header: parseJson(Buffer.from(parts[0], 'base64url')),
      claims: parseJson(Buffer.from(parts[1], 'base64url')),
    };
  }

  function verifyWithJwk(token, key, expectedIssuer) {
    const decoded = decodeJwt(token);
    const { parts, header, claims } = decoded;
    if (header.alg !== 'RS256') throw new Error('algorithm');
    if (claims.iss !== expectedIssuer || !claims.exp || claims.exp <= clock()) {
      throw new Error('claims');
    }
    const valid = verify(
      'RSA-SHA256',
      Buffer.from(`${parts[0]}.${parts[1]}`),
      createPublicKey({ key, format: 'jwk' }),
      Buffer.from(parts[2], 'base64url'),
    );
    if (!valid) throw new Error('signature');
    return claims;
  }

  async function verifyOidc(token) {
    const decoded = decodeJwt(token);
    if (decoded.header.alg !== 'RS256') throw new Error('algorithm');
    if (!jwksCache) await fetchJwks();
    let key = jwksCache.find((item) => item.kid === decoded.header.kid);
    if (!key) {
      await fetchJwks(true);
      key = jwksCache.find((item) => item.kid === decoded.header.kid);
    }
    if (!key) throw new Error('unknown key');
    const claims = verifyWithJwk(token, key, keycloakIssuer);
    const audience = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!audience.includes(config.keycloakClientId)) throw new Error('audience');
    if (claims.azp && claims.azp !== config.keycloakClientId) throw new Error('azp');
    return claims;
  }

  function proxyClaims(req) {
    const secretHeader = config.proxySecretHeader || 'x-proxy-secret';
    const supplied = Buffer.from(req.headers[secretHeader] || '');
    if (!proxySecret.length || !req.headers[secretHeader]
      || !constantTimeEqual(supplied, proxySecret)) {
      throw new Error('proxy secret');
    }
    const headers = config.proxyHeaders || {};
    const idName = headers.id || 'x-auth-user-id';
    const userName = headers.user || 'x-auth-user';
    const emailName = headers.email || 'x-auth-email';
    const groupsName = headers.groups || 'x-auth-groups';
    const sub = req.headers[idName];
    if (!sub) throw new Error('proxy identity');
    return {
      sub,
      preferred_username: req.headers[userName],
      email: req.headers[emailName],
      groups: String(req.headers[groupsName] || '').split(',').filter(Boolean),
    };
  }

  // The Keycloak user for someone the gateway in front has already signed in, or null: then Keycloak asks as usual.
  // Only with the proxy secret, and only for the names in config.proxySignIn (gateway user -> Keycloak username).
  async function proxyUser(req, url) {
    const names = config.proxySignIn;
    if (!names || !req || (url.searchParams.get('prompt') || '').split(' ').includes('login')) return null;
    let passed;
    try { passed = proxyClaims(req).preferred_username; } catch { return null; }
    if (typeof passed !== 'string' || !Object.hasOwn(names, passed)) return null;
    const username = String(names[passed]);
    const found = await adminRequest(`/users?username=${encodeURIComponent(username)}&exact=true`);
    if (found.status !== 200) throw new Error('user');
    const user = parseJson(found.body).find?.((u) => u.username === username);
    if (!user || user.enabled === false) return null;
    const groups = await adminRequest(`/users/${encodeURIComponent(user.id)}/groups`);
    if (groups.status !== 200) throw new Error('groups');
    const claims = { sub: user.id, preferred_username: user.username, email: user.email, email_verified: user.emailVerified === true,
      given_name: user.firstName, family_name: user.lastName, name: [user.firstName, user.lastName].filter(Boolean).join(' ') };
    for (const [key, value] of Object.entries(claims)) if (value === undefined || value === '') delete claims[key];
    return hostedUser(claims, parseJson(groups.body).map((group) => group.path || group.name).filter(Boolean));
  }

  async function identity(req) {
    if (trust === 'proxy') {
      const claims = proxyClaims(req);
      return userFromClaims(claims, claims.groups);
    }
    const claims = await verifyBearer(req);
    return userFromClaims(claims, claims.groups || claims['cognito:groups'] || []);
  }

  async function verifyBearer(req) {
    const authorization = req.headers.authorization || '';
    const match = /^Bearer\s+(.+)$/i.exec(authorization);
    if (!match) throw new Error('bearer');
    return verifyOidc(match[1]);
  }

  async function issueTokens(user, clientId, source = {}) {
    const issued = clock();
    const idExpiry = issued + Number(config.idTokenTtl || 3600);
    const refreshExpiry = source.refreshExpiry || issued + Number(config.refreshTtl || 2592000);
    const tokenId = randomUUID();
    const refreshId = randomUUID();
    const family = source.family || refreshId;
    const common = {
      iss: issuer,
      sub: user.sub,
      iat: issued,
      exp: idExpiry,
      jti: tokenId,
      origin_jti: family,
    };
    const idClaims = {
      ...common,
      aud: clientId,
      token_use: 'id',
      auth_time: source.auth_time || issued,
      'cognito:username': user.username,
      ...(user.email ? { email: user.email, email_verified: Boolean(user.email_verified) } : {}),
    };
    if (user.groups?.length) idClaims['cognito:groups'] = user.groups;
    const accessClaims = {
      ...common,
      client_id: clientId,
      username: user.username,
      scope: source.scope || 'openid',
      token_use: 'access',
    };
    if (source.triggerSource) {
      const setting = triggers.PreTokenGeneration;
      const v2 = setting && ['V2_0', 'V3_0'].includes(setting.lambdaVersion || config.lambdaVersion);
      const response = await trigger('PreTokenGeneration', source.triggerSource, user, clientId,
        { userAttributes: attributes(user), groupConfiguration: { groupsToOverride: user.groups || [], iamRolesToOverride: [], preferredRole: null },
          ...(v2 ? { scopes: accessClaims.scope.split(' ') } : {}) });
      const details = v2 ? response.claimsAndScopeOverrideDetails : response.claimsOverrideDetails;
      if (details) {
        overrideClaims(idClaims, v2 ? details.idTokenGeneration : details);
        if (v2) {
          overrideClaims(accessClaims, details.accessTokenGeneration);
          const edit = details.accessTokenGeneration || {};
          let scopes = accessClaims.scope.split(' ').filter((scope) => !(edit.scopesToSuppress || []).includes(scope));
          scopes = [...new Set([...scopes, ...(edit.scopesToAdd || [])])];
          accessClaims.scope = scopes.join(' ');
        }
        overrideGroups(idClaims, accessClaims, details.groupOverrideDetails);
      }
    }
    const idToken = signJwt(privateKey, jwk, idClaims);
    const accessToken = signJwt(privateKey, jwk, accessClaims);
    if (source.refreshToken) decodeRefresh(source.refreshToken);
    if (source.noRefresh) return { id_token: idToken, access_token: accessToken,
      expires_in: idExpiry - issued, token_type: 'Bearer' };
    const payload = b64(text({ v: 1, rid: refreshId, exp: refreshExpiry, clientId, user }));
    const mac = createHmac('sha256', refreshSecret).update(payload).digest('base64url');
    const now = Date.now();
    const removable = [];
    let familySize = 0;
    if (rotation && source.rotatedId) {
      for (const [id, session] of refreshStore) {
        if ((session.family || id) !== family) continue;
        if (session.exp <= clock() || (session.rotatedAt !== undefined && now >= session.rotatedAt + grace * 1000)) removable.push([id, session]);
        else familySize++;
      }
      // A zero-grace rotation can replace the submitted session immediately.
      if (grace === 0) { removable.push([source.rotatedId, refreshStore.get(source.rotatedId)]); familySize--; }
      if (familySize >= MAX_REFRESH_FAMILY_SESSIONS) throw new Error('refresh');
    }
    const old = source.rotatedId && refreshStore.get(source.rotatedId);
    const oldRotatedAt = old?.rotatedAt;
    try {
      refreshStore.set(refreshId, { ...user, clientId, exp: refreshExpiry, family });
      if (old) old.rotatedAt ??= now;
      for (const [id] of removable) refreshStore.delete(id);
      saveState();
    } catch (error) {
      refreshStore.delete(refreshId);
      for (const [id, session] of removable) refreshStore.set(id, session);
      if (old) { if (oldRotatedAt === undefined) delete old.rotatedAt; else old.rotatedAt = oldRotatedAt; }
      throw error;
    }
    return {
      id_token: idToken,
      access_token: accessToken,
      refresh_token: `${payload}.${mac}`,
      expires_in: idExpiry - issued,
      token_type: 'Bearer',
    };
  }

  function decodeRefresh(token) {
    const parts = String(token || '').split('.');
    if (parts.length !== 2) throw new Error('refresh');
    const expected = createHmac('sha256', refreshSecret).update(parts[0]).digest();
    const actual = Buffer.from(parts[1], 'base64url');
    if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
      throw new Error('refresh');
    }
    const payload = parseJson(Buffer.from(parts[0], 'base64url'));
    if (!payload.exp || payload.exp <= clock()) throw new Error('refresh');
    const stored = refreshStore.get(payload.rid);
    if (!stored || revoked.has(payload.rid) || revoked.has(stored.family || payload.rid)) throw new Error('refresh');
    if (rotation && stored.rotatedAt !== undefined && Date.now() >= stored.rotatedAt + grace * 1000) throw new Error('refresh');
    return { payload, stored };
  }

  async function getAdminToken() {
    const body = new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: config.keycloakAdminClientId,
      client_secret: config.keycloakAdminClientSecret,
    }).toString();
    const response = await keycloak('/protocol/openid-connect/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body,
    });
    if (response.status >= 300) throw new Error('admin authentication failed');
    return parseJson(response.body).access_token;
  }

  async function adminRequest(path, options = {}) {
    const token = await getAdminToken();
    const realm = config.keycloakRealm || keycloakIssuer.split('/').pop();
    // The admin REST API lives at the server root (/admin/realms/<realm>), not under the realm issuer.
    const server = keycloakIssuer.replace(/\/realms\/[^/]+$/, '');
    return request(`${server}/admin/realms/${encodeURIComponent(realm)}${path}`, {
      ...options,
      headers: { ...(options.headers || {}), authorization: `Bearer ${token}` },
    });
  }

  async function refreshTokens(token, clientId) {
    const { stored, payload } = decodeRefresh(token);
    if (!clientId || stored.clientId !== clientId) throw new Error('refresh');
    const { clientId: storedClientId, exp, family, rotatedAt, ...user } = stored;
    if (config.keycloakAdminClientId) {
      const userResponse = await adminRequest(`/users/${encodeURIComponent(stored.sub)}`);
      const keycloakUser = parseJson(userResponse.body);
      if (userResponse.status !== 200 || keycloakUser.enabled === false) {
        throw new Error('refresh');
      }
      const groupResponse = await adminRequest(
        `/users/${encodeURIComponent(stored.sub)}/groups`,
      );
      user.groups = parseJson(groupResponse.body)
        .map((group) => group.path || group.name)
        .filter(Boolean)
        .map((group) => group.replace(/^\//, ''));
    }
    return issueTokens(user, clientId, { triggerSource: 'TokenGeneration_RefreshTokens', refreshToken: token, noRefresh: !rotation,
      family: stored.family || payload.rid,
      ...(rotation ? { refreshExpiry: stored.exp, rotatedId: payload.rid } : {}) });
  }

  async function lockedRefresh(token, clientId) {
    const previous = refreshLock;
    let unlock;
    refreshLock = new Promise((resolve) => { unlock = resolve; });
    await previous;
    try { return await refreshTokens(token, clientId); } finally { unlock(); }
  }

  async function readBody(req) {
    const chunks = [];
    let size = 0;
    for await (const chunk of req) {
      size += chunk.length;
      if (size > MAX_BODY) throw Object.assign(new Error('body too large'), { status: 413 });
      chunks.push(chunk);
    }
    return Buffer.concat(chunks);
  }

  async function hostedToken(form, res) {
    const grant = form.get('grant_type');
    if (grant === 'refresh_token') {
      try {
        send(res, 200, await lockedRefresh(form.get('refresh_token'), form.get('client_id')));
      } catch (error) {
        if (error.code === 'lambda') sendError(res, 'UserLambdaValidationException', error.message);
        else sendError(res, 'NotAuthorizedException', 'Invalid refresh token');
      }
      return;
    }
    if (grant !== 'authorization_code') {
      sendError(res, 'invalid_grant', 'Unsupported grant');
      return;
    }
    const code = form.get('code');
    const item = codeStore.get(code);
    if (!item || item.exp <= Date.now() || item.clientId !== form.get('client_id')) {
      sendError(res, 'invalid_grant', 'Invalid code');
      return;
    }
    codeStore.delete(code);
    if (item.challenge) {
      const verifier = form.get('code_verifier') || '';
      const challenge = b64(createHash('sha256').update(verifier).digest());
      if (challenge !== item.challenge) {
        sendError(res, 'invalid_grant', 'Invalid code verifier');
        return;
      }
    }
    try { send(res, 200, await issueTokens(item.user, item.clientId, { ...item, triggerSource: 'TokenGeneration_HostedAuth' })); }
    catch (error) { if (error.code === 'lambda') sendError(res, 'UserLambdaValidationException', error.message); else throw error; }
  }

  function cognitoTokens(tokens) {
    return {
      IdToken: tokens.id_token,
      AccessToken: tokens.access_token,
      RefreshToken: tokens.refresh_token,
      ExpiresIn: tokens.expires_in,
      TokenType: tokens.token_type,
    };
  }

  function jsonContentType(req) {
    return (req.headers['content-type'] || '').split(';')[0].toLowerCase();
  }

  function requireSignature(req, body) {
    const result = verifySigV4(req, body, config.awsCredentials || [], region);
    if (!result.ok) throw Object.assign(new Error('unsigned'), { code: 'unsigned' });
  }

  async function adminGetUser(data, res) {
    // Keycloak's /users/{id} takes the user's id; a Cognito Username is the Keycloak username, so look it up by name.
    const name = encodeURIComponent(String(data.Username || ''));
    const response = await adminRequest(`/users?username=${name}&exact=true`);
    if (response.status !== 200) throw new Error('user');
    const found = parseJson(response.body);
    const user = Array.isArray(found) ? found.find((u) => u.username === data.Username) : null;
    if (!user) throw Object.assign(new Error('no such user'), { code: 'not-found' });
    const attributes = [['sub', user.id], ['email', user.email]]
      .filter(([, value]) => value !== undefined && value !== null)
      .map(([Name, Value]) => ({ Name, Value: String(Value) }));
    send(res, 200, {
      Username: user.username,
      UserStatus: user.enabled === false ? 'DISABLED' : 'CONFIRMED',
      Enabled: user.enabled !== false,
      UserAttributes: userAttributes(user),
    });
  }

  async function adminCreateUser(data, res) {
    const attributes = Object.fromEntries(
      (data.UserAttributes || []).map((attribute) => [attribute.Name, attribute.Value]),
    );
    const response = await adminRequest('/users', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: text({
        username: data.Username,
        enabled: true,
        email: attributes.email,
        emailVerified: attributes.email_verified === 'true',
      }),
    });
    if (response.status >= 300) throw new Error('user');
    const user = parseJson(response.body);
    send(res, 200, {
      User: {
        Username: user.username || data.Username,
        UserStatus: 'CONFIRMED',
        Enabled: true,
        Attributes: data.UserAttributes || [],
      },
    });
  }

  // Off unless config.allowAdminDeleteUser: users belong to Keycloak, and only a development realm should let an
  // app's tooling (a "delete all dev data" hook, for example) remove them through the Cognito API.
  async function adminDeleteUser(data, res) {
    if (!config.allowAdminDeleteUser) throw Object.assign(new Error('delete is off'), { code: 'delete-off' });
    const username = String(data.Username || '');
    const lookup = await adminRequest(`/users?username=${encodeURIComponent(username)}&exact=true`);
    if (lookup.status !== 200) throw new Error('user');
    const list = parseJson(lookup.body);
    const user = Array.isArray(list) ? list.find((u) => u.username === username) : null;
    if (!user) throw Object.assign(new Error('no such user'), { code: 'not-found' });
    const response = await adminRequest(`/users/${encodeURIComponent(user.id)}`, { method: 'DELETE' });
    if (response.status === 404) throw Object.assign(new Error('no such user'), { code: 'not-found' });
    if (response.status >= 300) throw new Error('user');
    // The deleted user's sessions end with the account.
    for (const [rid, session] of refreshStore) if (session.sub === user.id) revoked.set(rid, session.exp);
    saveState();
    send(res, 200, {});
  }

  async function adminUpdateUserAttributes(data, res) {
    const username = String(data.Username || '');
    const lookup = await adminRequest(`/users?username=${encodeURIComponent(username)}&exact=true`);
    if (lookup.status !== 200) throw new Error('user');
    const found = parseJson(lookup.body).find((user) => user.username === username);
    if (!found) throw Object.assign(new Error('no such user'), { code: 'not-found' });
    const incoming = Object.fromEntries((data.UserAttributes || []).map((item) => [item.Name, item.Value]));
    if (Object.hasOwn(incoming, 'sub')) {
      throw Object.assign(new Error('sub is immutable'), { code: 'invalid-parameter' });
    }
    const update = { ...found };
    const attrs = { ...(found.attributes || {}) };
    for (const [name, value] of Object.entries(incoming)) {
      if (name === 'email') update.email = value;
      else if (name === 'given_name') update.firstName = value;
      else if (name === 'family_name') update.lastName = value;
      else if (name === 'name' || name === 'preferred_username' || name === 'phone_number') attrs[name] = [value];
      else if (name.startsWith('custom:')) attrs[name.slice(7)] = [value];
      else if (name === 'email_verified') update.emailVerified = value === true || value === 'true';
      else throw Object.assign(new Error('unsupported attribute'), { code: 'invalid-parameter' });
    }
    if (Object.hasOwn(incoming, 'email') && !Object.hasOwn(incoming, 'email_verified')) {
      update.emailVerified = false;
    }
    update.attributes = attrs;
    const response = await adminRequest(`/users/${encodeURIComponent(found.id)}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: text(update),
    });
    if (response.status >= 300) throw new Error('user');
    send(res, 200, {});
  }

  async function adminLinkProvider(data, res) {
    const provider = data.SourceUser?.ProviderName;
    // Own keys only: a provider name such as "constructor" must not find Object.prototype members.
    const alias = typeof provider === 'string' && Object.hasOwn(idpHints, provider) ? idpHints[provider] : undefined;
    if (!alias) throw Object.assign(new Error('provider'), { code: 'invalid-parameter' });
    const destination = data.DestinationUser?.ProviderAttributeValue;
    const lookup = await adminRequest(`/users?username=${encodeURIComponent(destination)}&exact=true`);
    if (lookup.status !== 200) throw new Error('user');
    const found = parseJson(lookup.body).find((user) => user.username === destination);
    if (!found) throw Object.assign(new Error('no such user'), { code: 'not-found' });
    const response = await adminRequest(`/users/${encodeURIComponent(found.id)}/federated-identity/${encodeURIComponent(alias)}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: text({
        identityProvider: alias,
        userId: data.SourceUser?.ProviderAttributeValue,
        userName: destination,
      }),
    });
    if (response.status >= 300) throw new Error('link');
    send(res, 200, {});
  }

  async function listUsers(data, res) {
    const filter = parseAttributeFilter(data.Filter);
    const limit = Math.min(Math.max(Number(data.Limit || 60), 1), 60);
    const page = data.PaginationToken ? decodePaginationToken(data.PaginationToken) : { first: 0, max: limit };
    const first = page.first;
    const max = page.max;
    const params = new URLSearchParams({ first: String(first), max: String(max + 1) });
    if (filter && ['username', 'email'].includes(filter.attribute)) {
      params.set(filter.attribute, filter.value);
      if (filter.operator === '=') params.set('exact', 'true');
    }
    const response = await adminRequest(`/users?${params}`);
    if (response.status !== 200) throw new Error('users');
    const found = parseJson(response.body).filter((user) => {
      if (!filter) return true;
      // Keycloak's username/email search matches anywhere in the value; exact matches are already exact, but a
      // Cognito prefix filter (^=) must be checked again here.
      if (['username', 'email'].includes(filter.attribute) && filter.operator === '=') return true;
      const value = filter.attribute === 'username' ? user.username : filter.attribute === 'email' ? user.email
        : filter.attribute === 'sub' ? user.id : filter.attribute === 'cognito:user_status'
        ? (user.enabled === false ? 'DISABLED' : 'CONFIRMED')
        : filter.attribute === 'name' ? user.attributes?.name?.[0]
          : filter.attribute === 'given_name' ? user.firstName
            : filter.attribute === 'family_name' ? user.lastName
              : filter.attribute === 'preferred_username' ? user.attributes?.preferred_username?.[0]
                : user.attributes?.[filter.attribute]?.[0];
      return filter.operator === '=' ? value === filter.value : String(value || '').startsWith(filter.value);
    });
    const more = found.length > limit;
    const users = found.slice(0, limit).map(cognitoUser);
    send(res, 200, {
      Users: users,
      ...(more ? { PaginationToken: paginationToken(first + limit, limit) } : {}),
    });
  }

  async function jsonOperation(req, res, body) {
    const target = req.headers['x-amz-target'] || '';
    const operation = target.split('.').pop();
    const data = parseJson(body);
    const adminOperations = new Set([
      'AdminGetUser', 'AdminCreateUser', 'AdminUpdateUserAttributes',
      'AdminLinkProviderForUser', 'ListUsers', 'ListIdentityProviders', 'AdminDeleteUser',
    ]);
    try {
      if (adminOperations.has(operation)) requireSignature(req, body);
      if (operation === 'InitiateAuth' || operation === 'GetTokensFromRefreshToken') {
        if (operation === 'InitiateAuth'
          && !['REFRESH_TOKEN_AUTH', 'REFRESH_TOKEN'].includes(data.AuthFlow)) {
          sendError(res, 'NotAuthorizedException', passwordMessage(config));
          return;
        }
        if (rotation && operation === 'InitiateAuth') {
          sendError(res, 'InvalidParameterException', 'REFRESH_TOKEN_AUTH is unavailable when refresh token rotation is enabled');
          return;
        }
        const refresh = operation === 'InitiateAuth'
          ? data.AuthParameters?.REFRESH_TOKEN
          : data.RefreshToken;
        const result = await lockedRefresh(refresh, data.ClientId || data.ClientMetadata?.client_id);
        send(res, 200, { AuthenticationResult: cognitoTokens(result) });
        return;
      }
      if (operation === 'RevokeToken') {
        const decoded = decodeRefresh(data.Token);
        if (data.ClientId && decoded.stored.clientId !== data.ClientId) throw new Error('refresh');
        revoked.set(decoded.stored.family || decoded.payload.rid, decoded.payload.exp);
        saveState();
        send(res, 200, {});
        return;
      }
      if (operation === 'GlobalSignOut') {
        const claims = verifyWithJwk(data.AccessToken, jwk, issuer);
        for (const [rid, user] of refreshStore) {
          if (user.sub === claims.sub) revoked.set(rid, user.exp);
        }
        saveState();
        send(res, 200, {});
        return;
      }
      if (operation === 'GetUser') {
        const claims = verifyWithJwk(data.AccessToken, jwk, issuer);
        const user = userFromClaims(claims, claims['cognito:groups'] || []);
        send(res, 200, {
          Username: user.username,
          UserAttributes: [
            { Name: 'sub', Value: user.sub },
            { Name: 'email', Value: user.email },
          ],
        });
        return;
      }
      if (operation === 'AdminGetUser') {
        await adminGetUser(data, res);
        return;
      }
      if (operation === 'AdminCreateUser') {
        await adminCreateUser(data, res);
        return;
      }
      if (operation === 'ListUsers') {
        await listUsers(data, res);
        return;
      }
      if (operation === 'AdminUpdateUserAttributes') {
        await adminUpdateUserAttributes(data, res);
        return;
      }
      if (operation === 'AdminDeleteUser') {
        await adminDeleteUser(data, res);
        return;
      }
      if (operation === 'AdminLinkProviderForUser') {
        await adminLinkProvider(data, res);
        return;
      }
      if (operation === 'ListIdentityProviders') {
        send(res, 200, {
          Providers: Object.keys(idpHints).map((ProviderName) => ({
            ProviderName,
            ProviderType: 'OIDC',
            LastModifiedDate: new Date(0).toISOString(),
            CreationDate: new Date(0).toISOString(),
          })),
        });
        return;
      }
      if (PASSWORD_OPERATIONS.has(operation)
        || (operation === 'InitiateAuth'
          && !['REFRESH_TOKEN_AUTH', 'REFRESH_TOKEN'].includes(data.AuthFlow))) {
        sendError(res, 'NotAuthorizedException', passwordMessage(config));
        return;
      }
      sendError(res, 'UnsupportedOperationException', `Unsupported operation: ${operation}`);
    } catch (error) {
      if (error.code === 'lambda') {
        sendError(res, 'UserLambdaValidationException', error.message);
        return;
      }
      if (error.code === 'not-found') {
        sendError(res, 'UserNotFoundException', 'User does not exist.');
        return;
      }
      if (error.code === 'delete-off') {
        sendError(res, 'NotAuthorizedException',
          'Users are managed in Keycloak. AdminDeleteUser is off (KCG_ALLOW_ADMIN_DELETE_USER=1 turns it on, for a development realm).');
        return;
      }
      if (error.code === 'unsigned') {
        sendError(res, 'MissingAuthenticationTokenException', 'Request must be signed');
      } else if (error.code === 'invalid-filter' || error.code === 'invalid-parameter') {
        sendError(res, 'InvalidParameterException', error.message === 'sub is immutable'
          ? 'The sub attribute cannot be changed.' : 'Invalid parameter');
      } else if (error.message === 'refresh') {
        sendError(res, 'NotAuthorizedException', 'Invalid refresh token');
      } else {
        logger.error('Keycloak request failed');
        sendError(res, 'InternalErrorException', 'Keycloak request failed');
      }
    }
  }

  async function exchange(req, res, url) {
    try {
      const user = await identity(req);
      const clientId = url.searchParams.get('client_id') || req.headers['x-client-id'] || [...clients][0];
      send(res, 200, await issueTokens(user, clientId));
    } catch {
      logger.error('Keycloak request failed');
      sendError(res, 'UnauthorizedException', 'Invalid token', 401);
    }
  }

  async function authorize(url, res, req) {
    const clientId = url.searchParams.get('client_id');
    const redirectUri = url.searchParams.get('redirect_uri');
    if (!clients.has(clientId) || !redirects.has(redirectUri)) {
      sendError(res, 'invalid_request', 'Invalid client or redirect URI');
      return;
    }
    const identifier = url.searchParams.get('idp_identifier');
    const discovery = config.idpIdentifiers || {};
    const requestedProvider = url.searchParams.get('identity_provider') || (identifier && Object.hasOwn(discovery, identifier) ? discovery[identifier] : null);
    if (identifier && !requestedProvider) {
      const target = new URL(redirectUri);
      target.searchParams.set('error', 'invalid_request');
      target.searchParams.set('error_description', 'Unknown identity provider');
      if (url.searchParams.has('state')) target.searchParams.set('state', url.searchParams.get('state'));
      res.writeHead(302, { location: target.toString() }); res.end(); return;
    }
    const provider = requestedProvider || fridgeProvider;
    const hintedAlias = provider === fridgeProvider || !Object.hasOwn(idpHints, provider) ? undefined : idpHints[provider];
    if (requestedProvider && provider !== fridgeProvider && !hintedAlias) {
      const target = new URL(redirectUri);
      target.searchParams.set('error', 'invalid_request');
      target.searchParams.set('error_description', 'Unknown identity provider');
      if (url.searchParams.has('state')) target.searchParams.set('state', url.searchParams.get('state'));
      res.writeHead(302, { location: target.toString() });
      res.end();
      return;
    }
    if (provider === fridgeProvider) {
      const user = await proxyUser(req, url);
      if (user) {
        await finishSignIn({ clientId, redirectUri, appState: url.searchParams.get('state'), challenge: url.searchParams.get('code_challenge'), brokered: false },
          user, clock(), res);
        return;
      }
    }
    const state = randomUUID();
    const callback = `${hostedUi}/oauth2/callback`;
    const target = new URL(`${keycloakIssuer}/protocol/openid-connect/auth`);
    target.searchParams.set('client_id', config.keycloakClientId);
    target.searchParams.set('redirect_uri', callback);
    target.searchParams.set('response_type', 'code');
    target.searchParams.set('scope', url.searchParams.get('scope') || 'openid');
    target.searchParams.set('state', state);
    if (hintedAlias) target.searchParams.set('kc_idp_hint', hintedAlias);
    // The app's PKCE challenge stays here (checked when the app redeems its code); Keyclognito runs its own S256
    // PKCE with Keycloak, so Keycloak never sees a challenge whose verifier it would not get.
    const challenge = url.searchParams.get('code_challenge');
    const keycloakVerifier = b64(randomBytes(32));
    target.searchParams.set('code_challenge', b64(createHash('sha256').update(keycloakVerifier).digest()));
    target.searchParams.set('code_challenge_method', 'S256');
    codeStore.set(`state:${state}`, {
      clientId,
      redirectUri,
      appState: url.searchParams.get('state'),
      challenge,
      keycloakVerifier,
      brokered: Boolean(hintedAlias),
      provider,
      exp: Date.now() + 60000,
    });
    res.writeHead(302, { location: target.toString() });
    res.end();
  }

  async function callback(url, res) {
    const state = url.searchParams.get('state');
    const pending = codeStore.get(`state:${state}`);
    if (!pending || pending.exp <= Date.now()) {
      sendError(res, 'invalid_request', 'Invalid state');
      return;
    }
    codeStore.delete(`state:${state}`);
    const response = await keycloak('/protocol/openid-connect/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: url.searchParams.get('code'),
        client_id: config.keycloakClientId,
        client_secret: config.keycloakClientSecret,
        redirect_uri: `${hostedUi}/oauth2/callback`,
        code_verifier: pending.keycloakVerifier,
      }).toString(),
    });
    if (response.status >= 300) {
      sendError(res, 'invalid_grant', 'Code exchange failed');
      return;
    }
    const tokenResponse = parseJson(response.body);
    const claims = await verifyOidc(tokenResponse.id_token);
    pending.inbound = { tokenResponse, idToken: claims, userInfo: {} };
    await finishSignIn(pending, hostedUser(claims, claims.groups || claims['cognito:groups'] || []), claims.auth_time || clock(), res);
  }

  function hostedUser(claims, groups) {
    const user = userFromClaims(claims, groups);
    user.attributes = Object.fromEntries(Object.entries(claims).filter(([key, value]) =>
      !['iss', 'aud', 'exp', 'iat', 'auth_time', 'groups', 'cognito:groups', 'azp'].includes(key)
      && ['string', 'boolean', 'number'].includes(typeof value)).map(([key, value]) => [key, String(value)]));
    return user;
  }

  // Someone is signed in: the triggers, then the app's code.
  async function finishSignIn(pending, user, authTime, res) {
    const previous = callbackLock;
    let unlock;
    callbackLock = new Promise((resolve) => { unlock = resolve; });
    await previous;
    try {
      if (pending.brokered && triggers.InboundFederation) {
        const mapped = await trigger('InboundFederation', 'InboundFederation_ExternalProvider', user, pending.clientId,
          { providerName: pending.provider, providerType: 'OIDC', attributes: pending.inbound }, { userAttributesToMap: {} });
        const values = mapped.userAttributesToMap;
        if (values && typeof values === 'object' && !Array.isArray(values) && Object.keys(values).length) {
          user.attributes = Object.fromEntries(Object.entries(values).filter(([k, v]) => !RESERVED_CLAIMS.has(k) && typeof v === 'string'));
          user.email = user.attributes.email || '';
          user.email_verified = user.attributes.email_verified === 'true';
        }
      }
      const first = pending.brokered && !confirmed.has(user.sub);
      if (user.email && verifiedEmails.get(user.sub) === user.email) user.email_verified = true;
      if (first) {
        const response = await trigger('PreSignUp', 'PreSignUp_ExternalProvider', user, pending.clientId,
          { userAttributes: attributes(user), validationData: null, clientMetadata: null },
          { autoConfirmUser: false, autoVerifyEmail: false, autoVerifyPhone: false });
        if (response.autoVerifyEmail && user.email) { user.email_verified = true; verifiedEmails.set(user.sub, user.email); }
      }
      if (first) {
        await trigger('PostConfirmation', 'PostConfirmation_ConfirmSignUp', user, pending.clientId,
          { userAttributes: attributes(user) }, {});
        confirmed.add(user.sub);
        saveState();
      } else {
        await trigger('PreAuthentication', 'PreAuthentication_Authentication', user, pending.clientId,
          { userAttributes: attributes(user), validationData: null, userNotFound: false }, {});
        await trigger('PostAuthentication', 'PostAuthentication_Authentication', user, pending.clientId,
          { userAttributes: attributes(user), newDeviceUsed: false }, {});
      }
    } catch (error) {
      if (error.code !== 'lambda') throw error;
      const target = new URL(pending.redirectUri);
      target.searchParams.set('error', 'invalid_request');
      target.searchParams.set('error_description', error.message);
      if (pending.appState) target.searchParams.set('state', pending.appState);
      res.writeHead(302, { location: target.toString() }); res.end(); return;
    } finally { unlock(); }
    const code = randomUUID();
    codeStore.set(code, {
      ...pending,
      user,
      auth_time: authTime,
      scope: 'openid',
      exp: Date.now() + 60000,
    });
    const target = new URL(pending.redirectUri);
    target.searchParams.set('code', code);
    if (pending.appState) target.searchParams.set('state', pending.appState);
    res.writeHead(302, { location: target.toString() });
    res.end();
  }

  async function userInfo(req, res) {
    try {
      const authorization = req.headers.authorization || '';
      const token = authorization.replace(/^Bearer\s+/i, '');
      const claims = verifyWithJwk(token, jwk, issuer);
      send(res, 200, {
        sub: claims.sub,
        username: claims.username,
        email: claims.email,
        email_verified: claims.email_verified,
        ...(claims['cognito:groups']
          ? { 'cognito:groups': claims['cognito:groups'] }
          : {}),
      });
    } catch {
      sendError(res, 'UnauthorizedException', 'Invalid token', 401);
    }
  }

  async function handler(req, res) {
    try {
      const url = new URL(req.url || '/', issuer);
      let path = url.pathname;
      for (const base of basePaths) {
        if (path === base || path.startsWith(`${base}/`)) { path = path.slice(base.length) || '/'; break; }
      }
      if (req.method === 'GET' && path === '/.well-known/jwks.json') {
        send(res, 200, { keys: [jwk] });
        return;
      }
      if (req.method === 'GET' && path === '/.well-known/openid-configuration') {
        send(res, 200, {
          issuer,
          authorization_endpoint: `${hostedUi}/oauth2/authorize`,
          token_endpoint: `${hostedUi}/oauth2/token`,
          userinfo_endpoint: `${hostedUi}/oauth2/userInfo`,
          jwks_uri: `${issuer}/.well-known/jwks.json`,
        });
        return;
      }
      if (req.method === 'POST' && path === '/exchange') {
        await exchange(req, res, url);
        return;
      }
      if (req.method === 'GET' && path === '/oauth2/authorize') {
        await authorize(url, res, req);
        return;
      }
      if (req.method === 'GET' && path === '/oauth2/callback') {
        await callback(url, res);
        return;
      }
      if (req.method === 'POST' && path === '/oauth2/token') {
        await hostedToken(formBody(await readBody(req)), res);
        return;
      }
      if (req.method === 'GET' && path === '/oauth2/userInfo') {
        await userInfo(req, res);
        return;
      }
      if (req.method === 'POST' && path === '/') {
        const body = await readBody(req);
        if (jsonContentType(req) !== 'application/x-amz-json-1.1') {
          sendError(res, 'InvalidParameterException', 'Unsupported content type');
          return;
        }
        await jsonOperation(req, res, body);
        return;
      }
      if (path === '/logout') {
        res.writeHead(302, { location: url.searchParams.get('logout_uri') || hostedUi });
        res.end();
        return;
      }
      sendError(res, 'NotFoundException', 'Not found', 404);
    } catch (error) {
      if (error.status === 413) {
        sendError(res, 'RequestEntityTooLarge', 'Request body too large', 413);
      } else {
        logger.error('Internal server error');
        sendError(res, 'InternalErrorException', 'Internal server error');
      }
    }
  }

  function close() {
    if (stateLock && !closed) { closed = true; stateLock.close(); }
    const current = clock();
    for (const [id, expiry] of revoked) {
      if (expiry <= current) revoked.delete(id);
    }
  }

  let closed = false;
  return { handler, close };
  } catch (error) {
    stateLock?.close();
    throw error;
  }
}
