import fs from 'node:fs';
import http from 'node:http';
import { createKeyclognito } from './keyclognito.mjs';

function required(name) {
  const value = process.env[name];
  if (!value) {
    console.error(`missing required setting ${name}`);
    process.exit(2);
  }
  return value;
}

function requiredFile(name) {
  return fs.readFileSync(required(name));
}

function optionalFile(name) {
  return process.env[name] ? fs.readFileSync(process.env[name]) : undefined;
}

function listSetting(name) {
  return required(name).split(',').map((value) => value.trim()).filter(Boolean);
}

function proxyHeaders() {
  if (!process.env.KCG_PROXY_HEADERS) return undefined;
  const names = process.env.KCG_PROXY_HEADERS.split(',').map((value) => value.trim());
  return Object.fromEntries(['id', 'user', 'email', 'groups'].map((key, index) => [key, names[index]]));
}

function awsCredentials() {
  if (!process.env.KCG_AWS_CREDENTIALS_FILE) return [];
  return fs.readFileSync(process.env.KCG_AWS_CREDENTIALS_FILE, 'utf8')
    .split(/\r?\n/)
    .filter(Boolean)
    .map((line) => {
      const [accessKeyId, secretAccessKey] = line.split(':');
      return { accessKeyId, secretAccessKey };
    });
}

function jsonSetting(name, fallback) {
  if (!process.env[name]) return fallback;
  try {
    const value = JSON.parse(process.env[name]);
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('object');
    return value;
  } catch {
    console.error(`invalid JSON setting ${name}`);
    process.exit(2);
  }
}

const trust = process.env.KCG_TRUST || 'oidc';
const config = {
  issuer: required('KCG_ISSUER'),
  hostedUiUrl: process.env.KCG_HOSTED_UI_URL || undefined,
  userPoolId: required('KCG_USER_POOL_ID'),
  clientIds: listSetting('KCG_CLIENT_IDS'),
  redirectUris: listSetting('KCG_REDIRECT_URIS'),
  signingKey: requiredFile('KCG_SIGNING_KEY_FILE'),
  refreshSecret: requiredFile('KCG_REFRESH_SECRET_FILE'),
  trust,
  region: process.env.KCG_REGION || 'us-east-1',
  idTokenTtl: process.env.KCG_ID_TOKEN_TTL || 3600,
  refreshTokenRotation: process.env.KCG_REFRESH_ROTATION === '1',
  refreshTokenGraceSeconds: Number(process.env.KCG_REFRESH_GRACE_SECONDS || 0),
  refreshTtl: process.env.KCG_REFRESH_TTL || 2592000,
  keycloakIssuer: required('KCG_KEYCLOAK_ISSUER'),
  keycloakClientId: required('KCG_KEYCLOAK_CLIENT_ID'),
  keycloakClientSecret: requiredFile('KCG_KEYCLOAK_CLIENT_SECRET_FILE').toString().trim(),
  keycloakAdminClientId: process.env.KCG_KEYCLOAK_ADMIN_CLIENT_ID,
  keycloakAdminClientSecret: optionalFile('KCG_KEYCLOAK_ADMIN_SECRET_FILE')?.toString().trim(),
  proxySecret: trust === 'proxy' || process.env.KCG_PROXY_SIGN_IN ? Buffer.from(requiredFile('KCG_PROXY_SECRET_FILE').toString().trim()) : undefined,
  proxySignIn: process.env.KCG_PROXY_SIGN_IN ? jsonSetting('KCG_PROXY_SIGN_IN', {}) : undefined,
  proxyHeaders: proxyHeaders(),
  awsCredentials: awsCredentials(),
  fridgeProvider: process.env.KCG_FRIDGE_PROVIDER || 'Fridge',
  idpHints: jsonSetting('KCG_IDP_HINTS', {}),
  idpIdentifiers: jsonSetting('KCG_IDP_IDENTIFIERS', {}),
  triggers: Object.fromEntries(Object.entries(process.env).filter(([key]) => key.startsWith('KCG_TRIGGER_') && !['KCG_TRIGGER_TIMEOUT_MS', 'KCG_TRIGGER_LAMBDA_VERSION', 'KCG_TRIGGER_STRICT'].includes(key)).map(([key, value]) => [key.slice(12), value])),
  strictTriggers: process.env.KCG_TRIGGER_STRICT === '1',
  triggerTimeoutMs: Number(process.env.KCG_TRIGGER_TIMEOUT_MS || 5000),
  lambdaVersion: process.env.KCG_TRIGGER_LAMBDA_VERSION,
  stateFile: process.env.KCG_STATE_FILE,
  allowAdminDeleteUser: process.env.KCG_ALLOW_ADMIN_DELETE_USER === '1',
  passwordMessage: process.env.KCG_PASSWORD_MESSAGE
    || 'This app signs in with Fridge. Use Continue with Fridge.',
};

const app = createKeyclognito(config);
const server = http.createServer((req, res) => app.handler(req, res));
const port = Number(process.env.KCG_PORT || 9229);

server.listen(port, '0.0.0.0', () => console.error(`keyclognito listening on ${port}`));
function shutdown() {
  app.close();
  server.close();
}
process.once('SIGTERM', shutdown);
process.once('SIGINT', shutdown);
