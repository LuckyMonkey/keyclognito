import { createRequire } from 'node:module';
import http from 'node:http';
import { createKeyclognito } from '../src/keyclognito.mjs';
import {
  closeKeycloak,
  request,
  setup,
  startKeycloak,
} from './helpers.mjs';

if (!process.env.KCG_SDK_DIR) {
  console.log('sdk-interop skipped: KCG_SDK_DIR is not set');
  process.exit(0);
}

const require = createRequire(`${process.env.KCG_SDK_DIR}/package.json`);
const {
  AdminCreateUserCommand,
  AdminGetUserCommand,
  ListUsersCommand,
  CognitoIdentityProviderClient,
  GetUserCommand,
  InitiateAuthCommand,
  RevokeTokenCommand,
} = require('@aws-sdk/client-cognito-identity-provider');

await startKeycloak();
const app = createKeyclognito(setup({
  keycloakAdminClientId: 'admin',
  keycloakAdminClientSecret: 'admin-secret',
  trust: 'proxy',
  proxySecret: Buffer.from('proxy'),
}));
const server = http.createServer((req, res) => app.handler(req, res));
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const endpoint = `http://127.0.0.1:${server.address().port}`;
const client = new CognitoIdentityProviderClient({
  region: 'us-east-1',
  endpoint,
  credentials: { accessKeyId: 'AKID', secretAccessKey: 'aws-secret' },
});

const exchanged = await request(app, 'POST', '/exchange', '', {
  'x-proxy-secret': 'proxy',
  'x-auth-user-id': 'u1',
  'x-auth-user': 'ada',
});
const tokens = JSON.parse(exchanged.body);
const input = { UserPoolId: 'local_pool' };

await client.send(new AdminGetUserCommand({ ...input, Username: 'ada' }));
await client.send(new AdminCreateUserCommand({
  ...input,
  Username: 'new',
  UserAttributes: [{ Name: 'email', Value: 'new@example.test' }],
}));
await client.send(new ListUsersCommand(input));
await client.send(new InitiateAuthCommand({
  ...input,
  ClientId: 'app',
  AuthFlow: 'REFRESH_TOKEN_AUTH',
  AuthParameters: { REFRESH_TOKEN: tokens.refresh_token },
}));
await client.send(new GetUserCommand({ AccessToken: tokens.access_token }));
await client.send(new RevokeTokenCommand({ ClientId: 'app', Token: tokens.refresh_token }));

const wrongClient = new CognitoIdentityProviderClient({
  region: 'us-east-1',
  endpoint,
  credentials: { accessKeyId: 'AKID', secretAccessKey: 'wrong-secret' },
});
let refused = false;
try {
  await wrongClient.send(new ListUsersCommand(input));
} catch {
  refused = true;
}
if (!refused) throw new Error('wrong-secret client was accepted');

console.log('sdk-interop passed: six SDK calls and wrong-secret refusal');
await new Promise((resolve) => server.close(resolve));
app.close();
await closeKeycloak();
