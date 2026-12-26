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
  AdminUpdateUserAttributesCommand,
  AdminLinkProviderForUserCommand,
  SignUpCommand,
  ConfirmSignUpCommand,
  ResendConfirmationCodeCommand,
  ForgotPasswordCommand,
  ConfirmForgotPasswordCommand,
  RespondToAuthChallengeCommand,
  AssociateSoftwareTokenCommand,
  VerifySoftwareTokenCommand,
  SetUserMFAPreferenceCommand,
  AdminSetUserPasswordCommand,
  ChangePasswordCommand,
} = require('@aws-sdk/client-cognito-identity-provider');

await startKeycloak();
const app = createKeyclognito(setup({
  keycloakAdminClientId: 'admin',
  keycloakAdminClientSecret: 'admin-secret',
  trust: 'proxy',
  proxySecret: Buffer.from('proxy'),
  idpHints: { Google: 'google' },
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
await client.send(new AdminUpdateUserAttributesCommand({
  ...input, Username: 'ada', UserAttributes: [{ Name: 'given_name', Value: 'Ada' }],
}));
await client.send(new AdminLinkProviderForUserCommand({
  ...input,
  DestinationUser: { ProviderName: 'Cognito', ProviderAttributeValue: 'ada' },
  SourceUser: { ProviderName: 'Google', ProviderAttributeName: 'Cognito_Subject', ProviderAttributeValue: 'google-1' },
}));

async function expectPasswordRefusal(command) {
  try {
    await client.send(command);
  } catch (error) {
    if (error.name === 'NotAuthorizedException') return;
    throw error;
  }
  throw new Error('password-family call was accepted');
}

await expectPasswordRefusal(new SignUpCommand({ ClientId: 'app', Username: 'ada@example.test', Password: 'super-secret-password' }));
await expectPasswordRefusal(new ConfirmSignUpCommand({ ClientId: 'app', Username: 'ada', ConfirmationCode: '123456' }));
await expectPasswordRefusal(new ResendConfirmationCodeCommand({ ClientId: 'app', Username: 'ada' }));
await expectPasswordRefusal(new ForgotPasswordCommand({ ClientId: 'app', Username: 'ada' }));
await expectPasswordRefusal(new ConfirmForgotPasswordCommand({ ClientId: 'app', Username: 'ada', ConfirmationCode: '123456', Password: 'super-secret-password' }));
await expectPasswordRefusal(new InitiateAuthCommand({ ...input, ClientId: 'app', AuthFlow: 'USER_PASSWORD_AUTH', AuthParameters: { USERNAME: 'ada', PASSWORD: 'super-secret-password' } }));
await expectPasswordRefusal(new RespondToAuthChallengeCommand({ ...input, ClientId: 'app', ChallengeName: 'PASSWORD_VERIFIER', Session: 'session', ChallengeResponses: { USERNAME: 'ada', PASSWORD_CLAIM_SIGNATURE: 'super-secret-password' } }));
await expectPasswordRefusal(new AssociateSoftwareTokenCommand({ AccessToken: tokens.access_token }));
await expectPasswordRefusal(new VerifySoftwareTokenCommand({ AccessToken: tokens.access_token, UserCode: '123456' }));
await expectPasswordRefusal(new SetUserMFAPreferenceCommand({ AccessToken: tokens.access_token, SoftwareTokenMfaSettings: { Enabled: false, PreferredMfa: false } }));
await expectPasswordRefusal(new AdminSetUserPasswordCommand({ ...input, Username: 'ada', Password: 'super-secret-password', Permanent: true }));
await expectPasswordRefusal(new ChangePasswordCommand({ AccessToken: tokens.access_token, PreviousPassword: 'super-secret-password', ProposedPassword: 'super-secret-password' }));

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

console.log('sdk-interop passed: eight SDK calls, twelve password refusals and wrong-secret refusal');
await new Promise((resolve) => server.close(resolve));
app.close();
await closeKeycloak();
