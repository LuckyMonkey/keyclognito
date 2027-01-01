# Keyclognito

**Keycloak behind a Cognito-shaped API.** Apps written for Amazon Cognito sign in with a Keycloak realm without code
changes. Their ID tokens, refresh tokens, JWKS and the `cognito-idp` calls they make all look like Cognito's.

- No runtime dependencies: Node 24 built-ins only (`node:http`, `node:crypto`).
- One small service. Point the app's Cognito endpoint and issuer at it.
- Keycloak stays the identity provider. Passwords and MFA happen on Keycloak's own pages and never reach the app.

> Status: 0.4 in development. Not affiliated with Amazon Web Services or the Keycloak project. "Cognito" names the
> API shape it is compatible with.

## Why

Frameworks such as AWS Amplify and AWS CDK-based stacks assume Cognito for local development and self-hosting. That
assumption needs an AWS account, or a mock that signs nothing. Keyclognito lets the same code run against a Keycloak
realm you already run, with real signatures.

## How it works

```
 browser ──/oauth2/authorize──▶ Keyclognito ──redirect──▶ Keycloak login (passwords, MFA)
         ◀──code (ours)──────── Keyclognito ◀──code────── Keycloak
 app     ──/oauth2/token──────▶ Keyclognito: Cognito-shaped id/access/refresh tokens, signed RS256
 app API ──verify──────────────▶ /.well-known/jwks.json (Keyclognito's key)
 app API ──cognito-idp JSON────▶ Keyclognito ──admin REST──▶ Keycloak (SigV4-checked admin calls)
```

There are two ways to establish who the user is:
- **`oidc`** (default): the Cognito hosted-UI flow above. Alternatively, `POST /exchange` with a Keycloak token as
  `Authorization: Bearer`. Keyclognito verifies it against the realm's JWKS.
- **`proxy`**: a gateway that has already authenticated the user (for example a `forward_auth` proxy in front of
  Keycloak) passes identity headers. They are trusted **only** together with a shared proxy secret header, which is
  compared in constant time. Without the secret, headers are ignored.

## Supported Cognito surface (0.4)

| Cognito | Keyclognito |
|---|---|
| `/.well-known/jwks.json`, `/.well-known/openid-configuration` | served from the configured issuer |
| Hosted UI `/oauth2/authorize`, `/oauth2/token` (authorization_code with PKCE, refresh_token), `/oauth2/userInfo`, `/logout` | via Keycloak's login; `Fridge` is the local provider and configured broker hints use Keycloak's `kc_idp_hint` |
| `InitiateAuth` (REFRESH_TOKEN_AUTH / REFRESH_TOKEN), `GetTokensFromRefreshToken`, `RevokeToken`, `GetUser`, `GlobalSignOut` | yes |
| `AdminGetUser`, `AdminCreateUser`, `AdminUpdateUserAttributes`, `AdminLinkProviderForUser`, `ListUsers`, `ListIdentityProviders` | yes, through Keycloak's admin REST API, SigV4-authenticated; `ListUsers` supports Cognito equality/prefix filters and MACed pagination |
| `SignUp`, `ConfirmSignUp`, `ResendConfirmationCode`, `ForgotPassword`, `ConfirmForgotPassword`, password `InitiateAuth`, `RespondToAuthChallenge`, `AssociateSoftwareToken`, `VerifySoftwareToken`, `SetUserMFAPreference`, `AdminSetUserPassword`, `ChangePassword` | refused individually with `NotAuthorizedException` and `KCG_PASSWORD_MESSAGE` (by design) |
| `AdminDeleteUser` | off by default (`NotAuthorizedException`: users are managed in Keycloak). With `KCG_ALLOW_ADMIN_DELETE_USER=1` it deletes the Keycloak user and ends the user's sessions: for development realms, where an app's own tooling clears its test users |
| anything else | `UnsupportedOperationException` naming the operation |

### Continue with Fridge

Keyclognito treats `Fridge` as the Cognito identity-provider name for the normal Keycloak login. In the app's
CognitoStack configuration, include the desired configured providers in the pool client's provider list and include
`"Fridge"` as the Keyclognito provider name exposed to the client. The app's existing hosted-UI helper then adds
`identity_provider=Fridge`, just as it adds `identity_provider=Google` for Google. This is configuration only: no
screen edit is needed. Set `KCG_FRIDGE_PROVIDER` only when an app uses a different display/provider name.

For brokered providers, configure their Cognito names in the CognitoStack provider list and set, for example,
`KCG_IDP_HINTS='{"Google":"google"}'`. Keyclognito passes the mapped alias to Keycloak as `kc_idp_hint`; unknown
provider names are rejected at the validated callback URI and never become an open redirect.

Token claims match Cognito's:
- **ID tokens:** `sub`, `iss`, `aud`, `token_use: "id"`, `auth_time`, `iat`, `exp`, `jti`, `origin_jti`,
  `cognito:username`, `cognito:groups` (left out when empty), `email`, `email_verified`.
- **Access tokens:** `client_id`, `username`, `scope`, `token_use: "access"`.
- **Key id:** the RFC 7638 thumbprint of the signing key.

## Configuration (environment)

| Variable | Meaning |
|---|---|
| `KCG_ISSUER` | Public issuer URL that tokens claim. JWKS is served at `KCG_ISSUER/.well-known/jwks.json` (also under the issuer's path, as Cognito does). |
| `KCG_HOSTED_UI_URL` | Optional browser-facing base for the hosted UI (authorize, callback, logout) when browsers cannot reach the issuer URL. Defaults to `KCG_ISSUER`. |
| `KCG_USER_POOL_ID`, `KCG_CLIENT_IDS` | Pool id reported to the app; allowed app client ids (comma-separated). |
| `KCG_REDIRECT_URIS` | Allowed redirect URIs for the hosted-UI flow (exact match). |
| `KCG_SIGNING_KEY_FILE` | RSA private key (PEM, 2048 bits or more). Never logged. |
| `KCG_REFRESH_SECRET_FILE` | 32+ random bytes for refresh-token MACs. |
| `KCG_TRUST` | `oidc` or `proxy`. |
| `KCG_KEYCLOAK_ISSUER` | Realm issuer, e.g. `https://sso.example/realms/main`. |
| `KCG_KEYCLOAK_CLIENT_ID`, `KCG_KEYCLOAK_CLIENT_SECRET_FILE` | Keycloak client for the login redirect and code exchange. |
| `KCG_KEYCLOAK_ADMIN_CLIENT_ID`, `KCG_KEYCLOAK_ADMIN_SECRET_FILE` | Service account for admin calls (needs view-users/manage-users; on Keycloak 26+ also the `kc-admin-api` audience scope). |
| `KCG_AWS_CREDENTIALS_FILE` | `ACCESS_KEY_ID:SECRET` lines. Admin calls must carry a valid SigV4 signature from one of them. |
| `KCG_ALLOW_ADMIN_DELETE_USER` | `1` lets a signed `AdminDeleteUser` delete the Keycloak user. Unset: refused. Development realms only. |
| `KCG_FRIDGE_PROVIDER` | Cognito `identity_provider` name for the normal Keycloak login (default `Fridge`). |
| `KCG_IDP_HINTS` | JSON object mapping Cognito provider names to Keycloak broker aliases, for example `{"Google":"google"}`. |
| `KCG_IDP_IDENTIFIERS` | JSON object mapping `idp_identifier` values to configured Cognito provider names, e.g. `{"example.com":"Google"}`. |
| `KCG_STATE_FILE` | Writable JSON state file for refresh sessions, revocations and first-seen brokered users. Set this for restart persistence. |
| `KCG_REFRESH_ROTATION`, `KCG_REFRESH_GRACE_SECONDS` | Set rotation to `1` to issue a new refresh token on refresh; the old token remains valid for the configured retry grace period (0–60 seconds, default 0). |
| `KCG_TRIGGER_<NAME>` | Invoke URL for a trigger, e.g. `KCG_TRIGGER_PreSignUp=http://pre-sign-up:8080/invoke`. |
| `KCG_TRIGGER_TIMEOUT_MS`, `KCG_TRIGGER_LAMBDA_VERSION` | Per-invocation timeout in milliseconds (default and maximum 5000); `V2_0` or `V3_0` selects the pre-token event version (default V1). |
| `KCG_TRIGGER_STRICT` | Set to `1` to reject unsupported configured triggers at startup. |
| `KCG_PASSWORD_MESSAGE` | Message returned by every refused password/MFA-family operation (default `This app signs in with Fridge. Use Continue with Fridge.`). |
| `KCG_PROXY_SECRET_FILE`, `KCG_PROXY_HEADERS` | Proxy mode only: the shared secret, and header names `id,user,email,groups`. |
| `KCG_PROXY_SIGN_IN` | Off by default. JSON, gateway user name to Keycloak username, e.g. `{"owner":"ada"}`. The hosted sign-in through the Fridge provider then completes without Keycloak's page for a browser that the gateway has already signed in. Needs `KCG_PROXY_SECRET_FILE` and the admin client; works with `KCG_TRUST=oidc`. The gateway must set the secret and identity headers itself, and strip any that a browser sends. Anyone not in the list, and `prompt=login`, gets Keycloak's page. |
| `KCG_PORT` | Listener port (default 9229). |
| `KCG_REGION` | Region in tokens and SigV4 scope (default `us-east-1`). |
| `KCG_ID_TOKEN_TTL`, `KCG_REFRESH_TTL` | Seconds (defaults 3600 and 2592000). |

The app is configured the way it would be for Cognito:
- point its `cognito-idp` endpoint at Keyclognito (SDK `endpoint`);
- point its hosted-UI domain at Keyclognito;
- point its token verifier's issuer at `KCG_ISSUER`.

## Triggers

Configure `triggers` on the pool configuration passed to `createKeyclognito`, or set the corresponding
`KCG_TRIGGER_<NAME>` variables for the server. Each URL receives `POST /invoke` with the event JSON and must
return the full event JSON with its `response` populated. For example:

```js
triggers: {
  PreSignUp: 'http://pre-sign-up:8080/invoke',
  PreTokenGeneration: { url: 'http://pre-token:8080/invoke', lambdaVersion: 'V2_0' },
},
triggerTimeoutMs: 5000,
stateFile: '/var/lib/keyclognito/state.json',
idpIdentifiers: { 'example.com': 'Google' },
```

| Trigger | Runs? | Why / when |
|---|---|---|
| `InboundFederation` | Yes | On brokered hosted sign-in, before other triggers; maps returned string attributes. A nonempty mapping replaces the mapped attributes; if it omits email, the user has no email. Reserved claims, including `sub`, cannot be mapped. |
| `PreSignUp` | Yes | On the first brokered hosted login observed in state; Keycloak has already provisioned the user. |
| `PostConfirmation` | Yes | After `PreSignUp` on that first observed brokered login. |
| `PreAuthentication` | Yes | On hosted sign-in other than a first observed brokered login. |
| `PostAuthentication` | Yes | After `PreAuthentication` on those hosted sign-ins. |
| `PreTokenGeneration` | Yes | On hosted authorization-code redemption and refresh, to customize tokens. |
| `UserMigration` | No | Password and recovery stay in Keycloak. |
| `CustomMessage`, `CustomEmailSender`, `CustomSMSSender` | No | Messages stay in Keycloak. |
| `DefineAuthChallenge`, `CreateAuthChallenge`, `VerifyAuthChallengeResponse` | No | Custom challenges require a password or challenge path in Keycloak. |

`PreSignUp` receives token-derived attributes. `autoVerifyEmail` marks the address verified in Keyclognito state;
`autoConfirmUser` has no separate Keycloak operation. The first brokered login is the first one **observed by this
state file**, not necessarily user creation in Keycloak. Email verification is local to Keyclognito, not written to
Keycloak. `/exchange` does not run these triggers.

V1 pre-token events support ID-claim and group overrides. V2 and V3 use the same user-event shape, supporting ID
and access claims, groups and scopes; select V3 with `lambdaVersion: 'V3_0'` or `KCG_TRIGGER_LAMBDA_VERSION=V3_0`.
Cognito also uses V3 for machine-to-machine tokens, but Keyclognito does not implement that token flow. See
[Pre token generation Lambda trigger](https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-token-generation.html).
Reserved token claims cannot be changed or suppressed. Trigger calls use a maximum five-second timeout, reject
redirects and responses over 64 KiB, and require a JSON object response. Failures produce
`UserLambdaValidationException` on token APIs or an `invalid_request` redirect on hosted sign-in.

Other trigger names are logged at startup with their reasons. Set `strictTriggers: true` (or
`KCG_TRIGGER_STRICT=1`) to reject unsupported or unknown configured triggers at startup.

Persist the state file on a private, writable volume; it contains identity attributes and refresh session data.
Use one Keyclognito instance per state file. Writes use a temporary file, sync and atomic rename. The persistent
`.lock` file uses `flock` (the util-linux command must be installed) and requires a shared filesystem that supports
advisory flock locks. Its random owner ID, hostname and renewal time identify the lease; renewal is every 5 seconds
and a lease is stale after 30 seconds. After a crash, wait for the lease to become stale before restarting. A lost
lock prevents further state writes; the server releases its lock on SIGTERM or SIGINT. Do not remove or replace the
lock file while an instance is running. This is not a distributed database. Without a state file, the registry is
in memory and is lost on restart.

### Refresh token rotation

Rotation is off by default. With `KCG_REFRESH_ROTATION=1`, refresh through the token endpoint or
`GetTokensFromRefreshToken` returns a new refresh token. The previous token can be reused during the configured
0–60 second grace period, measured from its first successful rotation; after that it is refused. Concurrent refreshes
are serialized, and a failed pre-token trigger does not consume the token. Rotation preserves the family's original
expiration. `InitiateAuth` with `REFRESH_TOKEN_AUTH` or `REFRESH_TOKEN` is refused while rotation is enabled;
use `GetTokensFromRefreshToken` instead. `RevokeToken` revokes the family. State survives restart only with
`KCG_STATE_FILE`. A family holds at most 100 refresh sessions; if all slots are occupied by valid tokens, further
refreshes are refused until a rotated token's grace period ends.

## Security model

- Signing keys, client secrets and refresh secrets are read from files and never printed or logged.
- **Refresh tokens** are opaque, MAC'd (HMAC-SHA256), expiring and revocable; sessions and revocations persist when `KCG_STATE_FILE` is configured. With an admin client configured,
  refreshing re-checks that the Keycloak user is still enabled and re-reads their groups.
- **Admin operations** require SigV4 from a configured credential (constant-time compare, ±5 minutes clock skew).
  Unsigned admin calls are refused.
- **Proxy-mode headers** count only with the proxy secret.
- **Hosted-UI flow:** exact redirect-URI match, `state` carried through, PKCE S256 honoured, single-use codes that
  expire after 60 s.
- **Limits:** request bodies are capped (64 KiB), and every Keycloak call has a timeout.

## Development

```
npm test                    # node:test, no network: a fake Keycloak runs in-process
KCG_SDK_DIR=/path/to/node_modules node test/sdk-interop.mjs   # optional: drive it with the real AWS SDK
```
