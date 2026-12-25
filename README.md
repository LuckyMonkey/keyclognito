# Keyclognito

**Keycloak behind a Cognito-shaped API.** Apps written for Amazon Cognito sign in with a Keycloak realm without code
changes. Their ID tokens, refresh tokens, JWKS and the `cognito-idp` calls they make all look like Cognito's.

- No runtime dependencies: Node 24 built-ins only (`node:http`, `node:crypto`).
- One small service. Point the app's Cognito endpoint and issuer at it.
- Keycloak stays the identity provider. Passwords and MFA happen on Keycloak's own pages and never reach the app.

> Status: 0.1 in development. Not affiliated with Amazon Web Services or the Keycloak project. "Cognito" names the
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

## Supported Cognito surface (0.1)

| Cognito | Keyclognito |
|---|---|
| `/.well-known/jwks.json`, `/.well-known/openid-configuration` | served from the configured issuer |
| Hosted UI `/oauth2/authorize`, `/oauth2/token` (authorization_code with PKCE, refresh_token), `/oauth2/userInfo`, `/logout` | via Keycloak's login |
| `InitiateAuth` (REFRESH_TOKEN_AUTH / REFRESH_TOKEN), `GetTokensFromRefreshToken`, `RevokeToken`, `GetUser`, `GlobalSignOut` | yes |
| `AdminGetUser`, `AdminCreateUser`, `ListUsers` (simple `Filter`), `ListIdentityProviders` | yes, through Keycloak's admin REST API, SigV4-authenticated |
| `InitiateAuth` USER_PASSWORD_AUTH / USER_SRP_AUTH, `RespondToAuthChallenge`, MFA calls | refused with `NotAuthorizedException: sign in through Keycloak` (by design) |
| anything else | `UnsupportedOperationException` naming the operation |

Token claims match Cognito's:
- **ID tokens:** `sub`, `iss`, `aud`, `token_use: "id"`, `auth_time`, `iat`, `exp`, `jti`, `origin_jti`,
  `cognito:username`, `cognito:groups` (left out when empty), `email`, `email_verified`.
- **Access tokens:** `client_id`, `username`, `scope`, `token_use: "access"`.
- **Key id:** the RFC 7638 thumbprint of the signing key.

## Configuration (environment)

| Variable | Meaning |
|---|---|
| `KCG_ISSUER` | Public issuer URL that tokens claim. JWKS is served at `KCG_ISSUER/.well-known/jwks.json`. |
| `KCG_USER_POOL_ID`, `KCG_CLIENT_IDS` | Pool id reported to the app; allowed app client ids (comma-separated). |
| `KCG_REDIRECT_URIS` | Allowed redirect URIs for the hosted-UI flow (exact match). |
| `KCG_SIGNING_KEY_FILE` | RSA private key (PEM, 2048 bits or more). Never logged. |
| `KCG_REFRESH_SECRET_FILE` | 32+ random bytes for refresh-token MACs. |
| `KCG_TRUST` | `oidc` or `proxy`. |
| `KCG_KEYCLOAK_ISSUER` | Realm issuer, e.g. `https://sso.example/realms/main`. |
| `KCG_KEYCLOAK_CLIENT_ID`, `KCG_KEYCLOAK_CLIENT_SECRET_FILE` | Keycloak client for the login redirect and code exchange. |
| `KCG_KEYCLOAK_ADMIN_CLIENT_ID`, `KCG_KEYCLOAK_ADMIN_SECRET_FILE` | Service account for admin calls (needs view-users/manage-users; on Keycloak 26+ also the `kc-admin-api` audience scope). |
| `KCG_AWS_CREDENTIALS_FILE` | `ACCESS_KEY_ID:SECRET` lines. Admin calls must carry a valid SigV4 signature from one of them. |
| `KCG_PROXY_SECRET_FILE`, `KCG_PROXY_HEADERS` | Proxy mode only: the shared secret, and header names `id,user,email,groups`. |
| `KCG_REGION` | Region in tokens and SigV4 scope (default `us-east-1`). |
| `KCG_ID_TOKEN_TTL`, `KCG_REFRESH_TTL` | Seconds (defaults 3600 and 2592000). |

The app is configured the way it would be for Cognito:
- point its `cognito-idp` endpoint at Keyclognito (SDK `endpoint`);
- point its hosted-UI domain at Keyclognito;
- point its token verifier's issuer at `KCG_ISSUER`.

## Security model

- Signing keys, client secrets and refresh secrets are read from files and never printed or logged.
- **Refresh tokens** are opaque, MAC'd (HMAC-SHA256), expiring and revocable. With an admin client configured,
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
