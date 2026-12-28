# Keyclognito 0.3 report

## Built

Added HTTP runner invocation for PreSignUp, PostConfirmation, PostAuthentication and V1/V2
PreTokenGeneration, token claim/group/scope overrides, identifier-based provider discovery, and
optional atomic JSON persistence for refresh sessions, revocations, and observed brokered users.
Trigger failures are mapped to hosted-UI error redirects or Cognito-shaped token API errors.
Unsupported configured triggers are named in the startup log.

These are actual excerpts captured from the in-process fake runner and the decoded ID token in a
V1 test. The event excerpt is the handler's returned event, after setting `autoVerifyEmail`:

```json
{"version":"1","region":"us-east-1","userPoolId":"local_pool","userName":"ada","callerContext":{"awsSdkVersion":"aws-sdk-unknown-unknown","clientId":"app"},"triggerSource":"PreSignUp_ExternalProvider","request":{"userAttributes":{"sub":"u1","preferred_username":"ada","email":"ada@example.test","email_verified":"true"},"validationData":null,"clientMetadata":null},"response":{"autoConfirmUser":false,"autoVerifyEmail":true,"autoVerifyPhone":false}}
```

```json
{"token_use":"id","custom:role":"editor","cognito:groups":["editors"],"cognito:roles":["role"],"cognito:preferred_role":"role"}
```

## Limitations

Keycloak has completed its broker login before the callback provides the identity. Its first-login
status is not available there, so the implementation identifies the first brokered login observed
in its own state, not actual Keycloak account creation. A rejected trigger cannot roll back Keycloak
provisioning. Federated users are already confirmed, and `autoConfirmUser` does not change Keycloak;
`autoVerifyEmail` only changes Keyclognito's local state. PostConfirmation runs once after successful
PreSignUp and PostAuthentication, and retries if it fails. Single-process state is required: the
file is not coordinated between replicas, and deleting it resets first-seen and revocation history.
V1/V2 overrides refuse edits to Cognito's reserved claims (iss, sub, aud, exp, iat, token_use, username and the rest; review fix, test "trigger overrides cannot rewrite reserved claims") but do not implement every optional event field. Trigger
invocations do not execute for `/exchange` or unsupported trigger types. No real AWS or Keycloak
instance was used.

## Test command and exact output

Node 24.24.0 was installed temporarily from the npm registry. Command:

```sh
PATH=/tmp/keyclognito-node24/node_modules/node/bin:$PATH nice -n 15 node --test test/
```

```text
✔ JWKS kid is the RFC 7638 RSA thumbprint (13.638168ms)
✔ exchange returns verifiable ID and access tokens with Cognito claims (48.367237ms)
✔ empty groups are omitted from the ID token (14.001974ms)
✔ OIDC rejects wrong issuer, expiry, algorithm, signature, audience and azp (32.867254ms)
✔ unknown OIDC kid refetches once and then is rate limited (6.882275ms)
✔ proxy identity requires the secret and accepts a correct secret (5.296061ms)
✔ hosted UI validates clients and preserves state through callback (21.484206ms)
✔ hosted token enforces PKCE and consumes authorization codes once (33.566058ms)
✔ Keycloak gets Keyclognito's own S256 PKCE, never the app's challenge (53.216457ms)
✔ refresh tokens are opaque, MACed, client-bound and revocable (7.478103ms)
✔ GlobalSignOut revokes every refresh token for the subject (6.544511ms)
✔ JSON protocol refuses password, SRP and MFA operations (1.544852ms)
✔ JSON errors have Cognito shape and unknown operations name themselves (1.221685ms)
✔ admin operations require the signed application/x-amz-json protocol (1.615413ms)
✔ SigV4 refuses wrong signature, unknown key, old date and changed body (43.967679ms)
✔ body limits return 413 without exposing implementation details (1.121224ms)
✔ Keycloak failures time out and safe logger output contains no secrets (7.445346ms)
✔ refresh rechecks enabled status and gets changed groups from Keycloak (31.945421ms)
✔ AdminGetUser finds the user by Keycloak username, and says UserNotFoundException otherwise (11.547236ms)
✔ all password-family operations refuse without exposing request passwords (3.185609ms)
✔ hosted UI routes Fridge, broker hints and unknown providers safely (2.434159ms)
✔ admin updates attributes, links providers and rejects immutable or unknown values (59.627398ms)
✔ ListUsers parses filters, uses limits and returns MACed pagination (38.39669ms)
✔ a Cognito-style issuer with a path serves JWKS under the pool, and the hosted UI uses its own public URL (2.021318ms)
✔ federated lifecycle events run once and token overrides apply on hosted and refresh flows (101.039756ms)
✔ V2 trigger can change access claims, scopes, and ID claims (53.970775ms)
✔ trigger failures and timeouts refuse sign-in and refresh with Cognito errors (127.59824ms)
✔ unknown identifiers and unsupported trigger names are reported (1.541063ms)
ℹ tests 28
ℹ suites 0
ℹ pass 28
ℹ fail 0
ℹ cancelled 0
ℹ skipped 0
ℹ todo 0
ℹ duration_ms 1232.021484
```
