# Keyclognito 0.4 report

## Built

- Hosted sign-in invokes inbound federation for brokered providers, pre-sign-up and post-confirmation for the first observed brokered sign-in, and pre- and post-authentication for other hosted sign-ins. Pre-token generation runs on hosted code redemption and refresh. Trigger endpoints receive JSON over HTTP, with a five-second maximum timeout, a 64 KiB response limit and no redirects. Unsupported configured triggers are logged with reasons or rejected at startup in strict mode.
- Pre-token events support V1, V2 and V3. V3 uses the V2 user-event request and response shape for hosted code redemption and refresh; it can modify ID and access claims, groups and scopes, subject to reserved-claim restrictions.
- Optional refresh token rotation issues a replacement on refresh, allows retries within a configured grace period, serializes concurrent refreshes, and revokes the family with `RevokeToken`. Failed pre-token triggers do not consume a token. Rotation retains the original expiration and limits each family to 100 stored sessions.
- State writes use a synced temporary file, atomic rename and directory sync. A persistent advisory lock and renewable owner lease prevent concurrent use of the same state file, detect loss of ownership and allow stale recovery. The server releases its lock on SIGTERM and SIGINT.
- Tests cover trigger order and errors, hostile responses, rotation and concurrent requests, old state, lock ownership and recovery.

## Trigger order and documentation

[Customizing user pool workflows with Lambda triggers](https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-working-with-lambda-triggers.html) lists PreSignUp, PostConfirmation and PreTokenGeneration for a first federated sign-in, and PreAuthentication, PostAuthentication and PreTokenGeneration for subsequent sign-ins. The table does not explicitly state their relative ordering. Keyclognito runs them in that sequence, with PreTokenGeneration at code redemption. [Inbound federation Lambda trigger](https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-inbound-federation.html) places inbound federation before profile creation or update for first and subsequent sign-ins, but does not specify its complete order relative to the other triggers; Keyclognito runs it first.

[Pre token generation Lambda trigger](https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-token-generation.html) describes V3 for user and machine identities. Keyclognito sends V3 events on its supported user paths; it has no machine-to-machine client-credentials token flow.

## Limits

- First brokered sign-in means first seen in Keyclognito state, not necessarily first in Keycloak; Keycloak has already authenticated and provisioned the user. Email verification from a trigger is local to Keyclognito. `/exchange` bypasses hosted triggers.
- Inbound federation uses the available OIDC token response and ID token; the user-info object is empty. A nonempty attribute mapping replaces the mapped attributes and can leave email absent; reserved claims cannot be mapped.
- Password, recovery, challenge and messaging paths stay in Keycloak, so the corresponding Cognito triggers do not run. This is not a general Lambda runtime: triggers are HTTP endpoints.
- Without a state file, sessions, revocations and first-seen users are lost at restart. With one, use a private writable volume and one instance per file. The lock needs util-linux `flock` and shared filesystem advisory-lock support. Its lease renews every five seconds and expires after 30; a crash can require waiting for expiry. Do not remove or replace a live lock file.
- Grace is 0–60 seconds, defaults to zero, and starts on the first successful rotation of each token. Each family has at most 100 stored sessions; refresh can fail while valid sessions occupy all slots. `InitiateAuth` refresh is unavailable with rotation; use `GetTokensFromRefreshToken` or the token endpoint.
- The suite exercises V2 overrides but has no V3-specific test.
- Node 24 or newer is specified by the package; the run below used Node 22.23.2. Tests use fake Keycloak and local trigger servers, not a real AWS or Keycloak deployment.

## Test output

Command: `node --test test/` (run with `nice`; stdout and stderr captured together).

```text
TAP version 13
# Subtest: JWKS kid is the RFC 7638 RSA thumbprint
ok 1 - JWKS kid is the RFC 7638 RSA thumbprint
  ---
  duration_ms: 42.92652
  type: 'test'
  ...
# Subtest: exchange returns verifiable ID and access tokens with Cognito claims
ok 2 - exchange returns verifiable ID and access tokens with Cognito claims
  ---
  duration_ms: 361.373264
  type: 'test'
  ...
# Subtest: empty groups are omitted from the ID token
ok 3 - empty groups are omitted from the ID token
  ---
  duration_ms: 11.147316
  type: 'test'
  ...
# Subtest: OIDC rejects wrong issuer, expiry, algorithm, signature, audience and azp
ok 4 - OIDC rejects wrong issuer, expiry, algorithm, signature, audience and azp
  ---
  duration_ms: 17.905773
  type: 'test'
  ...
# Subtest: unknown OIDC kid refetches once and then is rate limited
ok 5 - unknown OIDC kid refetches once and then is rate limited
  ---
  duration_ms: 12.812365
  type: 'test'
  ...
# Subtest: proxy identity requires the secret and accepts a correct secret
ok 6 - proxy identity requires the secret and accepts a correct secret
  ---
  duration_ms: 8.008227
  type: 'test'
  ...
# Subtest: hosted UI validates clients and preserves state through callback
ok 7 - hosted UI validates clients and preserves state through callback
  ---
  duration_ms: 48.238114
  type: 'test'
  ...
# Subtest: hosted token enforces PKCE and consumes authorization codes once
ok 8 - hosted token enforces PKCE and consumes authorization codes once
  ---
  duration_ms: 14.07642
  type: 'test'
  ...
# Subtest: Keycloak gets Keyclognito's own S256 PKCE, never the app's challenge
ok 9 - Keycloak gets Keyclognito's own S256 PKCE, never the app's challenge
  ---
  duration_ms: 87.095278
  type: 'test'
  ...
# Subtest: refresh tokens are opaque, MACed, client-bound and revocable
ok 10 - refresh tokens are opaque, MACed, client-bound and revocable
  ---
  duration_ms: 9.24137
  type: 'test'
  ...
# Subtest: GlobalSignOut revokes every refresh token for the subject
ok 11 - GlobalSignOut revokes every refresh token for the subject
  ---
  duration_ms: 4.287037
  type: 'test'
  ...
# Subtest: JSON protocol refuses password, SRP and MFA operations
ok 12 - JSON protocol refuses password, SRP and MFA operations
  ---
  duration_ms: 1.314249
  type: 'test'
  ...
# Subtest: JSON errors have Cognito shape and unknown operations name themselves
ok 13 - JSON errors have Cognito shape and unknown operations name themselves
  ---
  duration_ms: 0.846575
  type: 'test'
  ...
# Subtest: admin operations require the signed application/x-amz-json protocol
ok 14 - admin operations require the signed application/x-amz-json protocol
  ---
  duration_ms: 1.151486
  type: 'test'
  ...
# Subtest: SigV4 refuses wrong signature, unknown key, old date and changed body
ok 15 - SigV4 refuses wrong signature, unknown key, old date and changed body
  ---
  duration_ms: 17.316788
  type: 'test'
  ...
# Subtest: body limits return 413 without exposing implementation details
ok 16 - body limits return 413 without exposing implementation details
  ---
  duration_ms: 0.818113
  type: 'test'
  ...
# Subtest: Keycloak failures time out and safe logger output contains no secrets
ok 17 - Keycloak failures time out and safe logger output contains no secrets
  ---
  duration_ms: 8.356106
  type: 'test'
  ...
# Subtest: refresh rechecks enabled status and gets changed groups from Keycloak
ok 18 - refresh rechecks enabled status and gets changed groups from Keycloak
  ---
  duration_ms: 24.089443
  type: 'test'
  ...
# Subtest: AdminGetUser finds the user by Keycloak username, and says UserNotFoundException otherwise
ok 19 - AdminGetUser finds the user by Keycloak username, and says UserNotFoundException otherwise
  ---
  duration_ms: 13.16838
  type: 'test'
  ...
# Subtest: AdminDeleteUser is off by default, and when turned on deletes the Keycloak user and ends its sessions
ok 20 - AdminDeleteUser is off by default, and when turned on deletes the Keycloak user and ends its sessions
  ---
  duration_ms: 21.87436
  type: 'test'
  ...
# Subtest: all password-family operations refuse without exposing request passwords
ok 21 - all password-family operations refuse without exposing request passwords
  ---
  duration_ms: 4.509995
  type: 'test'
  ...
# Subtest: hosted UI routes Fridge, broker hints and unknown providers safely
ok 22 - hosted UI routes Fridge, broker hints and unknown providers safely
  ---
  duration_ms: 2.410265
  type: 'test'
  ...
# Subtest: admin updates attributes, links providers and rejects immutable or unknown values
ok 23 - admin updates attributes, links providers and rejects immutable or unknown values
  ---
  duration_ms: 31.891788
  type: 'test'
  ...
# Subtest: ListUsers parses filters, uses limits and returns MACed pagination
ok 24 - ListUsers parses filters, uses limits and returns MACed pagination
  ---
  duration_ms: 39.162603
  type: 'test'
  ...
# Subtest: a Cognito-style issuer with a path serves JWKS under the pool, and the hosted UI uses its own public URL
ok 25 - a Cognito-style issuer with a path serves JWKS under the pool, and the hosted UI uses its own public URL
  ---
  duration_ms: 1.157317
  type: 'test'
  ...
# Subtest: a gateway that vouches for a browser completes the Fridge sign-in without Keycloak, for listed users only
ok 26 - a gateway that vouches for a browser completes the Fridge sign-in without Keycloak, for listed users only
  ---
  duration_ms: 28.92414
  type: 'test'
  ...
# Subtest: federated lifecycle events run once and token overrides apply on hosted and refresh flows
ok 27 - federated lifecycle events run once and token overrides apply on hosted and refresh flows
  ---
  duration_ms: 827.153633
  type: 'test'
  ...
# Subtest: V2 trigger can change access claims, scopes, and ID claims
ok 28 - V2 trigger can change access claims, scopes, and ID claims
  ---
  duration_ms: 18.964403
  type: 'test'
  ...
# Subtest: trigger failures and timeouts refuse sign-in and refresh with Cognito errors
ok 29 - trigger failures and timeouts refuse sign-in and refresh with Cognito errors
  ---
  duration_ms: 110.851259
  type: 'test'
  ...
# Subtest: unknown identifiers and unsupported trigger names are reported
ok 30 - unknown identifiers and unsupported trigger names are reported
  ---
  duration_ms: 0.857679
  type: 'test'
  ...
# Subtest: strict trigger configuration rejects unsupported triggers and releases the state lock
ok 31 - strict trigger configuration rejects unsupported triggers and releases the state lock
  ---
  duration_ms: 340.369378
  type: 'test'
  ...
# Subtest: hostile trigger responses fail closed and redirects are not followed
ok 32 - hostile trigger responses fail closed and redirects are not followed
  ---
  duration_ms: 78.629298
  type: 'test'
  ...
# Subtest: trigger overrides cannot rewrite reserved claims (iss, sub, aud, exp, token_use)
ok 33 - trigger overrides cannot rewrite reserved claims (iss, sub, aud, exp, token_use)
  ---
  duration_ms: 13.6308
  type: 'test'
  ...
# Subtest: invalid rotation grace does not acquire a state lock
ok 34 - invalid rotation grace does not acquire a state lock
  ---
  duration_ms: 106.814909
  type: 'test'
  ...
# Subtest: inbound mapping omits email and cannot inject reserved attributes
ok 35 - inbound mapping omits email and cannot inject reserved attributes
  ---
  duration_ms: 15.754892
  type: 'test'
  ...
# Subtest: owner record renews and a live owner prevents a second instance
ok 36 - owner record renews and a live owner prevents a second instance
  ---
  duration_ms: 5340.770344
  type: 'test'
  ...
# Subtest: renewal does not keep a process alive
ok 37 - renewal does not keep a process alive
  ---
  duration_ms: 249.908533
  type: 'test'
  ...
# Subtest: a crashed process 1 can be replaced by a new process 1 after expiry
ok 38 - a crashed process 1 can be replaced by a new process 1 after expiry
  ---
  duration_ms: 824.149058
  type: 'test'
  ...
# Subtest: two child processes racing for a stale lock cannot both acquire it
ok 39 - two child processes racing for a stale lock cannot both acquire it
  ---
  duration_ms: 582.363591
  type: 'test'
  ...
# Subtest: setup errors after acquiring the lock release it
ok 40 - setup errors after acquiring the lock release it
  ---
  duration_ms: 435.99387
  type: 'test'
  ...
# Subtest: loss of ownership prevents subsequent state writes and close preserves the new owner
ok 41 - loss of ownership prevents subsequent state writes and close preserves the new owner
  ---
  duration_ms: 191.396212
  type: 'test'
  ...
# Subtest: server releases the lock on SIGTERM and SIGINT
ok 42 - server releases the lock on SIGTERM and SIGINT
  ---
  duration_ms: 818.210428
  type: 'test'
  ...
# Subtest: rotation serializes simultaneous requests, observes grace, persists and revokes the family
ok 43 - rotation serializes simultaneous requests, observes grace, persists and revokes the family
  ---
  duration_ms: 2157.678614
  type: 'test'
  ...
# Subtest: zero grace allows only one simultaneous refresh and a failed trigger does not consume the token
ok 44 - zero grace allows only one simultaneous refresh and a failed trigger does not consume the token
  ---
  duration_ms: 26.378327
  type: 'test'
  ...
# Subtest: rotation bounds family sessions without invalidating valid branches
ok 45 - rotation bounds family sessions without invalidating valid branches
  ---
  duration_ms: 12115.992009
  type: 'test'
  ...
# Subtest: zero-grace rotations reclaim old sessions
ok 46 - zero-grace rotations reclaim old sessions
  ---
  duration_ms: 13498.301867
  type: 'test'
  ...
# Subtest: revoking a family while its token trigger is running prevents issuance
ok 47 - revoking a family while its token trigger is running prevents issuance
  ---
  duration_ms: 26.121476
  type: 'test'
  ...
# Subtest: loads a 0.3 state file and rotates its refresh token across restart
ok 48 - loads a 0.3 state file and rotates its refresh token across restart
  ---
  duration_ms: 555.078751
  type: 'test'
  ...
# Subtest: refresh without rotation does not issue a refresh token
ok 49 - refresh without rotation does not issue a refresh token
  ---
  duration_ms: 14.972613
  type: 'test'
  ...
# Subtest: OAuth and API refresh share rotation state and retain the original expiration
ok 50 - OAuth and API refresh share rotation state and retain the original expiration
  ---
  duration_ms: 8.198125
  type: 'test'
  ...
1..50
# tests 50
# suites 0
# pass 50
# fail 0
# cancelled 0
# skipped 0
# todo 0
# duration_ms 40371.105814
```
