# Keyclognito 0.2 report

## Changed

- Added hosted-UI provider routing. `Fridge` (or no `identity_provider`) starts the normal Keycloak page; names in
  `KCG_IDP_HINTS` start Keycloak's broker with `kc_idp_hint`; unknown names return a Cognito-style error to the
  already validated callback URI. Invalid callback URIs are rejected without redirecting.
- Added explicit, body-blind refusals for the password, signup, reset, MFA, and password-admin operation family.
  Each response is `NotAuthorizedException` with the AWS SDK v3 envelope (`__type` and `message`). The default
  message is `This app signs in with Fridge. Use Continue with Fridge.` and can be replaced with
  `KCG_PASSWORD_MESSAGE`. No refusal path logs, echoes, or stores the request body.
- Added SigV4-protected `AdminUpdateUserAttributes` and `AdminLinkProviderForUser` calls. Standard and custom
  attributes map to Keycloak user fields/attributes, `sub` is immutable, email changes clear verification unless the
  same request explicitly verifies the new address, and provider names resolve through `KCG_IDP_HINTS` before the
  Keycloak federated-identity REST call.
- Replaced the old all-users/simple-filter `ListUsers` implementation with a Cognito filter parser for equality and
  prefix filters, Keycloak `username`/`email` search parameters, a 60-user cap, and opaque HMAC-protected pagination
  tokens. Returned user attributes include `sub`, email, email verification, and given/family names.
- Documented the `Continue with Fridge` configuration for Matt's CognitoStack-based apps.

## Tests

Command run:

```text
nice -n 15 node --test test/
```

Result:

```text
ℹ tests 22
ℹ pass 22
ℹ fail 0
ℹ cancelled 0
```

The tests cover all password-family refusals and password non-disclosure, Fridge/hinted/unknown hosted providers,
invalid redirect handling, update/link admin calls and errors, filter quoting/prefix/malformed input, and two-page
pagination, in addition to the 0.1 coverage. The optional real-SDK interop remains a separate command and is
intended to be run by Claude outside this sandbox.

## What the starter still cannot use through Keyclognito

- The starter's password form still calls `InitiateAuth(USER_PASSWORD_AUTH)` and is intentionally refused. Its current
  `compute/http/sign-in` error mapper renders that refusal as **“Incorrect email or password”**; the hosted-UI
  `Continue with Fridge` flow is the supported sign-in path. The account-management calls receive the configured
  Fridge message directly from the Cognito SDK error.
- Native signup, confirmation, password reset, password change, software-token enrollment, and MFA preference APIs
  remain unavailable because passwords and MFA stay in Keycloak's own pages.
- Keyclognito does not execute Cognito Lambda triggers. In particular, the starter's pre-sign-up linking behavior is
  not run; Keycloak first-broker-login/link-by-email behavior is the corresponding supported mechanism.
- `idp_identifier` organization discovery is not implemented; the starter currently returns no organization discovery
  result, and configured provider buttons should use `identity_provider` names.
- This release does not implement unrelated Cognito operations beyond the documented table, nor persistent refresh
  revocation (revocation remains in memory as in 0.1).

## Review (Claude, 25 Dec)

- `node --test test/`: 22 pass, 0 fail (run outside the sandbox).
- Real AWS SDK v3 (`@aws-sdk/client-cognito-identity-provider`), in a throwaway container with no network:
  eight SDK calls succeed (AdminGetUser, AdminCreateUser, ListUsers, InitiateAuth refresh, GetUser, RevokeToken,
  AdminUpdateUserAttributes, AdminLinkProviderForUser), twelve password-family calls get the "sign in with Fridge"
  `NotAuthorizedException`, and a wrong SigV4 secret is refused.
- Checked by reading: the unknown-provider error redirect only fires after `redirect_uri` matched the allow-list;
  attribute updates merge into the user's existing Keycloak attributes (a PUT replaces the whole map); pagination
  tokens are HMACed with domain separation and compared in constant time; every Keycloak path and query value is
  URL-encoded.
- Fixed in review:
  1. Provider names are looked up as own keys only. `identity_provider=constructor` (or `toString`, `__proto__`)
     used to find `Object.prototype` members and pass as a known provider.
  2. A Cognito prefix filter (`email ^= "ad"`) is re-checked after Keycloak's search, which matches anywhere in the
     value. `lada@…` no longer comes back for `ad`.
  Both have tests, and both tests fail without the fix.
- Known limit: a filter on an attribute Keycloak cannot search (`sub`, `name`, …) is applied within each fetched page,
  so a page can come back short. That is fine for the starter, which filters by email; noted for 0.3.
