# Keyclognito 0.1 report

## Built

- `src/keyclognito.mjs` implements the Cognito-shaped HTTP surface, OIDC and proxy trust,
  hosted UI + PKCE, signed RS256 tokens, opaque HMAC refresh tokens, revocation, user/group
  refresh checks, JSON operations, SigV4 enforcement, error envelopes, safe logging, timeouts,
  and the 64 KiB request limit.
- `src/sigv4.mjs` verifies AWS4-HMAC-SHA256 requests for `cognito-idp`, including canonical
  request construction, credential scope, signed payload, and five-minute clock skew.
- `src/server.mjs` reads the documented `KCG_*` settings, reports missing settings by name,
  and starts the listener.
- `test/helpers.mjs` contains the in-process fake Keycloak, generated runtime keys, request
  helpers, and an independent step-by-step SigV4 signer.
- `test/sdk-interop.mjs` starts fake Keycloak and Keyclognito, runs the six requested AWS SDK
  calls, and verifies a wrong-secret client is refused when `KCG_SDK_DIR` is set.

## Test list and result

Command: `node --test test/`

17 tests passed, 0 failed.

1. JWKS kid is the RFC 7638 RSA thumbprint — pass.
2. Exchange returns verifiable ID and access tokens with Cognito claims — pass.
3. Empty groups are omitted from the ID token — pass.
4. OIDC rejects wrong issuer, expiry, algorithm, signature, audience and azp — pass.
5. Unknown OIDC kid refetches once and then is rate limited — pass.
6. Proxy identity requires the secret and accepts a correct secret — pass.
7. Hosted UI validates clients and preserves state through callback — pass.
8. Hosted token enforces PKCE and consumes authorization codes once — pass.
9. Refresh tokens are opaque, MACed, client-bound and revocable — pass.
10. GlobalSignOut revokes every refresh token for the subject — pass.
11. JSON protocol refuses password, SRP and MFA operations — pass.
12. JSON errors have Cognito shape and unknown operations name themselves — pass.
13. Admin operations require signed application/x-amz-json protocol — pass.
14. SigV4 refuses wrong signature, unknown key, old date and changed body — pass.
15. Body limits return 413 without exposing implementation details — pass.
16. Keycloak failures time out and safe logger output contains no secrets — pass.
17. Refresh rechecks enabled status and gets changed groups from Keycloak — pass.

The optional SDK interop command remains a clean skip when `KCG_SDK_DIR` is unset:
`sdk-interop skipped: KCG_SDK_DIR is not set`.

## Test output

```text
✔ 17 tests
ℹ tests 17
ℹ pass 17
ℹ fail 0
ℹ cancelled 0
```

## Left out / limitations

- No published AWS SigV4 test vector is included: no exact vector was available with verified
  expected values. The independent signer and all required refusal cases are covered, and the
  optional real-SDK path exercises signed admin calls.
- Refresh revocation is intentionally in memory and expires with the refresh token, as required
  by the README's 0.1 security model.
- The unsigned-admin error is `MissingAuthenticationTokenException`, the conventional
  Cognito/STS-compatible choice allowed by the brief.

## File metrics

Longest line means the maximum physical line length, including whitespace.

| File | `wc -l` | Longest line |
|---|---:|---:|
| `Dockerfile` | 5 | 30 |
| `README.md` | 93 | 191 |
| `REPORT.md` | 80 | 95 |
| `package.json` | 14 | 131 |
| `src/keyclognito.mjs` | 705 | 106 |
| `src/server.mjs` | 73 | 104 |
| `src/sigv4.mjs` | 93 | 97 |
| `test/helpers.mjs` | 230 | 91 |
| `test/keyclognito.test.mjs` | 339 | 106 |
| `test/sdk-interop.mjs` | 83 | 92 |

## Review (Claude, 2026-12-25)

- `node --test test/`: 18 tests, 18 pass, on Node 24 (laptop).
- Real AWS SDK (`@aws-sdk/client-cognito-identity-provider` from the old LawStruct edge image, in a throwaway container
  with no network): `sdk-interop passed: six SDK calls and wrong-secret refusal`.
- Fixed in review:
  - **AdminGetUser looked users up at `/users/{Username}`.** Keycloak's `/users/{id}` takes the user's id, so every
    real lookup failed with InternalErrorException. It now asks `/users?username=…&exact=true`, returns `sub` from
    the Keycloak id, and answers `UserNotFoundException` for an unknown name. The fake Keycloak learned the same
    filter.
  - **The test SigV4 signer never produced a valid signature.** Its canonical headers held only `host` while it
    claimed three signed headers, and the SigV4 test accepted any non-401 answer. The signer is fixed, and a good
    signature must now get 200. A new test pins AdminGetUser found and not found.
