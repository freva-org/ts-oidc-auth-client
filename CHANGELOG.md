# @freva-org/ts-oidc-auth-client

## 2608.1.0

### Minor Changes

- 91cedde: Rename `PyOidcAuthClient` to `OidcAuthClient`. `PyOidcAuthClient` stays exported as a deprecated alias of the same class, so existing code keeps working. Console warnings are now prefixed `[ts-oidc-auth-client]` instead of `[py-oidc-auth]`.

### Patch Changes

- 776bf69: The package no longer ships `docs/SPEC.md`; the README is shorter and covers usage only.

## 2608.0.3

### Patch Changes

- 752d678: `auth.fetch` delivers request bodies unchanged in Chromium, Firefox and WebKit (they were lost or rejected), accepts `Request` objects from same-origin iframes, and refuses `mode: "no-cors"`. A 401 retry only resends with a token of the login that sent the request; broker tokens carry no session id, so for them that means the same account. Writes and clears of shared storage compare with the stored value first and, where `navigator.locks` exists, hold one cross-tab lock; without it, the race between tabs is narrowed, not closed. Logout no longer reports success when it could not read or revoke the token, a retried logout does not touch a later login, logins started before a logout are cancelled in this and other tabs, and a tab that receives another tab's logout reports `logout` only after its own revocations have succeeded. Server-managed storage keeps a still-valid token across transient backend failures, gives every caller the newest of overlapping results, and revokes each tab's own bearer on logout; expired refresh results are refused.

## 2608.0.2

### Patch Changes

- 3577e8a: Code scanning fixes. `databrowser` no longer breaks on a link or query whose facet key is an `Object.prototype` name (`__proto__`, `constructor`, `toString`, ...). Trailing slashes, newlines and spaces are trimmed in linear time instead of with backtracking regular expressions.
- a4570b3: File checks and the reads or writes they guard go through one descriptor or one exclusive create, so they see the same file. The playground frame only loads an http(s) origin, and the worker ignores messages from a foreign origin. A callback spends its login transaction once, before reading the response. Copied ClimateClaw replies strip tags and comments until none are left.

## 2608.0.1

### Patch Changes

- a89f225: security.expectedIssuer accepts an http issuer on a loopback host, the same transport rule as every other configured URL
