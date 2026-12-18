# @freva-org/ts-oidc-auth-client

Zero-dependency TypeScript browser client for
[py-oidc-auth](https://github.com/freva-org/py-oidc-auth) `auth/v2` servers, the
auth stack behind **freva-rest**: login, callback exchange, refresh with
rotation and logout, with the token storage chosen explicitly by you.

```
npm install @freva-org/ts-oidc-auth-client
```

The client class is `OidcAuthClient`. Its former name `PyOidcAuthClient` is
still exported as a deprecated alias and will be removed in a future major
release.

## Quickstart (single-page app, token per tab)

```ts
import { OidcAuthClient, MemoryStorage } from "@freva-org/ts-oidc-auth-client";

const auth = new OidcAuthClient({
  authBaseUrl: "https://www.freva.example/api/freva-nextgen/auth/v2",
  redirectUri: `${location.origin}/auth/callback`,
  storage: new MemoryStorage(),
  security: {
    // Origins besides the page and authBaseUrl that may receive the token.
    allowedResourceOrigins: ["https://www.freva.example"],
    // Providers such as Keycloak send `iss` on the callback; it must match.
    expectedIssuer: "https://sso.freva.example/realms/freva",
  },
});

async function bootstrap(): Promise<boolean> {
  if (auth.isCallbackUrl()) {
    await auth.handleCallback();
    const next = auth.consumeReturnPath();
    if (next) history.replaceState(null, "", next);
    return true;
  }
  if (await auth.getToken()) return true;
  auth.login({ next: location.pathname + location.search });
  return false; // navigating to the identity provider
}

if (await bootstrap()) {
  // Adds the Bearer token, refreshes it, retries one expired-token 401.
  const res = await auth.fetch("/api/freva-nextgen/databrowser/data-search?...");
}
```

`logout()` revokes the token at `POST {base}/revoke` and treats any failure,
including a 404, as an incomplete logout. py-oidc-auth does not serve `/revoke`
yet; until it does, set `security.acknowledgeUnsupportedRevocation: true`.

## Why `storage` is required

In broker mode the server issues **one JWT that is both the access token and
the refresh credential**, so wherever it is stored holds a long-lived
credential. The library has no default storage and never writes tokens to
`localStorage`; cross-tab messages carry metadata only.

## Storage modes

| Storage                                                    | Where the token lives                      | Tabs                        | Use it when                                             |
| ---------------------------------------------------------- | ------------------------------------------ | --------------------------- | ------------------------------------------------------- |
| `MemoryStorage`                                            | page memory                                | one token per tab           | a plain SPA, no backend (recommended)                   |
| `ServerManagedStorage` `transport: "bearer-from-endpoint"` | backend; the page gets short-lived bearers | one bearer per tab          | a backend holds the session and mints access tokens     |
| `ServerManagedStorage` `transport: "bff"`                  | backend only; requests are proxied         | no browser token            | every API call goes through your backend                |
| `CookieStorage` (from `/unsafe-compat`)                    | JavaScript-readable cookie                 | one token shared by tabs    | compatibility with freva-web's single-token cookie only |
| custom `TokenStorage`                                      | your choice                                | declare `lifecycleIdentity` | Electron, extensions, JupyterLab plugins                |

```ts
new ServerManagedStorage({
  transport: "bearer-from-endpoint",
  tokenEndpoint: "/api/auth/access-token",
  logoutEndpoint: "/api/auth/logout",
  csrf: { headerName: "X-CSRFToken", token: () => readCsrfCookie() },
});
```

- **bff** requires a CSRF strategy (`csrf`, or `acknowledgeNoCsrf: true`). In
  this mode `getToken()` resolves `null`, `refresh()` throws, and `login()`,
  `loginUrl()` and `handleCallback()` are unavailable in both server-managed
  modes: the backend completes the login.
- **`CookieStorage`** requires `acknowledgeBrokerSingleTokenContract: true`. A
  cookie written by JavaScript cannot be HttpOnly and is sent with every
  same-origin request, so it is never reported as healthy by `diagnose()`.
- **Custom storage** implements `load`, `save`, `clear` (optional `subscribe`)
  plus `kind`, `persistent` and, with cross-tab coordination on,
  `lifecycleIdentity`: `"per-tab"` or `"shared-credential"`.

## Behaviour

**Refresh.** `getToken()` refreshes 120 s before expiry (configurable), once per
page at a time; across tabs `navigator.locks` serialises it. Only a 401 from the
token endpoint ends the session; 429, 5xx and network errors keep a still-valid
token in use. `auth.fetch` retries a 401 once, only for an expired token or
`WWW-Authenticate: … error="invalid_token"`, and only with a token of the login
that sent the request. Bodies that are one-shot streams cannot be replayed; pass
`retryOn401: false` for streaming uploads. `mode: "no-cors"` is refused.

**Logout and recovery.** If a revocation or storage clear cannot be confirmed,
the client fails closed: token reads, authenticated requests and new logins are
refused, and `diagnose()` reports it. Calling `logout()` again retries every
outstanding revocation and releases the block when they succeed.

**Multiple tabs.** `logout()` is global across tabs on the same channel. Each
tab that receives it clears and revokes its own credential and emits `logout`
only after its revocations succeed (`session-cleared` comes first; a failure
emits `revocation-failed` and keeps that tab blocked). Closed tabs receive
nothing. A refresh the server rejects ends only that tab's session unless the
storage is `shared-credential`.

**Shared storage limits.** With a `shared-credential` storage, another tab can
replace the login while a request runs. Writes and clears compare with the
stored value first and hold one cross-tab lock where `navigator.locks` exists;
without it the race is narrowed, not closed. Broker tokens carry no session id,
so continuity between tabs is judged by issuer and subject (same account).

## Security options

Each acknowledgement emits a `security-warning` and makes `diagnose().ok` false.

| `security.*`                       | Effect                                                                           |
| ---------------------------------- | -------------------------------------------------------------------------------- |
| `allowedResourceOrigins`           | Extra origins that may receive the token (others throw `OriginNotAllowedError`). |
| `allowedRedirectUris`              | Exact-match allowlist for login redirects (default: `redirectUri`).              |
| `allowedPostLogoutRedirectUris`    | Exact-match allowlist for logout redirects.                                      |
| `expectedIssuer`                   | Required `iss` on the callback (RFC 9207).                                       |
| `requireLoginTransaction`          | Default true: a callback is accepted only in the tab that started the login.     |
| `loginTransactionTtlSeconds`       | Default 600.                                                                     |
| `warnOnBrowserReadableRefresh`     | Mutes the storage-kind warning only.                                             |
| `allowInsecureTransport`           | Acknowledgement: allow plain http.                                               |
| `acknowledgeNoBackendLogout`       | Acknowledgement: server-managed logout without a backend endpoint.               |
| `acknowledgeUnsupportedRevocation` | Acknowledgement: the server has no `POST /revoke`.                               |
| `acknowledgeNoRevocation`          | Acknowledgement: never revoke.                                                   |
| `acknowledgeNoLoginTransaction`    | Acknowledgement: required to turn off `requireLoginTransaction`.                 |
| `acknowledgeMissingIssuer`         | Acknowledgement: the provider omits `iss`.                                       |

All options are validated at runtime: a string `"false"` throws instead of
counting as true.

## Events, errors and diagnostics

Subscribe with `auth.on(handler)` or `onEvent` in the config. Events never carry
a token: `login-started`, `login-completed`, `token-refreshed`,
`session-expired`, `session-cleared`, `logout`, `refresh-failed`,
`storage-write-failed`, `session-clear-failed`, `revocation-failed`,
`security-warning` (with a `code`), `diagnose`.

Errors: `AuthError`, `NotAuthenticatedError`, `SessionExpiredError`,
`InvalidTokenResponseError`, `CallbackError`, `LoginTransactionError`,
`RefreshError`, `RevocationError`, `CsrfUnavailableError`,
`StorageContractError`, `OriginNotAllowedError`, `RedirectNotAllowedError`.

`await auth.diagnose()` reports configuration problems without touching stored
credentials (one unauthenticated JWKS request). `probeConnectivity()` makes a
credentialed check.

## Development

Node 22 or 24 (`.nvmrc` pins 24).

```
npm ci
npm run typecheck && npm run lint && npm test
npm run build              # dist/, needed by the browser suites
npm run browsers:install   # Playwright engines (no WebKit on macOS)
npm run test:browser       # real-browser suites
npm run check:bytes        # no control bytes in the sources
npm run check:mutations    # removing a security control must fail a test
npm run test:browser:strict  # release gate: Chromium, Firefox and WebKit
```

`test:browser:strict` refuses to run on macOS. Run it in CI or with Docker:

```bash
docker run --rm -it --init --ipc=host \
    -v "$PWD":/w -v /w/node_modules -v /w/dist -w /w \
    mcr.microsoft.com/playwright:v1.66.0-noble \
    bash -lc 'npm ci && npm run build && npm run test:browser:strict'
```

Releases use [Changesets](https://github.com/changesets/changesets): add one with
`npx changeset` in any PR that changes the package.

BSD-3-Clause.
