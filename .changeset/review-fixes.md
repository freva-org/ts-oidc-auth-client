---
"@freva-org/ts-oidc-auth-client": patch
---

`auth.fetch` delivers request bodies unchanged in Chromium, Firefox and WebKit (they were lost or rejected), accepts `Request` objects from same-origin iframes, and refuses `mode: "no-cors"`. A 401 retry only resends with a token of the login that sent the request, and a refresh only saves or clears shared storage that still holds the token it started from; without `navigator.locks` this narrows the race between tabs rather than closing it. Logout no longer reports success when it could not read the token, cancels logins started before it in this and other tabs, and a peer tab reports logout only after revoking its own credential. Server-managed storage keeps a still-valid token across transient backend failures, and expired refresh results are refused.
