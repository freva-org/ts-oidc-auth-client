---
"@freva-org/ts-oidc-auth-client": patch
---

Fix request bodies sent through `auth.fetch` (they failed in Chromium, arrived empty in Firefox and were rejected by WebKit) and refuse `mode: "no-cors"`. Refresh recovery no longer switches to another account's or an older stored token, and a refresh from an ended session can no longer clear a new one. Logout reports failure when the token could not be read, ends pending logins, and per-tab peers revoke their own credentials. Late userinfo responses and token pulls after logout are discarded, timeouts cover response bodies, the callback URL is cleaned under a cross-origin `<base>`, and the JWKS probe sends no cookies.
