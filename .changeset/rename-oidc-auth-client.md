---
"@freva-org/ts-oidc-auth-client": minor
---

Rename `PyOidcAuthClient` to `OidcAuthClient`. `PyOidcAuthClient` stays exported as a deprecated alias of the same class, so existing code keeps working. Console warnings are now prefixed `[ts-oidc-auth-client]` instead of `[py-oidc-auth]`.
