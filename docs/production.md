# Going to production

## Checklist

- [ ] Create one client of each kind per process and share it. They cache keys, tokens and connections.
- [ ] Keep the sign-in flow and refresh tokens on the server, or in an encrypted cookie that is `HttpOnly`, `Secure` and `SameSite=Lax`.
- [ ] Start a new session id after sign-in.
- [ ] Set the app's back-channel logout address and end the matching sessions.
- [ ] Replace the stored refresh token each time you refresh, and refresh once at a time per session.
- [ ] Return 503, not 401, when Mandra is unavailable.
- [ ] Log errors on the server only. Their text can explain why a token was refused.
- [ ] Handle each webhook id once. Verify the raw body, before any JSON parser.
- [ ] Synchronize the server's clock. Tokens allow 30 seconds of difference.

## Sign-out

An access token stays valid until it expires, at most ten minutes for a person. Choose what your application needs:

| | Noticed | Cost |
| --- | --- | --- |
| Nothing | When the token expires | None |
| Back-channel logout | Within seconds | One endpoint. End the sessions whose `session` matches |
| `introspect` | On the next request | A call to Mandra for each check |

## Errors

| Situation | Go | Node | Rust | Answer |
| --- | --- | --- | --- | --- |
| Token refused | `ErrInvalid` | `status` 401 | `Error::Invalid` | 401 |
| Mandra unavailable | `ErrUnavailable` | `status` 503 | `is_unavailable()` | 503 |
| Refused by Mandra | `IsCode(err, ...)` | `code` | `code()` | Depends on the code |

Codes to handle:

| Code | Meaning |
| --- | --- |
| `invalid_grant` | The refresh token or sign-in has ended. Sign in again |
| `login_required` | A silent sign-in (`prompt=none`) needs the person |
| `consent_required` | The person has not allowed this agent yet |
| `access_denied` | The person said no |
| `expired_token` | Nobody answered in time |

## When Mandra is down

- **Token validation** continues with cached keys, for up to 24 hours after the last refresh.
- **Machine tokens** in the cache are used until they expire.
- **Permission checks, sign-in and refresh** fail with the unavailable error. A failure never counts as permission.

Calls time out after ten seconds and are not retried, so that your own retry policy decides. Waiting for a device sign-in or an approval does continue through an outage.

## What the SDKs check

- **Tokens**: ES256 only, with a key from the issuer; `iss`, `aud`, `exp`, `nbf`, and that it is an access token. ID tokens and logout tokens are not accepted in its place.
- **Sign-in**: PKCE S256, `state`, `nonce`, and `iss` in the answer.
- **Transport**: `https` only, except on localhost. Redirects are not followed, and answers are limited to 8 MB.
- **Keys**: refreshed every hour. An unknown key id triggers at most one fetch every ten seconds.
- **Webhooks**: HMAC-SHA256 in constant time, and at most five minutes old.
- **Secrets**: left out of string and debug output.

For a proxy or a private certificate authority, pass your own HTTP client: `UseClient` in Go, `fetch` in Node, `configure` in Rust.
