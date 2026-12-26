# Sign people in to a website

A server-side website with four pages: sign in, home, orders and sign out.

Code: [Go](main.go) · [Node](main.ts) · [Rust](main.rs)

## Run it

After the [setup](../README.md#set-up-once), in two terminals:

```bash
go run ./api          # or: node api/main.ts          or: cargo run --bin api
go run ./website      # or: node website/main.ts      or: cargo run --bin website
```

Open http://localhost:3000 and sign in. **Orders** calls the API with your access token.

## How it works

1. `/login` calls `signIn`. It returns a **flow** to keep, and an address to send the browser to.
2. Mandra signs the person in and sends the browser back to `/callback`.
3. `/callback` passes the flow and the request's query to `finish`, which checks everything and returns the tokens and the person.
4. The site starts its own session. The tokens stay on the server; the browser has only a random cookie.

**Staying signed in.** An access token lasts ten minutes. With the scope `offline_access` you also get a refresh token. The site refreshes one minute early, and never twice at once, because a refresh token works once. `invalid_grant` means that the sign-in has ended: send the person to `/login`.

**Signing out.** `/logout` ends the site's session, then sends the browser to Mandra to end the one there. When somebody signs out elsewhere, Mandra posts to `/signed-out`, and the site ends the sessions of that sign-in.

## Set it up by hand

In the console, under **Apps**, create a **web** app:

| | |
| --- | --- |
| Redirect address | `http://localhost:3000/callback` |
| After sign-out | `http://localhost:3000` |
| Scopes | `openid`, `profile`, `email`, `offline_access` |
| Sign-out address | `https://<your site>/signed-out`, once the site is on the internet |

Put its id in `MANDRA_APP` and its secret in `MANDRA_SECRET`.

## For production

- Use https, and add `Secure` to the cookies.
- Keep sessions in a database or cache that all your servers share. Encrypt the refresh tokens.
- Use the person's `id` (`usr_...`) as the key in your own tables. Email addresses change.
- Give flows an end, such as ten minutes, so that unfinished sign-ins do not pile up.
