# Getting started

You need a Mandra server and an account that may create apps. `https://id.example.com` stands for your server's address, the **issuer**, throughout.

## 1. Create an app

In the console, create a project and then an app in it:

| Type | For | Secret |
| --- | --- | --- |
| **web** | A site with a server | Yes |
| **native** | A mobile, desktop or command line app | No |

Add the redirect address your app handles, for example `http://localhost:3000/callback`. It is compared character by character.

Pass the settings to your server as environment variables, and keep the secret out of the repository:

```bash
MANDRA_ISSUER=https://id.example.com
MANDRA_APP=app_...
MANDRA_SECRET=...
```

## 2. Sign somebody in

A sign-in has two requests. The first creates a **flow** and redirects the browser to Mandra; the second receives the answer.

1. `/login`: call `signIn`, store the flow in the browser's session, redirect to its URL.
2. `/callback`: take the flow out of the session and pass it to `finish` with the request's query.

`finish` checks the state, issuer, nonce and ID token, and returns the person. Then start a new session, and use the person's `id` (`usr_...`) as the key in your database. Email addresses change; ids do not.

Complete programs, sign-out included: [Go](../packages/go/examples/server/main.go), [Node](../packages/node/examples/server.ts), [Rust](../packages/rust/examples/server.rs). Run one with the variables above.

## 3. Protect an API

Create one `Verifier` for the process, with the issuer and the **audiences** to accept:

| Callers | Audience |
| --- | --- |
| People who signed in to an app | The app's id, `app_...` |
| Service accounts and agents | The project's id, `prj_...` |

Name the scope each route needs. The middleware answers 401 without a valid token, 403 without the scope, and 503 when Mandra's keys cannot be read. Your handler gets the caller's claims.

## 4. Check a permission

Scopes say what a token may be used for. What the person's roles allow **right now** is a separate question, and a role change counts at once:

1. In the console, create a service account with a role that has `permissions.read`, and a key for it.
2. Create an `API` with the organization's id and that key.
3. Call `allows` with the caller's claims before the action.

Use `allows` for whoever sent a token: it holds agents and services to their token's scopes as well. `can` looks only at roles.

## Without a browser

For a terminal or a television, switch on device sign-in for the app. Call `startDevice`, show the person the address and the code, then call `waitDevice`. Examples: [Go](../packages/go/examples/device/main.go), [Node](../packages/node/examples/device.ts), [Rust](../packages/rust/examples/device.rs).

## Next

The [Go](../packages/go), [Node](../packages/node) and [Rust](../packages/rust) pages show each call. Read [going to production](production.md) before you launch.
