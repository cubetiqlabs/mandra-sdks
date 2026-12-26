# Sign in from a command line

For a terminal, a television or a machine without a browser. The person signs in on any device that has one, such as their phone.

Code: [Go](main.go) · [Node](main.ts) · [Rust](main.rs)

## Run it

After the [setup](../README.md#set-up-once):

```bash
go run ./cli          # or: node cli/main.ts          or: cargo run --bin cli
```

```
Open https://mandra-staging.cubis.tech/device and enter BCDF-GHJK
Signed in as Sokha (usr_...)
```

## How it works

1. `startDevice` returns an address and a short code. Show both.
2. The person opens the address, enters the code and allows it.
3. `waitDevice` asks Mandra every few seconds until they do, and returns the same tokens as a website gets.

| Code | Meaning |
| --- | --- |
| `access_denied` | They said no |
| `expired_token` | Nobody entered the code within ten minutes. Offer to start again |

## Set it up by hand

In the console, under **Apps**, create a **native** app and switch on sign-in on a device. It needs no redirect address and has no secret. Put its id in `MANDRA_CLI`.

## For production

- To stay signed in, ask for `offline_access` and keep the refresh token in the system's keychain, not in a plain file.
- Show the code next to the address, even when you open the browser or show a QR code. The person compares it with the one on the page.
