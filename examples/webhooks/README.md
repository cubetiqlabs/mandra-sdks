# Hear what happens

Mandra posts events to your server: somebody joined, a role was given, an agent was approved.

Code: [Go](main.go) · [Node](main.ts) · [Rust](main.rs)

## Get a public address

Mandra cannot reach your localhost. Any tunnel will do, such as `cloudflared`, which needs no account for this:

```bash
cloudflared tunnel --url http://localhost:3003      # shows https://<words>.trycloudflare.com
```

## Run it

1. In the console, under **Webhooks**, add that address and choose the events. `*` is all of them. Copy the secret, which is shown once.
2. Start the server:

```bash
export MANDRA_WEBHOOK_SECRET=whsec_...
go run ./webhooks     # or: node webhooks/main.ts     or: cargo run --bin webhooks
```

3. Create a project in the console. The terminal shows `project.created`.

## How it works

- **Every message is signed.** `readWebhook` checks the signature over the raw body, and refuses messages older than five minutes. Read the body as bytes, before any JSON parser.
- **A message can come twice**, with the same id. Handle each id once.
- **Answer 2xx within five seconds.** Put slow work in a queue. Without a good answer Mandra tries again, for up to 24 hours.
- **The order is not certain.** Use the event's timestamp, or ask the API for the present state.

## For production

- Keep the ids in your database, and store each one together with what the event changed.
- When you replace the secret in the console, deploy the new one within a day: until then Mandra signs with both.
