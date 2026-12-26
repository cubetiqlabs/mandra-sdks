# Accept API keys from customers

Some customers want one key in one header. Mandra makes, limits, replaces and revokes the keys; your API asks whether one is good.

Code: [Go](main.go) · [Node](main.ts) · [Rust](main.rs)

## Run it

After the [setup](../README.md#set-up-once):

```bash
go run ./keys         # or: node keys/main.ts         or: cargo run --bin keys
```

```bash
curl localhost:3002 -H "X-API-Key: $CUSTOMER_KEY"      # Hello, sa_...
curl localhost:3002 -H "X-API-Key: something-else"     # Unknown key.
```

Revoke the key of **Example customer** in the console and call again: it stops at once.

## How it works

1. `verifyKey` asks Mandra about the key: whether it is valid, whose it is, and what it is for.
2. The API checks the project, so that a key for another product does not work here.
3. It checks the key's scopes, and with `can` that its owner still has the permission. Both must allow it.

When Mandra does not answer, the API says 503. It never lets a key in unchecked.

## Set it up by hand

1. For each customer, create a service account in the project, with a role that has `orders.read`.
2. Create a key for it with the scope `orders.read`. Mandra shows it once: give it to the customer.
3. Your API's own key, `MANDRA_KEY`, needs a role with `keys.read` and `permissions.read`.

## For production

- Each request makes two calls to Mandra. For a busy API, let customers exchange their key for an access token, which your API checks by itself: see [service](../service) and [api](../api).
- Never log the key. Log the `key_id`.
