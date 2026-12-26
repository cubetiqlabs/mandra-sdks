# Call an API as a service

A scheduled job or a backend that calls the [API](../api) as itself. It signs in with its own key pair, so there is no shared secret to leak.

Code: [Go](main.go) · [Node](main.ts) · [Rust](main.rs)

## Run it

After the [setup](../README.md#set-up-once), in two terminals:

```bash
go run ./api          # or: node api/main.ts          or: cargo run --bin api
go run ./service      # or: node service/main.ts      or: cargo run --bin service
```

```
200 [{"id":"17","item":"Mondulkiri beans, 1 kg", ...}]
```

## How it works

1. The service signs a short statement with its private key. Mandra has only the public half.
2. Mandra checks it and returns an access token for ten minutes, with the scopes asked for.
3. `token` keeps the access token and renews it in time. Call it for every request, and share one `Machine` in the whole program.

## Without any key

GitHub Actions, Kubernetes and the clouds can vouch for what runs on them. Then there is nothing to store. In GitHub Actions with Node:

```yaml
permissions:
  id-token: write # lets the job ask GitHub for its own token
```

```ts
const service = new Machine({
  issuer: "https://mandra-staging.cubis.tech",
  id: "sa_...",
  platformToken: async () => {
    const { ACTIONS_ID_TOKEN_REQUEST_URL: url, ACTIONS_ID_TOKEN_REQUEST_TOKEN: token } = process.env
    const answer = await fetch(`${url}&audience=https://mandra-staging.cubis.tech`, {
      headers: { authorization: `Bearer ${token}` },
    })
    return (await answer.json()).value
  },
})
```

In the console, under the service account's **Keys**, add the platform with the issuer `https://token.actions.githubusercontent.com` and the job's subject. In Go use `NewMachineWithoutKey`, in Rust `Machine::without_key`.

## Set it up by hand

1. Create a service account and give it a role with `orders.read` in the project.
2. Make a key pair with the SDK: `newOwnKey()`, `mandra.NewOwnKey()` or `OwnKey::generate()`.
3. Add the public half under the account's **Keys**. Keep the private half in `MANDRA_SERVICE_KEY`.

## For production

- Give each service an account of its own, with only the permissions it needs.
- Keep the private key in your platform's secret store. To replace it, add the new public key, deploy, and then revoke the old one.
