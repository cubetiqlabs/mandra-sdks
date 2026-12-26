# Protect an API

An orders API that people, services and AI agents call. The other examples use it too.

Code: [Go](main.go) · [Node](main.ts) · [Rust](main.rs)

## Run it

After the [setup](../README.md#set-up-once):

```bash
go run ./api          # or: node api/main.ts          or: cargo run --bin api
```

```bash
curl -i localhost:3001/orders      # 401: there is no token
```

To call it with a token, run the [service](../service), the [website](../website) or the [agent](../agent).

| | Permission |
| --- | --- |
| `GET /orders` | `orders.read` |
| `POST /orders/{id}/refund` | `orders.refund`; from an agent, a person's approval as well |

## How it works

Every request answers three questions:

1. **Is the token good?** The verifier checks it on your server, against Mandra's public keys. That takes no call to Mandra.
2. **May the caller do this, right now?** `allows` asks Mandra. A role that somebody lost a second ago counts at once.
3. **Did a person approve it?** Only for a refund by an agent. The token has the approval's id and exactly what the person saw. The API compares the order and the amount, and accepts each approval once.

The API enforces the third, not the agent. An agent can be talked into things; your API cannot.

### Whose tokens it accepts

| Caller | Audience |
| --- | --- |
| People | The app they signed in to: `MANDRA_APP`, `MANDRA_CLI` |
| Services and agents | The project: `MANDRA_PROJECT` |

### What it answers

| | When |
| --- | --- |
| 401 | The token is missing, false or expired |
| 403 | The caller may not do this |
| 503 | Mandra did not answer. Nobody gets in on a guess |

## Set it up by hand

1. Create a role with `orders.read` and `orders.refund`, and give it to whoever may use the API.
2. Create a role with `permissions.read`, a service account for the API with that role, and a key. Put the key in `MANDRA_KEY`.
3. Put the ids of the organization, the project and the apps in `MANDRA_ORG`, `MANDRA_PROJECT`, `MANDRA_APP` and `MANDRA_CLI`.

## For production

- Record the approval's id in the same database transaction as the refund.
- Log the person and the agent. The subject is the person; the actor is who did it for them.
