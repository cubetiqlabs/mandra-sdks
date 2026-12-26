# Let an AI agent act for a person

An agent reads somebody's orders for them, and refunds one only after they said yes to that refund. It has a name and a key of its own, so your logs always show who did what.

Code: [Go](main.go) · [Node](main.ts) · [Rust](main.rs)

## Run it

After the [setup](../README.md#set-up-once), in two terminals:

```bash
go run ./api          # or: node api/main.ts          or: cargo run --bin api
go run ./agent        # or: node agent/main.ts        or: cargo run --bin agent
```

1. Sign in with the code it shows.
2. The first time, open the link and allow the agent to read your orders.
3. It finds order 17 and asks for the refund. Read the request in your Mandra account and approve it, or refuse.

The API logs `refund 17 for usr_... by sa_...`. Restart the API to try again.

## How it works

```mermaid
sequenceDiagram
  actor Person
  participant Agent
  participant Mandra
  participant API
  Agent->>Mandra: actFor: read orders for this person
  Mandra-->>Agent: consent_required (the first time)
  Person->>Mandra: Allow
  Mandra-->>Agent: a token that names both
  Agent->>API: GET /orders
  Agent->>Mandra: ask: refund order 17, 25.50 USD
  Mandra->>Person: Approve?
  Person->>Mandra: Yes
  Mandra-->>Agent: a token for that refund only
  Agent->>API: POST /orders/17/refund
```

- **`actFor`** gives the agent no more than the person has, the agent has, and the person allowed: whatever is in all three.
- **`ask`** is for what costs money or cannot be undone. `message` is what the person reads. `details` is the same action for your [API](../api) to compare.
- **The person's yes is not in the agent's hands.** The API accepts it for one order and one amount, once.

| Code | Meaning |
| --- | --- |
| `consent_required` | The person has not allowed this agent yet. Send them to `allowUrl` |
| `access_denied` | They said no |
| `expired_token` | They did not answer in time |

## Set it up by hand

1. Create an **agent** with a purpose. People see it when they decide. You answer for it.
2. Give it a role with `orders.read` and `orders.refund` in the project.
3. Add the public half of a key pair under its **Keys**, and keep the private half in `MANDRA_AGENT_KEY`.
4. The app that people sign in to must be in the same project.

## For production

- Let your model choose the order. Do not let it write the `details`: build them from your own data.
- Your app signs the person in and passes on the access token, as in the [shop](../shop).
- An answer can take hours. Save what `ask` returned, and call `answer` with it after a restart.
