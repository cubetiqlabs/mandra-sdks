# Angkor Coffee

A small shop in three programs, to see Mandra work from end to end. People sign in to the website. An AI agent with an identity of its own finds orders for them, and pays nobody back before they say yes.

| | Runs on | With | Signs in with |
| --- | --- | --- | --- |
| [web](web) | :4000 | Next.js, `@cubis/mandra` | A person's sign-in |
| [api](api) | :4001 | Go, the Go SDK | A key that may only ask who may do what |
| [agent](agent) | :4002 | Node, `@cubis/mandra` | A key pair of its own; Mandra has the public half |

## Run it

You need Node 22.18, Go 1.25, and an account on Mandra's staging server, `https://mandra-staging.cubis.tech`, that owns an organization and has two-step verification on.

```bash
./install.sh
node setup.mjs      # asks for your email, password and code
./start.sh
```

`setup.mjs` makes the project **Angkor Coffee**, the roles, the website's app and both service accounts, and writes three `.env` files that git ignores. For another Mandra, set `MANDRA_ISSUER` before it.

Then open http://localhost:4000 and:

1. Sign in, and refund order 18 yourself.
2. Ask the helper: "Sokha wants the money back for the beans". It has to ask for your permission to read orders. Allow it in Mandra, and ask again.
3. It found order 17 and waits. Open Mandra, read exactly what it wants to do, and approve.
4. Sign out of the shop.

Signing out in Mandra signs you out of the shop too, once Mandra can reach it: run `setup.mjs` with `WEB_URL` set to a public address.

## What happens in step 3

```mermaid
sequenceDiagram
  actor You
  participant Web
  participant Agent
  participant Mandra
  participant API
  You->>Web: Refund the beans
  Web->>Agent: your words, your token
  Agent->>Mandra: act for you: orders.read
  Mandra-->>Agent: a token that names you and the agent
  Agent->>API: the orders
  Agent->>Mandra: ask you: refund order 17, $25.50
  Mandra->>You: Approve?
  You->>Mandra: Yes
  Mandra-->>Agent: a token for that refund
  Agent->>API: refund order 17
  API->>Mandra: may they, right now?
```

The API does not trust the agent, however it was talked into something. It refunds for an agent only with a token that carries your yes to that order and that amount, and takes each yes once. See [api/orders.go](api/orders.go).

## What to change for your own

- **A model.** The agent picks an order by matching words, so it runs without an account anywhere. Put your model into [agent/choose.ts](agent/choose.ts).
- **Storage.** Orders, sessions and tasks are in memory and gone after a restart.
- **Addresses.** Set `WEB_URL`, `API_URL` and `AGENT_URL` before `setup.mjs`. Away from your own computer, use https and pass the secrets as your platform does it.
