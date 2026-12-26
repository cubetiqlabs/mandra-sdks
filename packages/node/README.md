# Mandra for Node

Sign people in with [Mandra](https://github.com/cubetiqlabs/mandra-sdks), check its tokens, and call it from a JavaScript or TypeScript server.

```bash
npm install @cubis/mandra
```

## Protect an API

```ts
import { Verifier } from "@cubis/mandra"

const auth = new Verifier({
  issuer: "https://id.example.com",
  audiences: ["app_...", "prj_..."],
})

// Express, Connect and node:http
app.get("/orders", auth.middleware("orders.read"), (req, res) =>
  res.json(ordersOf(req.mandra.subject))
)

// Anything with a Request: Hono, Next.js, Remix
const caller = await auth.guard(request, "orders.read") // caller.subject, caller.agent, caller.scopes
```

`guard` throws a `MandraError`; return its `response()`. Give the app's id to accept people, and the project's id to accept service accounts.
For an MCP tool, set `tool: { uri, scopes }` and serve `metadata()` at `metadataPath`.

## Sign people in

```ts
import { App } from "@cubis/mandra"

const mandra = new App({
  issuer: "https://id.example.com",
  id: "app_...",
  secret,
})

const { url, flow } = mandra.signIn({
  redirectUri: "https://shop.example.com/callback",
})
// Keep flow in the session, and send the browser to url. Back at the callback:
const { person, accessToken } = await mandra.finish(flow, request.url)
// person.id never changes: use it as your key.
```

On a device without a browser:

```ts
const device = await mandra.startDevice()
console.log(`Open ${device.verificationUri} and enter ${device.userCode}`)
const tokens = await mandra.waitDevice(device)
```

## Services and agents

```ts
import { Machine } from "@cubis/mandra"

const agent = new Machine({
  issuer: "https://id.example.com",
  id: "sa_...",
  key,
})

const token = await agent.token() // kept, and renewed when needed

const acting = await agent.actFor(personToken, "orders.read")
// The code consent_required: send the person to agent.allowUrl("orders.read").

const asked = await agent.ask({
  person: "usr_...",
  scopes: ["orders.refund"],
  message: "Refund order 17, 25.50 USD",
  details: [{ type: "refund", order: "17" }],
})
const yes = await agent.answer(asked)
```

An agent does best with a key pair of its own. The private key is never sent, and Mandra has only the public half:

```ts
import { newOwnKey } from "@cubis/mandra"

const { privateKey, publicKey } = newOwnKey() // once: keep the first as a secret, and add the second in Mandra
const agent = new Machine({
  issuer: "https://id.example.com",
  id: "sa_...",
  privateKey,
})
```

Give `platformToken` instead of `key` to use the token that GitHub Actions, Kubernetes or a cloud gives, so there is no key to store.

## Permissions, keys and webhooks

```ts
import { API, readWebhook } from "@cubis/mandra"

const api = new API({ issuer: "https://id.example.com", org: "org_...", key })

await api.allows(caller, "orders.cancel", { project: "prj_..." })
await api.verifyKey(sent) // check valid
for await (const member of api.list("/members")) console.log(member)

const event = readWebhook(secret, request.headers, rawBody) // handle each event.id once
```

## Errors

Everything throws a `MandraError`. `status` is 401 when somebody is refused and 503 when Mandra did not answer. `code` is a word to act on, such as `invalid_grant`: the person has to sign in again.

More: [guides](https://github.com/cubetiqlabs/mandra-sdks#documentation), [a website](https://github.com/cubetiqlabs/mandra-sdks/blob/main/packages/node/examples/server.ts) and [a command line tool](https://github.com/cubetiqlabs/mandra-sdks/blob/main/packages/node/examples/device.ts). MIT
