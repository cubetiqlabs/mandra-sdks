/* Makes everything the examples need in Mandra, and writes it to .env. Run it
   again at any time: it finds what is there, and only gives out new secrets.
     node setup.mjs */
import { newOwnKey } from "@cubis/mandra"
import { openConsole, writeEnv } from "./console.mjs"

const { org, make, find, give } = await openConsole()
const project_id = await find("/projects", { name: "SDK examples" })

// Two roles: what people, services and agents may do with orders, and what an
// API may ask Mandra.
const orders = await find("/roles", {
  name: "example-orders",
  permissions: ["orders.read", "orders.refund"],
})
const asks = await find("/roles", {
  name: "example-api",
  permissions: ["permissions.read", "keys.read"],
})

const website = await find("/apps", {
  project_id,
  type: "web",
  name: "Example website",
  redirect_uris: ["http://localhost:3000/callback"],
  post_logout_redirect_uris: ["http://localhost:3000"],
  scopes: ["openid", "profile", "email", "offline_access"],
})
const { secret } = await make(`/apps/${website}/secrets`, { name: "example" })
const cli = await find("/apps", {
  project_id,
  type: "native",
  name: "Example command line tool",
  device_login: true,
  scopes: ["openid", "profile", "email"],
})

/** A service account or an agent, and what it signs in with. */
async function account(body, role, key) {
  const id = await find("/service-accounts", { project_id, ...body })
  await give(id, role, project_id)
  const made = await make(`/service-accounts/${id}/keys`, {
    name: "example",
    ...key,
  })
  return { id, key: made.secret }
}
const all = { scopes: ["*"] }
const api = await account({ name: "Example API" }, asks, all)
const customer = await account({ name: "Example customer" }, orders, {
  scopes: ["orders.read"],
})
// These two have a key pair of their own. Mandra gets the public halves only.
const serviceKey = newOwnKey()
const service = await account({ name: "Example service" }, orders, {
  ...all,
  public_key: serviceKey.publicKey,
})
const agentKey = newOwnKey()
const agent = await account(
  {
    name: "Example agent",
    kind: "agent",
    purpose: "Finds an order and refunds it, once you say yes",
  },
  orders,
  { ...all, public_key: agentKey.publicKey }
)

writeEnv(new URL(".env", import.meta.url), {
  MANDRA_ORG: org.id,
  MANDRA_PROJECT: project_id,
  MANDRA_APP: website,
  MANDRA_SECRET: secret,
  MANDRA_CLI: cli,
  MANDRA_KEY: api.key,
  MANDRA_SERVICE: service.id,
  MANDRA_SERVICE_KEY: serviceKey.privateKey,
  MANDRA_AGENT: agent.id,
  MANDRA_AGENT_KEY: agentKey.privateKey,
  CUSTOMER_KEY: customer.key,
})
console.log(`Made the project "SDK examples" in ${org.name}, and wrote .env`)
console.log("Now run: source .env")
