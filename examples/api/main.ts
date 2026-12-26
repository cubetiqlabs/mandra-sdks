// An orders API. It takes tokens of people, services and agents, asks Mandra
// what the caller may do right now, and refunds for an agent only with a
// person's yes to that very refund.
import { createServer, type IncomingMessage } from "node:http"
import { API, type Claims, MandraError, Verifier } from "@cubis/mandra"

const issuer = process.env.MANDRA_ISSUER ?? "https://mandra-staging.cubis.tech"
const project = process.env.MANDRA_PROJECT!
// People's tokens are for the app they signed in to; those of services and
// agents are for the project.
const auth = new Verifier({
  issuer,
  audiences: [process.env.MANDRA_APP!, process.env.MANDRA_CLI!, project],
})
const mandra = new API({
  issuer,
  org: process.env.MANDRA_ORG!,
  key: process.env.MANDRA_KEY!,
})

const orders = [
  { id: "17", item: "Mondulkiri beans, 1 kg", amount: 25.5, refunded: false },
  { id: "18", item: "Iced latte, six cans", amount: 9, refunded: false },
]
const used = new Set<string>() // approvals; in a database, next to the refund

/** Whether a person said yes to this refund. Mandra signed what they saw. */
function approved(caller: Claims, order: (typeof orders)[number]) {
  const [seen, ...more] = caller.details ?? []
  return (
    !!caller.approval &&
    !used.has(caller.approval) &&
    more.length === 0 &&
    seen?.type === "refund" &&
    seen.order === order.id &&
    seen.amount === order.amount
  )
}

function refund(caller: Claims, id: string): [number, unknown] {
  const order = orders.find((o) => o.id === id)
  if (!order) return [404, { error: "there is no such order" }]
  if (order.refunded) return [409, { error: "it was refunded before" }]
  if (caller.agent) {
    if (!approved(caller, order))
      return [403, { error: "an agent needs a person's yes to this refund" }]
    used.add(caller.approval!)
  }
  order.refunded = true
  // Log both: who it was for, and who did it.
  console.log(`refund ${id} for ${caller.subject} by ${caller.actor || "them"}`)
  return [200, order]
}

async function answer(req: IncomingMessage): Promise<[number, unknown]> {
  const [, id] = /^\/orders\/(\w+)\/refund$/.exec(req.url!) ?? []
  const list = req.method === "GET" && req.url === "/orders"
  if (!list && !(req.method === "POST" && id)) return [404, {}]

  const headers = new Headers({
    authorization: req.headers.authorization ?? "",
  })
  const caller = await auth.guard({ headers })
  const permission = list ? "orders.read" : "orders.refund"
  if (!(await mandra.allows(caller, permission, { project })))
    return [403, { error: `that takes ${permission}` }]
  return list ? [200, orders] : refund(caller, id!)
}

createServer(async (req, res) => {
  try {
    const [status, body] = await answer(req)
    res.writeHead(status, { "content-type": "application/json" })
    res.end(JSON.stringify(body))
  } catch (error) {
    console.error(error)
    // 401 for a bad token, 503 when Mandra did not answer.
    const out = error instanceof MandraError ? error.response() : undefined
    if (out) res.setHeaders(out.headers)
    res.writeHead(out?.status ?? 500).end()
  }
}).listen(3001, "localhost", () => console.log("http://localhost:3001/orders"))
