// An AI agent that reads a person's orders for them, and refunds one only after
// they said yes to it.
import { type Acting, App, Machine, MandraError } from "@cubis/mandra"

const issuer = process.env.MANDRA_ISSUER ?? "https://mandra-staging.cubis.tech"
const shop = "http://localhost:3001"
const agent = new Machine({
  issuer,
  id: process.env.MANDRA_AGENT!,
  privateKey: process.env.MANDRA_AGENT_KEY,
})

const is = (error: unknown, code: string) =>
  error instanceof MandraError && error.code === code

async function call<T>(token: string, method: string, path: string) {
  const answer = await fetch(shop + path, {
    method,
    headers: { authorization: `Bearer ${token}` },
  })
  if (!answer.ok) throw new Error(`${answer.status} ${await answer.text()}`)
  return (await answer.json()) as T
}

/** Asks for the right to act for a person until they have allowed it. */
async function actFor(personToken: string): Promise<Acting> {
  for (let shown = false; ; shown = true) {
    try {
      return await agent.actFor(personToken, "orders.read")
    } catch (error) {
      if (!is(error, "consent_required")) throw error
      if (!shown) console.log(`Allow it at ${agent.allowUrl("orders.read")}`)
      await new Promise((next) => setTimeout(next, 3000))
    }
  }
}

// 1. The person signs in. In a product, your app does it and hands over the token.
const app = new App({ issuer, id: process.env.MANDRA_CLI! })
const device = await app.startDevice()
console.log(`Open ${device.verificationUri} and enter ${device.userCode}`)
const { person, accessToken } = await app.waitDevice(device)

// 2. The agent reads as them, with no more than they allowed.
const acting = await actFor(accessToken)
type Order = { id: string; item: string; amount: number }
const orders = await call<Order[]>(acting.accessToken, "GET", "/orders")
const order = orders[0]! // a real agent would let its model choose
console.log(`Found order ${order.id}: ${order.item}`)

// 3. It asks before it does something. The token that comes back is for this
//    refund only, and the API checks that.
const asked = await agent.ask({
  person: person!.id,
  scopes: ["orders.refund"],
  message: `Refund order ${order.id}, ${order.amount.toFixed(2)} USD`,
  details: [{ type: "refund", order: order.id, amount: order.amount }],
})
console.log(`Say yes or no at ${issuer}/account`)
try {
  const yes = await agent.answer(asked)
  await call(yes.accessToken, "POST", `/orders/${order.id}/refund`)
  console.log("Refunded.")
} catch (error) {
  if (is(error, "access_denied")) console.log("You said no. Nothing was done.")
  else if (is(error, "expired_token")) console.log("Nobody answered in time.")
  else throw error
}
