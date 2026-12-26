// A service that signs in as itself, with a key pair of its own, and calls the
// orders API.
import { Machine } from "@cubis/mandra"

const service = new Machine({
  issuer: process.env.MANDRA_ISSUER ?? "https://mandra-staging.cubis.tech",
  id: process.env.MANDRA_SERVICE!,
  privateKey: process.env.MANDRA_SERVICE_KEY, // never sent; Mandra has the public half
})

// Ask for the token each time: it is kept, and renewed when needed.
const token = await service.token({ scopes: ["orders.read"] })
const answer = await fetch("http://localhost:3001/orders", {
  headers: { authorization: `Bearer ${token}` },
})
console.log(answer.status, await answer.text())
