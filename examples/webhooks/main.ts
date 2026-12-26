// Hears what happens in your organization, such as somebody who joined.
import { createServer } from "node:http"
import { buffer } from "node:stream/consumers"
import { MandraError, readWebhook } from "@cubis/mandra"

const secret = process.env.MANDRA_WEBHOOK_SECRET!
const seen = new Set<string>() // in a database, for at least a day

createServer(async (req, res) => {
  if (req.method !== "POST") return void res.writeHead(405).end()
  // The signature is over the bytes as they came: no JSON parser before this.
  const body = await buffer(req)
  try {
    const headers = new Headers(req.headers as Record<string, string>)
    const event = readWebhook(secret, headers, body)
    if (!seen.has(event.id)) {
      seen.add(event.id) // it can come twice
      console.log(event.type, event.data)
    }
    res.writeHead(204).end() // within 5 seconds: leave slow work for later
  } catch (error) {
    console.error(error)
    res.writeHead(error instanceof MandraError ? 400 : 500).end()
  }
}).listen(3003, "localhost", () => console.log("http://localhost:3003"))
