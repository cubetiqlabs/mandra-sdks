// An API that customers call with an API key which they got from Mandra.
import { createServer } from "node:http"
import { API, MandraError } from "@cubis/mandra"

const permission = "orders.read"
const project = process.env.MANDRA_PROJECT!
const mandra = new API({
  issuer: process.env.MANDRA_ISSUER ?? "https://mandra-staging.cubis.tech",
  org: process.env.MANDRA_ORG!,
  key: process.env.MANDRA_KEY!, // this server's own
})

createServer(async (req, res) => {
  try {
    const key = await mandra.verifyKey(String(req.headers["x-api-key"] ?? ""))
    if (!key.valid) return void res.writeHead(401).end("Unknown key.\n")
    if (key.project_id !== project)
      return void res.writeHead(403).end("This key is for another project.\n")
    // Both count: what the key is for, and what its owner may do right now.
    const holds = key.scopes?.some((s) => s === "*" || s === permission)
    const owner = key.service_account_id!
    if (!holds || !(await mandra.can(owner, permission, { project })))
      return void res.writeHead(403).end(`That takes ${permission}.\n`)
    res.end(`Hello, ${owner}.\n`)
  } catch (error) {
    console.error(error)
    // Mandra did not answer, so nothing is known about the key.
    res.writeHead(error instanceof MandraError ? 503 : 500).end()
  }
}).listen(3002, "localhost", () => console.log("http://localhost:3002"))
