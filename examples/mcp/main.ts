// An MCP server for AI assistants. They sign their person in with Mandra, and
// get a token that works here and nowhere else.
import { createServer } from "node:http"
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js"
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js"
import { type Claims, MandraError, Verifier } from "@cubis/mandra"
import { z } from "zod"

const uri = process.env.MCP_URL! // its public address, as the console has it
const auth = new Verifier({
  issuer: process.env.MANDRA_ISSUER ?? "https://mandra-staging.cubis.tech",
  tool: { uri, scopes: ["orders.read"] },
})

/** The tools, for one caller. */
function serverFor(caller: Claims) {
  const server = new McpServer({ name: "orders", version: "1.0.0" })
  server.registerTool(
    "find_order",
    {
      description: "Finds an order by its number",
      inputSchema: { id: z.string() },
      annotations: { readOnlyHint: true },
    },
    async ({ id }) => {
      console.log(`find_order ${id} for ${caller.subject} by ${caller.client}`)
      const text = id === "17" ? "Mondulkiri beans, 25.50 USD" : "Not found."
      return { content: [{ type: "text", text }] }
    }
  )
  return server
}

createServer(async (req, res) => {
  const path = new URL(req.url!, uri).pathname
  // Where an assistant learns who signs people in. Anybody may read it.
  if (path === auth.metadataPath) {
    res.writeHead(200, { "content-type": "application/json" })
    return void res.end(JSON.stringify(auth.metadata()))
  }
  if (path !== new URL(uri).pathname) return void res.writeHead(404).end()
  try {
    const headers = new Headers({
      authorization: req.headers.authorization ?? "",
    })
    const caller = await auth.guard({ headers }, "orders.read")
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined, // no sessions: each request has its token
    })
    await serverFor(caller).connect(transport)
    await transport.handleRequest(req, res)
  } catch (error) {
    console.error(error)
    // The 401 names the address above, so the assistant knows what to do.
    const out = error instanceof MandraError ? error.response() : undefined
    if (out) res.setHeaders(out.headers)
    res.writeHead(out?.status ?? 500).end()
  }
}).listen(3004, "localhost", () => console.log(`MCP server for ${uri}`))
