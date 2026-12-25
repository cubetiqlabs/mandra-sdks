/* A website that people sign in to with Mandra, and an API that takes its
   tokens. Sessions are kept in memory here: use your own store.
     MANDRA_ISSUER=https://... MANDRA_APP=app_... MANDRA_SECRET=... node examples/server.ts
   In Mandra, give the app the redirect address http://localhost:3000/callback. */
import { randomBytes } from "node:crypto"
import { createServer, type IncomingMessage } from "node:http"
import { text } from "node:stream/consumers"
import { App, type Flow, type Person, Verifier } from "../src/index.ts"

const base = "http://localhost:3000"
const issuer = process.env.MANDRA_ISSUER!
const id = process.env.MANDRA_APP!
const app = new App({ issuer, id, secret: process.env.MANDRA_SECRET })
const auth = new Verifier({ issuer, audiences: [id] })

type Session = { flow?: Flow; person?: Person; idToken?: string }
const sessions = new Map<string, Session>()

const start = (session: Session) => {
  const key = randomBytes(32).toString("base64url")
  sessions.set(key, session)
  const secure = base.startsWith("https:") ? "; Secure" : ""
  return {
    "set-cookie": `session=${key}; Path=/; HttpOnly; SameSite=Lax${secure}`,
  }
}
const keyOf = (req: IncomingMessage) =>
  /(?:^|; )session=([\w-]+)/.exec(req.headers.cookie ?? "")?.[1] ?? ""

const routes: Record<string, (req: IncomingMessage) => Promise<Response>> = {
  "GET /": async (req) => {
    const person = sessions.get(keyOf(req))?.person
    return new Response(
      person
        ? `Hello, ${person.id}. <form method="post" action="/logout"><button>Sign out</button></form>`
        : `<a href="/login">Sign in</a>`,
      { headers: { "content-type": "text/html; charset=utf-8" } }
    )
  },
  "GET /login": async () => {
    const { url, flow } = app.signIn({ redirectUri: `${base}/callback` })
    return new Response(null, {
      status: 303,
      headers: { ...start({ flow }), location: url },
    })
  },
  "GET /callback": async (req) => {
    const flow = sessions.get(keyOf(req))?.flow
    // A flow is good once, and a signed-in session gets a new id.
    sessions.delete(keyOf(req))
    try {
      const { person, idToken } = await app.finish(
        flow,
        new URL(req.url!, base)
      )
      return new Response(null, {
        status: 303,
        headers: { ...start({ person, idToken }), location: "/" },
      })
    } catch (error) {
      console.error(error)
      return new Response("The sign-in did not work. Please try again.", {
        status: 400,
      })
    }
  },
  "POST /logout": async (req) => {
    const idToken = sessions.get(keyOf(req))?.idToken
    sessions.delete(keyOf(req))
    return new Response(null, {
      status: 303,
      headers: { location: app.signOutUrl(idToken) },
    })
  },
  // Mandra posts here when somebody signs out: the app's sign-out address.
  "POST /signed-out": async (req) => {
    const form = new URLSearchParams(await text(req))
    const out = await auth.signedOut(form.get("logout_token") ?? "")
    for (const [key, { person }] of sessions)
      if (person?.session === out.session) sessions.delete(key)
    return new Response(null, { status: 204 })
  },
  // An API: Authorization: Bearer <access token>.
  "GET /api/me": async (req) => {
    const headers = new Headers({
      authorization: req.headers.authorization ?? "",
    })
    const caller = await auth.guard({ headers }, "openid")
    return new Response(caller.subject)
  },
}

createServer(async (req, res) => {
  const route = routes[`${req.method} ${new URL(req.url!, base).pathname}`]
  const answer = route
    ? await route(req).catch((error) => {
        console.error(error)
        return (
          error.response?.() ??
          new Response("Something went wrong.", { status: 500 })
        )
      })
    : new Response("Not found.", { status: 404 })
  res.writeHead(answer.status, Object.fromEntries(answer.headers))
  res.end(await answer.text())
}).listen(3000, "localhost", () => console.log(`Open ${base}`))
