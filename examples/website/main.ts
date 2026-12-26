// A website that people sign in to. It stays signed in, calls the orders API
// for the person, and signs them out everywhere. Sessions are in memory: use
// your own store.
import { randomBytes } from "node:crypto"
import { createServer, type IncomingMessage } from "node:http"
import { text } from "node:stream/consumers"
import {
  App,
  type Flow,
  MandraError,
  type Person,
  type Tokens,
  Verifier,
} from "@cubis/mandra"

const issuer = process.env.MANDRA_ISSUER ?? "https://mandra-staging.cubis.tech"
const id = process.env.MANDRA_APP!
const site = "http://localhost:3000"
const app = new App({ issuer, id, secret: process.env.MANDRA_SECRET })
const auth = new Verifier({ issuer, audiences: [id] })

type SignedIn = {
  person: Person
  name: string
  tokens: Tokens
  refreshing?: Promise<void>
}
const flows = new Map<string, Flow>() // sign-ins that have begun
const sessions = new Map<string, SignedIn>()

/** An access token for this person, renewed a minute before it ends. */
async function accessToken(session: SignedIn) {
  const { expires, refreshToken } = session.tokens
  if (refreshToken && expires.getTime() < Date.now() + 60_000) {
    // A refresh token works once, so requests at the same time share one refresh.
    session.refreshing ??= app
      .refresh(refreshToken)
      .then((next) => {
        const { idToken } = session.tokens // a refresh may bring none
        session.tokens = { ...next, idToken: next.idToken || idToken }
      })
      .finally(() => (session.refreshing = undefined))
    await session.refreshing
  }
  return session.tokens.accessToken
}

const cookie = (name: string, value: string) =>
  `${name}=${value}; Path=/; HttpOnly; SameSite=Lax` // and Secure, on https
const read = (req: IncomingMessage, name: string) =>
  new RegExp(`(?:^|; )${name}=([\\w-]+)`).exec(req.headers.cookie ?? "")?.[1] ??
  ""
const go = (location: string, ...cookies: string[]) => {
  const headers = new Headers({ location })
  for (const c of cookies) headers.append("set-cookie", c)
  return new Response(null, { status: 303, headers })
}
const page = (html: string) =>
  new Response(html, {
    headers: { "content-type": "text/html; charset=utf-8" },
  })
const safe = (s: string) =>
  s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`)

const routes: Record<string, (req: IncomingMessage) => Promise<Response>> = {
  "GET /": async (req) => {
    const session = sessions.get(read(req, "session"))
    if (!session) return page(`<a href="/login">Sign in</a>`)
    return page(`Hello, ${safe(session.name)}. <a href="/orders">Orders</a>
      <form method="post" action="/logout"><button>Sign out</button></form>`)
  },

  "GET /login": async () => {
    const { url, flow } = app.signIn({
      redirectUri: `${site}/callback`,
      scopes: ["openid", "profile", "email", "offline_access"],
    })
    const key = randomBytes(32).toString("base64url")
    flows.set(key, flow)
    return go(url, cookie("flow", key))
  },

  "GET /callback": async (req) => {
    const key = read(req, "flow")
    const flow = flows.get(key)
    flows.delete(key) // it is good once
    const tokens = await app.finish(flow, new URL(req.url!, site))
    const person = tokens.person!
    const { name, email } = await app.userInfo(tokens.accessToken, person.id)
    const session = randomBytes(32).toString("base64url") // always a new one
    sessions.set(session, { person, name: name || email || person.id, tokens })
    return go("/", cookie("session", session), cookie("flow", ""))
  },

  // Needs the "api" example.
  "GET /orders": async (req) => {
    const session = sessions.get(read(req, "session"))
    if (!session) return go("/login")
    const answer = await fetch("http://localhost:3001/orders", {
      headers: { authorization: `Bearer ${await accessToken(session)}` },
    })
    return new Response(await answer.text(), { status: answer.status })
  },

  "POST /logout": async (req) => {
    const key = read(req, "session")
    const session = sessions.get(key)
    sessions.delete(key)
    return go(
      app.signOutUrl(session?.tokens.idToken, site),
      cookie("session", "")
    )
  },

  // Mandra posts here when somebody signs out somewhere else.
  "POST /signed-out": async (req) => {
    const form = new URLSearchParams(await text(req))
    const out = await auth.signedOut(form.get("logout_token") ?? "")
    for (const [key, { person }] of sessions)
      if (person.session === out.session) sessions.delete(key)
    return new Response(null, { status: 204 })
  },
}

/** The text of an error is for the log; the browser gets a short answer. */
function failed(req: IncomingMessage, error: unknown) {
  console.error(error)
  if (!(error instanceof MandraError))
    return new Response("Something went wrong.", { status: 500 })
  if (error.code === "invalid_grant" && req.url === "/orders")
    return go("/login") // the sign-in has ended
  return new Response("That did not work. Please try again.", {
    status: error.status === 503 ? 503 : 400,
  })
}

createServer(async (req, res) => {
  const route = routes[`${req.method} ${new URL(req.url!, site).pathname}`]
  const answer = route
    ? await route(req).catch((error) => failed(req, error))
    : new Response("Not found.", { status: 404 })
  res.setHeaders(answer.headers)
  res.writeHead(answer.status).end(await answer.text())
}).listen(3000, "localhost", () => console.log(`Open ${site}`))
