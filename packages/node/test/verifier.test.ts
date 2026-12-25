import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { afterEach, beforeEach, mock, test } from "node:test"
import { challengeOf } from "../src/app.ts"
import { checkPath } from "../src/api.ts"
import { checkIssuer } from "../src/http.ts"
import { App, MandraError, readWebhook, Verifier } from "../src/index.ts"
import { claims, issuer, mandra, pair, type Pair, sign } from "./mandra.ts"

const all = JSON.parse(
  readFileSync(new URL("../../../spec/vectors.json", import.meta.url), "utf8")
)
const published = (async () => Response.json(all.jwks)) as typeof fetch
const refused = (status: number) => (e: unknown) =>
  e instanceof MandraError && e.status === status

let one: Pair
let server: ReturnType<typeof mandra>
const make = () =>
  new Verifier({ issuer, audiences: ["app_1"], fetch: server.fetch })
beforeEach(async () => {
  one = await pair("one")
  server = mandra(one)
})
afterEach(() => mock.timers.reset())

test("the vectors", async (t) => {
  const verifier = new Verifier({
    issuer: all.issuer,
    audiences: all.audiences,
    fetch: published,
  })
  const app = new App({ issuer: all.issuer, id: all.client, fetch: published })
  for (const { name, token, want } of all.tokens)
    await t.test(name, async () => {
      if (!want) return assert.rejects(verifier.verify(token), refused(401))
      const { expires, ...got } = await verifier.verify(token)
      assert.deepEqual(got, want)
      assert.equal(expires.getUTCFullYear(), 2100)
    })
  for (const { name, token, want } of all.signouts)
    await t.test(`sign-out: ${name}`, async () => {
      if (!want) return assert.rejects(verifier.signedOut(token), refused(400))
      assert.deepEqual(await verifier.signedOut(token), want)
    })
  for (const { name, token, want } of all.identities)
    await t.test(`ID token: ${name}`, async () => {
      if (!want)
        return assert.rejects(app.person(token, all.nonce), refused(400))
      assert.deepEqual(await app.person(token, all.nonce), {
        id: want.subject,
        session: want.session,
        methods: want.methods,
        signedIn: new Date(want.signed_in * 1000),
      })
    })
  const { secret, now: at, messages } = all.webhooks
  for (const m of messages)
    await t.test(`webhook: ${m.name}`, () => {
      mock.timers.enable({ apis: ["Date"], now: at * 1000 })
      const headers = {
        "webhook-id": m.id,
        "webhook-timestamp": m.timestamp,
        "webhook-signature": m.signature,
      }
      const read = () => readWebhook(secret, headers, m.body)
      try {
        if (!m.ok) return assert.throws(read, refused(400))
        assert.equal(read().data.name, "សុខា")
        const raw = new TextEncoder().encode(m.body)
        assert.equal(readWebhook(secret, new Headers(headers), raw).id, "evt_1")
      } finally {
        mock.timers.reset()
      }
    })
  assert.equal(challengeOf(all.pkce.verifier), all.pkce.challenge)
  for (const good of all.issuers.good) checkIssuer(good)
  for (const bad of all.issuers.bad)
    assert.throws(() => checkIssuer(bad), TypeError, bad)
  for (const good of all.paths.good) checkPath(good)
  for (const bad of all.paths.bad)
    assert.throws(() => checkPath(bad), TypeError, bad)
})

test("a new key is found, and made-up ones do not cause fetches", async () => {
  mock.timers.enable({ apis: ["Date"], now: Date.now() })
  const verifier = make()
  await verifier.verify(await sign(one, claims()))
  const two = await pair("two")
  server.keys = [one, two]
  mock.timers.tick(11_000)
  await verifier.verify(await sign(two, claims()))
  assert.equal(server.fetches, 2)
  const strange = await sign(await pair("three"), claims())
  for (let i = 0; i < 5; i++)
    await assert.rejects(verifier.verify(strange), refused(401))
  assert.equal(server.fetches, 2)
})

test("known keys last a day without Mandra, and a withdrawn one goes within the hour", async () => {
  const start = Date.now()
  mock.timers.enable({ apis: ["Date"], now: start })
  const verifier = make()
  await verifier.verify(await sign(one, claims()))
  server.down = true
  mock.timers.setTime(start + 23 * 3_600_000)
  await verifier.verify(await sign(one, claims()))
  mock.timers.setTime(start + 25 * 3_600_000)
  await assert.rejects(verifier.verify(await sign(one, claims())), refused(503))

  server.down = false
  mock.timers.setTime(start + 25 * 3_600_000 + 11_000)
  await verifier.verify(await sign(one, claims()))
  server.keys = [await pair("two")]
  mock.timers.setTime(start + 27 * 3_600_000)
  await verifier.verify(await sign(one, claims())) // this one looks for new keys
  await new Promise((done) => setTimeout(done, 50))
  await assert.rejects(verifier.verify(await sign(one, claims())), refused(401))
})

test("many first requests make one fetch", async () => {
  const verifier = make()
  const token = await sign(one, claims())
  await Promise.all(Array.from({ length: 50 }, () => verifier.verify(token)))
  assert.equal(server.fetches, 1)
})

test("guard and the middleware answer as RFC 6750 asks", async () => {
  const verifier = make()
  const token = await sign(one, claims())
  const run = async (authorization?: string) => {
    const headers = new Headers(authorization ? { authorization } : {})
    const guarded = await verifier.guard({ headers }, "orders.read").then(
      (c) => [200, null, c.subject],
      async (e: MandraError) => {
        const res = e.response()
        return [
          res.status,
          res.headers.get("www-authenticate"),
          await res.text(),
        ]
      }
    )
    let passed: unknown[] = []
    const req: { headers: Record<string, string | undefined>; mandra?: any } = {
      headers: { authorization },
    }
    await verifier.middleware("orders.read")(
      req,
      {
        writeHead: (status, sent) => ({
          end: (text) =>
            (passed = [status, sent["www-authenticate"] ?? null, text]),
        }),
      },
      () => (passed = [200, null, req.mandra?.subject])
    )
    assert.deepEqual(passed, guarded)
    return guarded
  }
  assert.deepEqual(await run(`bearer ${token}`), [200, null, "usr_1"])
  assert.deepEqual(await run(), [401, "Bearer", "Unauthorized"])
  assert.deepEqual(await run("Bearer x"), [
    401,
    'Bearer error="invalid_token"',
    "Unauthorized",
  ])
  const without = await sign(one, claims({ scope: "openid orders.readonly" }))
  assert.deepEqual(await run(`Bearer ${without}`), [
    403,
    'Bearer error="insufficient_scope"',
    "Forbidden",
  ])
  server.down = true
  const e = await make()
    .guard({ headers: new Headers({ authorization: `Bearer ${token}` }) })
    .catch((e) => e)
  assert.equal(e.response().status, 503)
  assert.equal(e.response().headers.get("retry-after"), "10")
})

test("a tool says where to sign in, and takes only its own tokens", async () => {
  const uri = "https://mcp.example.com/mcp"
  const verifier = new Verifier({
    issuer,
    tool: { uri, scopes: ["tickets.read"] },
    fetch: server.fetch,
  })
  const at = "/.well-known/oauth-protected-resource"
  assert.equal(verifier.metadataPath, `${at}/mcp`)
  assert.deepEqual(verifier.metadata(), {
    resource: uri,
    authorization_servers: [issuer],
    scopes_supported: ["tickets.read"],
    bearer_methods_supported: ["header"],
  })
  const challenge = async (body?: object) => {
    const headers = new Headers()
    if (body)
      headers.set("authorization", `Bearer ${await sign(one, claims(body))}`)
    return verifier.guard({ headers }, "tickets.read").then(
      () => "",
      (e: MandraError) => `${e.status} ${e.challenge}`
    )
  }
  const where = `resource_metadata="https://mcp.example.com${at}/mcp", scope="tickets.read"`
  assert.equal(await challenge({ aud: uri, scope: "tickets.read" }), "")
  assert.equal(await challenge(), `401 Bearer ${where}`)
  assert.equal(
    await challenge({ scope: "tickets.read" }),
    `401 Bearer error="invalid_token", ${where}`
  )
  assert.equal(
    await challenge({ aud: uri }),
    `403 Bearer error="insufficient_scope", ${where}`
  )
  const root = new Verifier({
    issuer,
    tool: { uri: "https://mcp.example.com/" },
  })
  assert.equal(root.metadataPath, at)
  assert.equal(root.metadata().resource, "https://mcp.example.com")
  assert.throws(() => make().metadata(), /not a tool/)
  assert.throws(() => new Verifier({ issuer }), /audiences/)
  assert.throws(() => new Verifier({ issuer, audiences: [""] }), /audiences/)
})
