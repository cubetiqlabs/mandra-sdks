import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { createServer } from "node:http"
import type { AddressInfo } from "node:net"
import { afterEach, beforeEach, mock, test } from "node:test"
import { inspect } from "node:util"
import { importJWK, jwtVerify } from "jose"
import { challengeOf } from "../src/app.ts"
import {
  API,
  App,
  type Claims,
  Machine,
  MandraError,
  newOwnKey,
  publicKeyOf,
} from "../src/index.ts"
import { claims, issuer, mandra, now, pair, type Pair, sign } from "./mandra.ts"

let one: Pair
let server: ReturnType<typeof mandra>
beforeEach(async () => {
  one = await pair("one")
  server = mandra(one)
})
afterEach(() => mock.timers.reset())

const last = () => server.calls.at(-1)!
const error = (code: string, status = 400) =>
  Response.json({ error: code }, { status })
const code = (wanted: string) => (e: unknown) =>
  e instanceof MandraError && e.code === wanted

test("a sign-in", async () => {
  const app = new App({
    issuer: issuer + "/",
    id: "app_1",
    secret: "s3cret/+",
    fetch: server.fetch,
  })
  const redirectUri = "https://shop.example.com/callback"
  const { url, flow } = app.signIn({
    redirectUri,
    prompt: "login",
    maxAge: 3600,
    loginHint: "sokha@example.com",
  })
  const at = new URL(url)
  assert.equal(at.pathname, "/oauth2/authorize")
  assert.deepEqual(Object.fromEntries(at.searchParams), {
    response_type: "code",
    client_id: "app_1",
    redirect_uri: redirectUri,
    scope: "openid profile email",
    state: flow.state,
    nonce: flow.nonce,
    code_challenge: challengeOf(flow.verifier),
    code_challenge_method: "S256",
    prompt: "login",
    login_hint: "sokha@example.com",
    max_age: "3600",
  })
  assert.equal(flow.state.length, 43)

  const id = (more: object = {}) =>
    sign(one, {
      iss: issuer,
      aud: "app_1",
      sub: "usr_1",
      sid: "ses_1",
      nonce: flow.nonce,
      auth_time: now(),
      amr: ["mfa"],
      exp: now() + 60,
      ...more,
    })
  let token = await id()
  server.answer = () =>
    Response.json({
      access_token: "at",
      refresh_token: "rt",
      id_token: token,
      token_type: "Bearer",
      expires_in: 600,
      scope: "openid",
    })
  const good = { code: "c0de", state: flow.state, iss: issuer }
  const back = (more: Record<string, string | undefined> = {}) => {
    const all = Object.entries({ ...good, ...more })
    return new URLSearchParams(
      all.filter((e): e is [string, string] => e[1] !== undefined)
    )
  }
  const kept = JSON.parse(JSON.stringify(flow))
  const got = await app.finish(kept, `/callback?${back()}`)
  assert.equal(got.accessToken, "at")
  assert.equal(got.refreshToken, "rt")
  assert.deepEqual(got.scopes, ["openid"])
  assert.equal(got.person?.id, "usr_1")
  assert.equal(got.person?.session, "ses_1")
  assert.ok(got.expires.getTime() > Date.now() + 9 * 60_000)
  assert.deepEqual(last().form, {
    grant_type: "authorization_code",
    code: "c0de",
    redirect_uri: redirectUri,
    code_verifier: flow.verifier,
  })
  assert.equal(
    last().headers.get("authorization"),
    `Basic ${btoa("app_1:s3cret%2F%2B")}`
  )

  const twice = back()
  twice.append("state", "x")
  const bad: Record<string, URLSearchParams> = {
    "another state": back({ state: "x" }),
    "no state": back({ state: undefined }),
    "two states": twice,
    "another issuer": back({ iss: "https://evil.example" }),
    "no issuer": back({ iss: undefined }),
    "no code": back({ code: undefined }),
    "an error, unasked": back({ error: "access_denied", state: "x" }),
  }
  for (const [name, query] of Object.entries(bad))
    await assert.rejects(app.finish(flow, query), code("invalid_answer"), name)
  await assert.rejects(app.finish(undefined, back()), code("invalid_answer"))
  await assert.rejects(
    app.finish(flow, back({ error: "access_denied" })),
    code("access_denied")
  )
  assert.equal(server.calls.length, 1, "a bad answer was sent on to Mandra")
  for (const more of [{ nonce: "x" }, { auth_time: now() - 7200 }]) {
    token = await id(more)
    await assert.rejects(app.finish(flow, back()), code("invalid_answer"))
  }
  token = ""
  await assert.rejects(app.finish(flow, back()), code("invalid_answer"))
  assert.ok(!inspect(app, { depth: 9, showHidden: true }).includes("s3cret"))
})

test("an app's other calls", async () => {
  const app = new App({ issuer, id: "app_1", fetch: server.fetch })
  server.answer = ({ path, headers }) => {
    if (path === "/oauth2/token")
      return Response.json({
        access_token: "at2",
        refresh_token: "rt2",
        token_type: "Bearer",
        expires_in: 600,
      })
    if (path !== "/userinfo") return new Response()
    return headers.get("authorization") === "Bearer at"
      ? Response.json({ sub: "usr_1", name: "Sokha", groups: ["Sales"] })
      : error("invalid_token", 401)
  }
  const next = await app.refresh("rt")
  assert.equal(next.refreshToken, "rt2")
  assert.equal(next.person, undefined)
  assert.deepEqual(last().form, {
    grant_type: "refresh_token",
    refresh_token: "rt",
    client_id: "app_1",
  })
  await app.revoke("rt")
  assert.deepEqual(last().form, { token: "rt", client_id: "app_1" })
  assert.deepEqual(await app.userInfo("at", "usr_1"), {
    id: "usr_1",
    name: "Sokha",
    groups: ["Sales"],
  })
  await assert.rejects(app.userInfo("at", "usr_2"), code("invalid_answer"))
  await assert.rejects(app.userInfo("old", "usr_1"), code("invalid_token"))
  await assert.rejects(app.introspect("at"), TypeError)
  assert.equal(
    app.signOutUrl("idt", "https://shop.example.com/"),
    `${issuer}/oauth2/logout?client_id=app_1&id_token_hint=idt&post_logout_redirect_uri=https%3A%2F%2Fshop.example.com%2F`
  )
})

/** Lets time pass until work is done, but only while it sleeps: checking a
 * signature takes real time, in which the clock must stand still. */
async function hurry<T>(start: () => Promise<T>): Promise<T> {
  const { setTimeout } = globalThis
  let asleep = 0
  const counted = (wake: () => void, ms?: number) => {
    asleep++
    return setTimeout(() => {
      asleep--
      wake()
    }, ms)
  }
  globalThis.setTimeout = counted as typeof setTimeout
  try {
    let done = false
    const settle = () => void (done = true)
    const work = start()
    work.then(settle, settle)
    while (!done) {
      if (asleep) mock.timers.tick(1000)
      await new Promise((next) => setImmediate(next))
    }
    return await work
  } finally {
    globalThis.setTimeout = setTimeout
  }
}

test("a sign-in on a device", async () => {
  const app = new App({ issuer, id: "app_1", fetch: server.fetch })
  server.answer = () =>
    Response.json({
      device_code: "dc",
      user_code: "BCDF-GHJK",
      verification_uri: `${issuer}/device`,
      verification_uri_complete: `${issuer}/device?user_code=BCDF-GHJK`,
      expires_in: 600,
      interval: 5,
    })
  mock.timers.enable({ apis: ["Date", "setTimeout"], now: Date.now() })
  const device = await app.startDevice()
  assert.deepEqual(last().form, {
    scope: "openid profile email",
    client_id: "app_1",
  })
  assert.equal(device.userCode, "BCDF-GHJK")
  const id_token = await sign(one, {
    ...claims({ token_use: undefined, sid: "ses_1" }),
  })
  const answers = [
    () => error("authorization_pending"),
    () => error("slow_down"),
    () => new Response("<html>", { status: 502 }),
    () =>
      Response.json({
        access_token: "at",
        token_type: "Bearer",
        expires_in: 600,
        id_token,
      }),
  ]
  const times: number[] = []
  server.answer = () => {
    times.push(Date.now())
    return answers.shift()!()
  }
  const start = Date.now()
  const got = await hurry(() => app.waitDevice(device))
  assert.equal(got.person?.id, "usr_1")
  assert.equal(last().form.device_code, "dc")
  // 5, 5, then 10 after slow_down, then 20 after a failure.
  const gaps = times.map((t, i) => (t - (times[i - 1] ?? start)) / 1000)
  for (const [i, least] of [5, 5, 10, 20].entries())
    assert.ok(gaps[i]! >= least && gaps[i]! <= least + 2, String(gaps))
  server.answer = () => error("access_denied")
  await assert.rejects(
    hurry(() => app.waitDevice(device)),
    code("access_denied")
  )
  server.answer = () => error("authorization_pending")
  await assert.rejects(
    hurry(() => app.waitDevice(device)),
    code("expired_token")
  )
  const signal = AbortSignal.abort(new Error("given up"))
  const again = { ...device, expires: new Date(Date.now() + 60_000) }
  await assert.rejects(app.waitDevice(again, { signal }), /given up/)
})

test("a service account keeps its token", async () => {
  const machine = new Machine({
    issuer,
    id: "sa_1",
    key: "mnd_live_secret",
    fetch: server.fetch,
  })
  let status = 200
  server.answer = ({ form }) =>
    status === 200
      ? Response.json({
          access_token: `${form.scope ?? ""}|${form.resource ?? ""}|${server.calls.length}`,
          token_type: "Bearer",
          expires_in: 900,
        })
      : error("invalid_scope", status)
  mock.timers.enable({ apis: ["Date"], now: Date.now() })
  const want = { scopes: ["b", "a", "a"] }
  const get = () => machine.token(want)
  const got = await Promise.all(Array.from({ length: 50 }, get))
  assert.deepEqual(new Set(got), new Set(["a b||1"]))
  assert.equal(
    last().headers.get("authorization"),
    `Basic ${btoa("sa_1:mnd_live_secret")}`
  )
  const resource = "https://mcp.example.com/mcp"
  assert.equal(await machine.token({ resource }), `|${resource}|2`)
  mock.timers.tick(12 * 60_000)
  assert.equal(await get(), "a b||1")

  // Near its end it is renewed, and used on while Mandra is away.
  mock.timers.tick(90_000)
  status = 503
  for (let i = 0; i < 20; i++) assert.equal(await get(), "a b||1")
  assert.equal(server.calls.length, 3)
  mock.timers.tick(120_000)
  await assert.rejects(get(), (e: MandraError) => e.status === 503)
  status = 400
  mock.timers.tick(2000)
  await assert.rejects(get(), code("invalid_scope"))
  status = 200
  assert.equal(await get(), "a b||6")
  assert.ok(
    !inspect(machine, { depth: 9, showHidden: true }).includes("live_secret")
  )
})

test("a machine with its own key", async () => {
  const { own_key: own } = JSON.parse(
    readFileSync(new URL("../../../spec/vectors.json", import.meta.url), "utf8")
  )
  const privateKey = JSON.stringify(own.private)
  assert.deepEqual(JSON.parse(publicKeyOf(privateKey)), own.public)
  const made = newOwnKey()
  assert.notEqual(made.publicKey, newOwnKey().publicKey)
  assert.equal(publicKeyOf(made.privateKey), made.publicKey)
  assert.equal(JSON.parse(made.publicKey).d, undefined)
  const bads = ["", "x", JSON.stringify(own.public), '{"kty":"oct","k":"eA"}']
  for (const bad of bads) {
    assert.throws(() => publicKeyOf(bad), TypeError, bad)
    const options = { issuer, id: "sa_1", privateKey: bad }
    assert.throws(() => new Machine(options), TypeError, bad)
  }
  assert.throws(
    () => new Machine({ issuer, id: "sa_1", key: "mnd_1", privateKey }),
    TypeError
  )

  const agent = new Machine({
    issuer,
    id: "sa_1",
    privateKey,
    fetch: server.fetch,
  })
  server.answer = () =>
    Response.json({ access_token: "at", token_type: "Bearer", expires_in: 600 })
  const seen = new Set()
  for (let i = 0; i < 2; i++) {
    await agent.actFor("person")
    const { form, headers } = last()
    assert.equal(headers.get("authorization"), null)
    assert.equal(form.client_id, "sa_1")
    const { payload, protectedHeader } = await jwtVerify(
      form.client_assertion!,
      await importJWK(own.public, "ES256"),
      { issuer: "sa_1", subject: "sa_1", typ: "client-authentication+jwt" }
    )
    assert.equal(protectedHeader.kid, own.public.kid)
    assert.equal(payload.aud, issuer)
    assert.ok(payload.jti!.length >= 22)
    const life = payload.exp! - payload.iat!
    assert.ok(life > 0 && life <= 300)
    seen.add(payload.jti)
  }
  assert.equal(seen.size, 2)
})

test("an agent acts for a person, and asks them first", async () => {
  let n = 0
  const agent = new Machine({
    issuer,
    id: "sa_1",
    platformToken: async () => `platform${++n}`,
    fetch: server.fetch,
  })
  const token = () =>
    Response.json({
      access_token: "at",
      token_type: "Bearer",
      expires_in: 600,
      scope: "orders.refund",
    })
  server.answer = token
  const as = () => ({
    client_id: "sa_1",
    client_assertion_type:
      "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    client_assertion: `platform${n}`,
  })
  const got = await agent.actFor("person", "orders.refund")
  assert.deepEqual(got.scopes, ["orders.refund"])
  assert.deepEqual(last().form, {
    grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
    subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
    subject_token: "person",
    scope: "orders.refund",
    ...as(),
  })
  assert.equal(last().headers.get("authorization"), null)
  assert.equal(
    agent.allowUrl("a.b", "c.d"),
    `${issuer}/allow?agent=sa_1&scope=a.b+c.d`
  )
  server.answer = () => error("consent_required")
  await assert.rejects(agent.actFor("person"), code("consent_required"))

  server.answer = () =>
    Response.json({ auth_req_id: "req", expires_in: 600, interval: 5 })
  mock.timers.enable({ apis: ["Date", "setTimeout"], now: Date.now() })
  const asked = await agent.ask({
    person: "usr_1",
    scopes: ["orders.refund"],
    message: "Refund order 17",
    details: [{ type: "refund", order: "17" }],
    life: 3600,
  })
  assert.deepEqual(last().form, {
    scope: "openid orders.refund",
    login_hint: "usr_1",
    binding_message: "Refund order 17",
    authorization_details: '[{"type":"refund","order":"17"}]',
    requested_expiry: "3600",
    ...as(),
  })
  server.answer = token
  assert.equal((await hurry(() => agent.answer(asked))).accessToken, "at")
  assert.equal(last().form.auth_req_id, "req")
  await assert.rejects(agent.introspect("at"), TypeError)
})

test("introspection tells who, or nothing", async () => {
  const machine = new Machine({
    issuer,
    id: "sa_1",
    key: "k",
    fetch: server.fetch,
  })
  const good = {
    active: true,
    iss: issuer,
    sub: "usr_1",
    scope: "a.b",
    exp: now() + 60,
    act: { sub: "sa_2" },
  }
  server.answer = () => Response.json(good)
  const c = await machine.introspect("at")
  assert.deepEqual([c?.subject, c?.actor, c?.agent], ["usr_1", "sa_2", true])
  for (const body of [
    { active: false },
    {},
    [],
    { ...good, iss: "https://evil.example" },
    { ...good, active: "true" },
  ]) {
    server.answer = () => Response.json(body)
    assert.equal(await machine.introspect("at"), null)
  }
})

test("no redirect is followed", async (t) => {
  let reached = 0
  const other = createServer((_, res) => (reached++, res.end("{}"))).listen(0)
  const at = (s: typeof other) =>
    `http://127.0.0.1:${(s.address() as AddressInfo).port}`
  const here = createServer((_, res) =>
    res.writeHead(307, { location: at(other) }).end()
  ).listen(0)
  t.after(() => (other.close(), here.close()))
  const machine = new Machine({ issuer: at(here), id: "sa_1", key: "k" })
  await assert.rejects(machine.token(), MandraError)
  const api = new API({ issuer: at(here), org: "org_1", key: "k" })
  await assert.rejects(api.request("POST", "/members", {}), MandraError)
  assert.equal(reached, 0)
})

test("the API client asks and keeps the key out of errors", async () => {
  server.answer = () => Response.json({ allowed: true })
  const api = new API({
    issuer,
    org: "org_1",
    key: "mnd_live_secret",
    fetch: server.fetch,
  })
  assert.equal(
    await api.can("usr_1", "orders.refund", { project: "prj_1" }),
    true
  )
  assert.equal(last().path, "/v1/orgs/org_1/permissions/check")
  assert.equal(last().headers.get("authorization"), "Bearer mnd_live_secret")
  assert.deepEqual(JSON.parse(last().body), {
    user_id: "usr_1",
    permissions: ["orders.refund"],
    project_id: "prj_1",
  })
  await api.can("sa_1", ["a.b", "c.d"], { app: "app_1" })
  assert.deepEqual(JSON.parse(last().body), {
    service_account_id: "sa_1",
    permissions: ["a.b", "c.d"],
    app_id: "app_1",
  })
  await assert.rejects(api.can("usr_1", []), TypeError)
  await assert.rejects(api.can("", "a.b"), TypeError)

  // An agent or a service account gets no further than its scopes, without a
  // question; a person's token says nothing about what they may do.
  const caller = (subject: string, actor: string, ...scopes: string[]) =>
    ({ subject, actor, agent: !!actor, scopes }) as Claims
  const wanted = ["orders.read", "orders.refund"]
  const before = server.calls.length
  assert.ok(!(await api.allows(caller("usr_1", "sa_1", "orders.read"), wanted)))
  assert.ok(!(await api.allows(caller("sa_1", "", "orders.read"), wanted)))
  assert.equal(server.calls.length, before)
  assert.ok(await api.allows(caller("usr_1", "", "openid"), wanted))
  assert.ok(await api.allows(caller("usr_1", "sa_1", ...wanted), wanted))
  assert.equal(server.calls.length, before + 2)

  server.answer = () =>
    Response.json(
      { detail: "Your role does not allow this.", trace_id: "t1" },
      { status: 403 }
    )
  const e = await api.request("GET", "/members").then(
    () => assert.fail(),
    (e: MandraError) => e
  )
  assert.deepEqual(
    [e.status, e.message, e.trace],
    [403, "Your role does not allow this.", "t1"]
  )
  assert.ok(!(inspect(e) + inspect(api, { showHidden: true })).includes("live"))
  server.down = true
  await assert.rejects(
    api.can("usr_1", "a.b"),
    (e: MandraError) => e.status === 503
  )
  assert.throws(() => new API({ issuer, org: "../org_2", key: "k" }), TypeError)
})

test("a list goes through its pages", async () => {
  const pages: Record<string, object[]> = {
    1: [{ id: "a" }, { id: "b" }],
    2: [{ id: "c" }],
  }
  server.answer = ({ path }) => {
    const q = new URL(path, issuer).searchParams
    assert.deepEqual([q.get("status"), q.get("limit")], ["active", "100"])
    return Response.json({ data: pages[q.get("page")!], total: 3 })
  }
  const api = new API({ issuer, org: "org_1", key: "k", fetch: server.fetch })
  let got = ""
  for await (const row of api.list("/members", { status: "active" }))
    got += row.id
  assert.equal(got, "abc")
  for await (const _ of api.list("/members", { status: "active" })) break
  assert.equal(server.calls.length, 3)
})
