/* A Mandra whose answers a test decides. */
import { exportJWK, generateKeyPair, SignJWT, type JWK } from "jose"

export const issuer = "https://id.example.com"
export type Pair = { id: string; privateKey: CryptoKey; jwk: JWK }

export async function pair(id: string): Promise<Pair> {
  const { privateKey, publicKey } = await generateKeyPair("ES256")
  const jwk = {
    ...(await exportJWK(publicKey)),
    kid: id,
    use: "sig",
    alg: "ES256",
  }
  return { id, privateKey, jwk }
}

export const now = () => Math.floor(Date.now() / 1000)

export const claims = (more: object = {}) => ({
  iss: issuer,
  aud: ["app_1"],
  sub: "usr_1",
  org: "org_1",
  scope: "openid orders.read",
  token_use: "access",
  exp: now() + 600,
  ...more,
})

export const sign = (key: Pair, body: object) =>
  new SignJWT(body as never)
    .setProtectedHeader({ alg: "ES256", kid: key.id })
    .sign(key.privateKey)

export type Call = {
  method: string
  path: string
  headers: Headers
  body: string
  form: Record<string, string>
}

export function mandra(...keys: Pair[]) {
  const server = {
    keys,
    down: false,
    fetches: 0,
    calls: [] as Call[],
    answer: (_: Call): Response | Promise<Response> =>
      new Response(null, { status: 500 }),
    fetch: (async (input: string | URL | Request, init?: RequestInit) => {
      const path = String(input).slice(issuer.length)
      if (init?.redirect !== "manual") throw new Error("follows redirects")
      if (path === "/.well-known/jwks.json") {
        server.fetches++
        if (server.down) throw new TypeError("no network")
        return Response.json({ keys: server.keys.map((k) => k.jwk) })
      }
      const body = String(init?.body ?? "")
      const call: Call = {
        method: init?.method ?? "GET",
        path,
        headers: new Headers(init?.headers),
        body,
        form: Object.fromEntries(new URLSearchParams(body)),
      }
      server.calls.push(call)
      if (server.down) throw new TypeError("no network")
      return server.answer(call)
    }) as typeof fetch,
  }
  return server
}
