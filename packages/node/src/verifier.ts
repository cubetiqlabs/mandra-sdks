import { errors, importJWK, jwtVerify, type JWK, type JWTPayload } from "jose"
import { MandraError, Remote, text, unavailable } from "./http.ts"

const LEEWAY = 30 // seconds
const REFRESH_AFTER = 3_600_000 // look for new and withdrawn keys this often
const KEYS_LAST = 24 * 3_600_000 // and stop trusting keys not confirmed for this long
const FETCH_GAP = 10_000 // between fetches, whatever tokens turn up
const MAX_TOKEN = 16 << 10
export const ACCESS = "at+jwt" // RFC 9068
const SIGN_OUT = "http://schemas.openid.net/event/backchannel-logout"
const METADATA = "/.well-known/oauth-protected-resource"

const invalid = (why: string) =>
  new MandraError(why, 401, "invalid_token", {
    challenge: 'Bearer error="invalid_token"',
  })

/** Who is calling, and what they may do. */
export type Claims = {
  /** A person (usr_...) or a service account (sa_...). With an actor, it is the
   * person that an agent acts for. */
  subject: string
  /** The app that got the token. */
  client: string
  org: string
  project: string
  scopes: string[]
  /** Whether the caller is an AI agent, for itself or for a person. */
  agent: boolean
  /** The agent (sa_...) that acts for the subject; empty when they act
   * themselves. */
  actor: string
  /** The person's yes (apr_...) to one action; empty when they were not
   * asked. */
  approval: string
  /** That action, as the person saw it: do that and no more. */
  details: Record<string, unknown>[]
  expires: Date
}

export type VerifierOptions = {
  /** Mandra's public address. */
  issuer: string
  /** Whose tokens to accept: your app's id for people, your project's id for
   * service accounts. A tool can leave it out. */
  audiences?: string[]
  /** Set when this server is a tool, such as an MCP server: its address as the
   * console has it, and all of its permissions. It then accepts tokens for the
   * tool, and tells a client without one where to sign in. Serve metadata() at
   * metadataPath as well. */
  tool?: { uri: string; scopes?: string[] }
  /** Your own fetch, for a proxy or a private certificate authority. */
  fetch?: typeof fetch
}

/** What a client is told about a tool (RFC 9728). */
export type ToolMetadata = {
  resource: string
  authorization_servers: string[]
  scopes_supported?: string[]
  bearer_methods_supported: string[]
}

export type SignOut = {
  person: string
  /** The sid of the ID token that your own session began with. */
  session: string
}

type Keys = { byId: Map<string, CryptoKey>; at: number }
type Incoming = {
  headers: Record<string, string | string[] | undefined>
  mandra?: Claims
}
type Outgoing = {
  writeHead(
    status: number,
    headers: Record<string, string>
  ): { end(text?: string): unknown }
}

export function claimsOf(c: JWTPayload): Claims {
  const act = c.act as { sub?: unknown } | null | undefined
  return {
    subject: text(c.sub),
    client: text(c.client_id),
    org: text(c.org),
    project: text(c.project),
    scopes: text(c.scope).split(" ").filter(Boolean),
    agent: c.sub_profile === "ai_agent" || (act !== undefined && act !== null),
    actor: text(act?.sub),
    approval: text(c.approval),
    details: Array.isArray(c.authorization_details)
      ? c.authorization_details
      : [],
    expires: new Date((c.exp ?? 0) * 1000),
  }
}

/** Checks tokens from one Mandra. Make one and share it. Tokens are verified
 * here, against Mandra's published keys, so a request costs no call to Mandra.
 * The price is that a revoked sign-in ends when its access token does, at most
 * ten minutes later. */
export class Verifier {
  readonly #remote: Remote
  readonly #audiences: string[]
  readonly #tool?: { uri: string; scopes?: string[]; at: URL }
  #keys?: Keys
  #tried = -Infinity
  #fetching?: Promise<void>

  constructor(options: VerifierOptions) {
    this.#remote = new Remote(options.issuer, options.fetch)
    const audiences = [...(options.audiences ?? [])]
    if (options.tool) {
      const { uri: given, scopes } = options.tool
      const at = new URL(given)
      if (/[?#]/.test(given) || !at.host || at.username || at.password)
        throw new TypeError(
          "mandra: the tool needs its complete address, without a query"
        )
      const path = at.pathname === "/" ? "" : at.pathname
      const uri = at.origin + path
      at.pathname = METADATA + path
      this.#tool = { uri, scopes, at }
      audiences.push(uri)
    }
    // Without one, every app's tokens would pass.
    if (!audiences.length || !audiences.every(Boolean))
      throw new TypeError("mandra: name the audiences to accept")
    this.#audiences = audiences
  }

  /** Where to serve metadata(). */
  get metadataPath(): string {
    return this.#asTool().at.pathname
  }

  /** The JSON that tells a client who signs people in to this tool. */
  metadata(): ToolMetadata {
    const { uri, scopes } = this.#asTool()
    return {
      resource: uri,
      authorization_servers: [this.#remote.issuer],
      ...(scopes?.length && { scopes_supported: scopes }),
      bearer_methods_supported: ["header"],
    }
  }

  #asTool() {
    if (!this.#tool) throw new TypeError("mandra: this server is not a tool")
    return this.#tool
  }

  /** What is missing, and for a tool where to get it. */
  #challenge(error: string, scopes: string[]): string {
    const parts = [
      error && `error="${error}"`,
      this.#tool && `resource_metadata="${this.#tool.at.href}"`,
      this.#tool && scopes.length && `scope="${scopes.join(" ")}"`,
    ].filter(Boolean)
    return `Bearer ${parts.join(", ")}`.trim()
  }

  /** Checks an access token's signature, issuer, audience, dates and purpose.
   * Throws a MandraError with status 401 or 503. */
  async verify(token: string): Promise<Claims> {
    const { typ, claims: c } = await this.open(token)
    // An ID token has the same issuer, key and audience.
    const access =
      typ === ACCESS ||
      ((typ === "" || typ === "jwt") && c.token_use === "access")
    if (!access) throw invalid("not an access token")
    if (!c.sub) throw invalid("no subject")
    return claimsOf(c)
  }

  /** The caller of a request that carries a good token with every scope.
   * Throws a MandraError otherwise; return its response(). */
  async guard(
    request: Pick<Request, "headers">,
    ...scopes: string[]
  ): Promise<Claims> {
    return this.#check(request.headers.get("authorization"), scopes)
  }

  /** guard for Express, Connect and node:http. The caller is req.mandra. */
  middleware(...scopes: string[]) {
    return async (
      req: Incoming,
      res: Outgoing,
      next: (error?: unknown) => void
    ): Promise<void> => {
      try {
        const sent = req.headers.authorization
        req.mandra = await this.#check(
          typeof sent === "string" ? sent : null,
          scopes
        )
      } catch (e) {
        if (!(e instanceof MandraError)) return next(e)
        res.writeHead(e.status, e.headers()).end(e.text())
        return
      }
      next()
    }
  }

  /** Reads the logout_token that Mandra posts to your app's sign-out address
   * when somebody signs out. End your own session that began with an ID token
   * whose sid is session, then answer 204. Throws a MandraError with status 400
   * or 503; anything but 2xx is tried again. */
  async signedOut(logoutToken: string): Promise<SignOut> {
    const no = (why: string) => new MandraError(why, 400, "invalid_request")
    const { typ, claims: c } = await this.open(logoutToken).catch((e) => {
      throw e instanceof MandraError && e.status === 401 ? no(e.message) : e
    })
    const events = c.events as Record<string, unknown> | null | undefined
    if (
      events?.[SIGN_OUT] === undefined ||
      typ === ACCESS ||
      c.nonce !== undefined ||
      !c.sub ||
      !text(c.sid)
    )
      throw no("not a logout token")
    return { person: c.sub, session: text(c.sid) }
  }

  async #check(authorization: string | null, scopes: string[]) {
    const token = /^bearer +(\S+)$/i.exec(authorization ?? "")?.[1]
    if (!token)
      throw new MandraError("no access token", 401, "invalid_request", {
        challenge: this.#challenge("", scopes),
      })
    const claims = await this.verify(token).catch((e) => {
      if (!(e instanceof MandraError) || e.status !== 401) throw e
      throw new MandraError(e.message, 401, e.code, {
        challenge: this.#challenge(e.code, scopes),
      })
    })
    const missing = scopes.find((s) => !claims.scopes.includes(s))
    if (missing !== undefined)
      throw new MandraError(
        `the token lacks ${missing}`,
        403,
        "insufficient_scope",
        { challenge: this.#challenge("insufficient_scope", scopes) }
      )
    return claims
  }

  /** The claims of any of Mandra's tokens, once its signature, issuer, audience
   * and dates are right. What the token is for is left to the caller.
   * @internal */
  async open(token: string): Promise<{ typ: string; claims: JWTPayload }> {
    if (typeof token !== "string" || token.length > MAX_TOKEN)
      throw invalid("the token is too long")
    if (/\s/.test(token)) throw invalid("not a token")
    try {
      const { payload, protectedHeader } = await jwtVerify(
        token,
        ({ kid }) => this.#key(text(kid)),
        {
          algorithms: ["ES256"],
          issuer: this.#remote.issuer,
          audience: this.#audiences,
          clockTolerance: LEEWAY,
          requiredClaims: ["exp"],
        }
      )
      const typ = text(protectedHeader.typ).toLowerCase()
      return { typ: typ.replace(/^application\//, ""), claims: payload }
    } catch (e) {
      if (e instanceof errors.JOSEError) throw invalid(e.message)
      throw e
    }
  }

  /* A key that is not known yet may be new, so it is looked for once; made-up
     ids cannot cause more than a fetch per FETCH_GAP. */
  async #key(id: string): Promise<CryptoKey> {
    if (!id) throw invalid("no key id")
    const known = this.#fresh()?.byId.get(id)
    if (known) {
      if (Date.now() - this.#keys!.at > REFRESH_AFTER) void this.#refresh()
      return known
    }
    await this.#refresh()
    const now = this.#fresh()
    if (!now) throw unavailable("Mandra's keys could not be read")
    const key = now.byId.get(id)
    if (!key) throw invalid("unknown key")
    return key
  }

  #fresh() {
    return this.#keys && Date.now() - this.#keys.at < KEYS_LAST
      ? this.#keys
      : undefined
  }

  #refresh(): Promise<void> {
    if (this.#fetching) return this.#fetching
    if (Date.now() - this.#tried < FETCH_GAP) return Promise.resolve()
    this.#tried = Date.now()
    this.#fetching = this.#load().finally(() => (this.#fetching = undefined))
    return this.#fetching
  }

  /* Never fails: without an answer the keys stay as they are, and grow old. */
  async #load() {
    try {
      const { ok, body } = await this.#remote.send("/.well-known/jwks.json", {})
      if (!ok || !Array.isArray(body.keys)) return
      const byId = new Map<string, CryptoKey>()
      for (const k of body.keys as JWK[]) {
        // A kind of key that is not known here is for somebody else.
        if (!text(k?.kid) || k.use !== "sig" || k.alg !== "ES256" || k.d)
          continue
        const key = await importJWK(k, "ES256").catch(() => undefined)
        if (key && "type" in key && key.type === "public")
          byId.set(k.kid!, key as CryptoKey)
      }
      if (byId.size) this.#keys = { byId, at: Date.now() }
    } catch {
      // As above.
    }
  }
}
