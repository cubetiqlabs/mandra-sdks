import { introspect } from "./app.ts"
import {
  intervalOf,
  type Login,
  MandraError,
  passes,
  readTokens,
  Remote,
  text,
  wait,
} from "./http.ts"
import { signerOf } from "./key.ts"
import type { Claims } from "./verifier.ts"

const RENEW_BEFORE = 120_000
const LEEWAY = 30_000
const RETRY_AFTER = 1_000
const MAX_KEPT = 1000 // tokens kept at once

export type MachineOptions = {
  /** Mandra's public address. */
  issuer: string
  /** A service account's or an agent's id, sa_.... */
  id: string
  /** Its key, mnd_.... */
  key?: string
  /** Instead of a key: a private key of its own, as newOwnKey made it. It is never
   * sent, so there is nothing to steal on the way or at Mandra. The best way for
   * an agent. */
  privateKey?: string
  /** Instead of a key: the token that GitHub Actions, Kubernetes or a cloud
   * gives what runs there, so there is nothing to store. Called each time one is
   * needed; its only audience must be the issuer. */
  platformToken?: () => Promise<string> | string
  /** Your own fetch, for a proxy or a private certificate authority. */
  fetch?: typeof fetch
}

/** A token to act for a person with. It is not renewed. */
export type Acting = { accessToken: string; scopes: string[]; expires: Date }

/** One action that a person is asked to approve. */
export type Approval = {
  /** Their id or email address. */
  person: string
  scopes: string[]
  /** What they read, such as "Refund order 17, 25.50 USD". */
  message: string
  /** The action for your API to check: 1 to 5 objects, each with a type and at
   * most 10 texts, numbers or booleans. */
  details: ({ type: string } & Record<string, string | number | boolean>)[]
  /** How long they have, in seconds: 600 when left out, at most 86400. */
  life?: number
}

/** An approval that somebody is thinking about. */
export type Asked = { id: string; expires: Date; interval: number }

type Kept = {
  token: string
  ends: number
  getting?: Promise<string>
  /* While Mandra is away, the last failure answers for a moment. */
  failed: number
  error?: unknown
}

/** Gets tokens as a service account or an agent. Make one and share it. */
export class Machine {
  readonly #remote: Remote
  readonly #id: string
  readonly #keyed: boolean
  readonly #login: Login
  readonly #kept = new Map<string, Kept>()

  constructor(options: MachineOptions) {
    const { issuer, id, key, privateKey, platformToken } = options
    if (!id) throw new TypeError("mandra: the service account's id is missing")
    const ways = [key, privateKey, platformToken].filter((v) => !!v)
    if (ways.length !== 1)
      throw new TypeError("mandra: give a key, a privateKey or platformToken")
    this.#remote = new Remote(issuer, options.fetch)
    this.#id = id
    this.#keyed = !!key
    const statement =
      privateKey && signerOf(privateKey, id, this.#remote.issuer)
    this.#login = async () => {
      if (key) return { basic: [id, key] }
      const token = statement ? statement() : await platformToken!()
      if (!token)
        throw new TypeError("mandra: the platform gave an empty token")
      return {
        form: {
          client_id: id,
          client_assertion_type:
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
          client_assertion: token,
        },
      }
    }
  }

  /** An access token to call a product's API with. It is kept and used again
   * until shortly before it ends, so ask each time you need it. scopes are all
   * that the roles and the key allow when left out; resource is a tool's
   * address, for a token that works only there. */
  async token(
    want: { scopes?: string[]; resource?: string } = {}
  ): Promise<string> {
    const scope = [...new Set(want.scopes)].sort().join(" ")
    const name = `${want.resource ?? ""}\n${scope}`
    let kept = this.#kept.get(name)
    if (!kept) {
      if (this.#kept.size >= MAX_KEPT) this.#kept.clear()
      kept = { token: "", ends: 0, failed: -Infinity }
      this.#kept.set(name, kept)
    }
    if (kept.ends - Date.now() > RENEW_BEFORE) return kept.token
    const k = kept
    k.getting ??= this.#renew(k, scope, want.resource).finally(
      () => (k.getting = undefined)
    )
    return k.getting
  }

  async #renew(kept: Kept, scope: string, resource?: string): Promise<string> {
    const now = Date.now()
    if (now - kept.failed > RETRY_AFTER) {
      try {
        const got = readTokens(
          await this.#remote.post(
            "/oauth2/token",
            { grant_type: "client_credentials", scope, resource },
            this.#login
          ),
          now
        )
        kept.ends = got.expires.getTime()
        return (kept.token = got.accessToken)
      } catch (e) {
        if (!passes(e)) throw e
        kept.failed = Date.now()
        kept.error = e
      }
    }
    if (kept.ends - now > LEEWAY) return kept.token // it still works
    throw kept.error
  }

  async #acting(
    form: Record<string, string>,
    signal?: AbortSignal
  ): Promise<Acting> {
    const asked = Date.now()
    return readTokens(
      await this.#remote.post("/oauth2/token", form, this.#login, signal),
      asked
    )
  }

  /** Gets a token for this agent to act for a person (RFC 8693). personToken is
   * the access token that your app got when they signed in. The code
   * consent_required means that they have not allowed it: send them to allowUrl
   * with the same scopes, and try again after. */
  actFor(personToken: string, ...scopes: string[]): Promise<Acting> {
    return this.#acting({
      grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
      subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
      subject_token: personToken,
      scope: scopes.join(" "),
    })
  }

  /** The page where a person lets this agent act for them. */
  allowUrl(...scopes: string[]): string {
    const query = new URLSearchParams({
      agent: this.#id,
      scope: scopes.join(" "),
    })
    return `${this.#remote.issuer}/allow?${query}`
  }

  /** Asks a person before this agent does something (OpenID CIBA). Then call
   * answer. */
  async ask(approval: Approval): Promise<Asked> {
    const asked = Date.now()
    const body = await this.#remote.post(
      "/oauth2/bc-authorize",
      {
        scope: ["openid", ...approval.scopes].join(" "),
        login_hint: approval.person,
        binding_message: approval.message,
        authorization_details: JSON.stringify(approval.details),
        requested_expiry: approval.life?.toString(),
      },
      this.#login
    )
    const id = text(body.auth_req_id)
    const life = Number(body.expires_in)
    if (!id || !(life > 0))
      throw new MandraError(
        "the answer has no request id",
        502,
        "invalid_answer"
      )
    return {
      id,
      expires: new Date(asked + life * 1000),
      interval: intervalOf(body.interval),
    }
  }

  /** Waits for what the person says. The code access_denied means no, and
   * expired_token that they took too long. The token is for that one action. */
  answer(
    asked: Asked,
    options: { signal?: AbortSignal } = {}
  ): Promise<Acting> {
    return wait(
      asked.expires,
      asked.interval,
      () =>
        this.#acting(
          {
            grant_type: "urn:openid:params:grant-type:ciba",
            auth_req_id: asked.id,
          },
          options.signal
        ),
      options.signal
    )
  }

  /** Asks Mandra whether an access token still counts, where a sign-out must be
   * noticed at once. It is a call for each question. null is a token that does
   * not count. It needs a key. */
  async introspect(token: string): Promise<Claims | null> {
    if (!this.#keyed)
      throw new TypeError(
        "mandra: only a service account with a key can introspect"
      )
    return introspect(this.#remote, token, this.#login)
  }
}
