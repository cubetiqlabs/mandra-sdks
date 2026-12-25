import { MandraError, Remote, text } from "./http.ts"
import type { Claims } from "./verifier.ts"

export type APIOptions = {
  /** Mandra's public address. */
  issuer: string
  /** The organization, org_.... */
  org: string
  /** A service account's key, mnd_.... Keep it on a server. */
  key: string
  /** Your own fetch, for a proxy or a private certificate authority. */
  fetch?: typeof fetch
}

/** Where a permission is needed; the whole organization when left out. */
export type Where = { project?: string; app?: string }

export type KeyInfo = {
  valid: boolean
  key_id?: string
  service_account_id?: string
  kind?: "service" | "agent"
  project_id?: string
  scopes?: string[]
  expires_at?: string | null
}

/** Refuses a path that could leave the organization, as an id from somebody
 * else could make it. @internal */
export function checkPath(path: string): void {
  const route = path.split("?")[0]!
  const dots = (part: string) => /^(\.|%2e){1,2}$/i.test(part)
  if (
    (route && !route.startsWith("/")) ||
    route.startsWith("//") ||
    /[\\]/.test(route) ||
    /[\x00-\x20#\x7f]/.test(path) ||
    route.split("/").some(dots)
  )
    throw new TypeError("mandra: that is not a path of the API")
}

/** Calls Mandra's API for one organization. Make one and share it. */
export class API {
  readonly #remote: Remote
  readonly #org: string
  readonly #key: string

  constructor(options: APIOptions) {
    if (!options.org || !options.key)
      throw new TypeError("mandra: the organization's id or the key is missing")
    if (/[/?]/.test(options.org))
      throw new TypeError("mandra: that is not an organization's id")
    checkPath(`/${options.org}`)
    this.#remote = new Remote(options.issuer, options.fetch)
    this.#org = options.org
    this.#key = options.key
  }

  /** Whether a caller may do all of these, right now. It is what to ask about a
   * token: an agent or a service account may do only what its scopes say too,
   * whatever the person or account behind it may do. */
  async allows(
    caller: Claims,
    permissions: string | string[],
    where: Where = {}
  ): Promise<boolean> {
    if (
      (caller.agent || caller.actor || caller.subject.startsWith("sa_")) &&
      ![permissions].flat().every((p) => caller.scopes.includes(p))
    )
      return false
    return this.can(caller.subject, permissions, where)
  }

  /** Whether a person or service account may do all of these, right now. For
   * whoever sent a token use allows. */
  async can(
    who: string,
    permissions: string | string[],
    where: Where = {}
  ): Promise<boolean> {
    const wanted = [permissions].flat()
    if (!who || !wanted.length || !wanted.every(Boolean))
      throw new TypeError("mandra: say who, and which permissions")
    const got = await this.request<{ allowed?: unknown }>(
      "POST",
      "/permissions/check",
      {
        [who.startsWith("sa_") ? "service_account_id" : "user_id"]: who,
        permissions: wanted,
        ...(where.project && { project_id: where.project }),
        ...(where.app && { app_id: where.app }),
      }
    )
    return got.allowed === true
  }

  /** Looks up an API key that a customer sent you. Check valid. */
  verifyKey(key: string): Promise<KeyInfo> {
    return this.request("POST", "/keys/verify", { key })
  }

  /** Goes through every page of a list, such as "/members". query may filter
   * it. */
  async *list<T = Record<string, unknown>>(
    path: string,
    query: Record<string, string> = {}
  ): AsyncGenerator<T, void, undefined> {
    if (path.includes("?"))
      throw new TypeError("mandra: give the query by itself")
    let seen = 0
    for (let page = 1; ; page++) {
      const q = new URLSearchParams({
        ...query,
        limit: "100",
        page: String(page),
      })
      const { data = [], total = 0 } = await this.request<{
        data?: T[]
        total?: number
      }>("GET", `${path}?${q}`)
      yield* data
      seen += data.length
      if (!data.length || seen >= total) return
    }
  }

  /** Any other call. path is what comes after /v1/orgs/:org; put ids through
   * encodeURIComponent. Throws a MandraError with the status, and 503 when
   * Mandra did not answer. */
  async request<T = unknown>(
    method: string,
    path: string,
    body?: unknown
  ): Promise<T> {
    checkPath(path)
    const res = await this.#remote.send(
      `/v1/orgs/${encodeURIComponent(this.#org)}${path}`,
      {
        method,
        headers: {
          authorization: `Bearer ${this.#key}`,
          ...(body !== undefined && { "content-type": "application/json" }),
        },
        ...(body !== undefined && { body: JSON.stringify(body) }),
      }
    )
    if (res.ok) return res.body as T
    throw new MandraError(
      text(res.body.detail) ||
        text(res.body.title) ||
        `Mandra answered ${res.status}`,
      res.status,
      res.status >= 500 ? "unavailable" : "refused",
      { trace: text(res.body.trace_id) }
    )
  }
}
