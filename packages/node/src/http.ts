export const VERSION = "0.1.0-rc.0"
const TIMEOUT = 10_000
const MAX_ANSWER = 8 << 20

const TEXT: Record<number, string> = {
  400: "Bad Request",
  401: "Unauthorized",
  403: "Forbidden",
  503: "Service Unavailable",
}

/** Something refused. The message is for your log; response() is for the
 * caller of your API. */
export class MandraError extends Error {
  override name = "MandraError"
  /** 503 means that Mandra could not be asked, and nothing can be said. */
  readonly status: number
  /** A word to act on: invalid_token, invalid_grant, consent_required,
   * access_denied, unavailable and others. */
  readonly code: string
  /** The WWW-Authenticate header to answer with. */
  readonly challenge: string
  /** Mandra's own id for a failed call, to quote to whoever runs it. */
  readonly trace: string

  constructor(
    message: string,
    status: number,
    code: string,
    more: { challenge?: string; trace?: string } = {}
  ) {
    super(message)
    this.status = status
    this.code = code
    this.challenge = more.challenge ?? ""
    this.trace = more.trace ?? ""
  }

  headers(): Record<string, string> {
    return {
      "cache-control": "no-store",
      ...(this.challenge && { "www-authenticate": this.challenge }),
      ...(this.status === 503 && { "retry-after": "10" }),
    }
  }

  /** The status in words. */
  text(): string {
    return TEXT[this.status] ?? "Refused"
  }

  response(): Response {
    return new Response(this.text(), {
      status: this.status,
      headers: this.headers(),
    })
  }
}

export const unavailable = (why: string) =>
  new MandraError(why, 503, "unavailable")

/** Whether it will pass by itself. */
export const passes = (e: unknown) =>
  e instanceof MandraError && (e.status >= 500 || e.status === 429)

export const text = (v: unknown) => (typeof v === "string" ? v : "")

export type Json = Record<string, unknown>
const isObject = (v: unknown): v is Json =>
  typeof v === "object" && v !== null && !Array.isArray(v)

/** Mandra's address without a slash at the end. Secrets and keys go there, so
 * it is https, or this computer. */
export function checkIssuer(issuer: string): string {
  const bad = (why: string) => new TypeError(`mandra: the issuer ${why}`)
  let url: URL
  try {
    url = new URL(issuer)
  } catch {
    throw bad("is not a complete address")
  }
  if (!url.hostname || url.username || url.password || /[?#]/.test(issuer))
    throw bad("is not a complete address")
  const here =
    url.hostname === "localhost" ||
    url.hostname === "[::1]" ||
    /^127\.\d+\.\d+\.\d+$/.test(url.hostname)
  if (url.protocol !== "https:" && !(url.protocol === "http:" && here))
    throw bad("must use https")
  return issuer.replace(/\/+$/, "")
}

/** Reads no more than MAX_ANSWER. */
async function read(res: Response): Promise<string> {
  const parts: Uint8Array[] = []
  let size = 0
  for await (const part of res.body ?? []) {
    if ((size += part.length) > MAX_ANSWER)
      throw unavailable("Mandra's answer is too large")
    parts.push(part)
  }
  return new TextDecoder().decode(Buffer.concat(parts))
}

/** How an app or a service account proves itself. */
export type Login = () => Promise<{
  basic?: [string, string]
  form?: Record<string, string>
}>

/** A Mandra to call. */
export class Remote {
  readonly issuer: string
  readonly #fetch: typeof fetch

  constructor(issuer: string, own?: typeof fetch) {
    this.issuer = checkIssuer(issuer)
    this.#fetch = own ?? fetch
  }

  async send(
    path: string,
    init: { method?: string; headers?: Record<string, string>; body?: string },
    signal?: AbortSignal
  ): Promise<{ status: number; ok: boolean; body: Json }> {
    const limit = AbortSignal.timeout(TIMEOUT)
    let res: Response
    let raw: string
    try {
      const call = this.#fetch // without this as its this
      res = await call(this.issuer + path, {
        ...init,
        headers: {
          accept: "application/json",
          "user-agent": `mandra-node/${VERSION}`,
          ...init.headers,
        },
        // Mandra sends none, and one would carry a secret to somewhere else.
        redirect: "manual",
        signal: signal ? AbortSignal.any([signal, limit]) : limit,
      })
      raw = await read(res)
    } catch (e) {
      signal?.throwIfAborted()
      if (e instanceof MandraError) throw e
      throw unavailable("Mandra did not answer")
    }
    let body: unknown
    try {
      body = raw === "" ? {} : JSON.parse(raw)
    } catch {
      if (res.ok) throw unavailable("Mandra's answer is not JSON")
    }
    return { status: res.status, ok: res.ok, body: isObject(body) ? body : {} }
  }

  /** Sends a form to one of the OAuth endpoints. */
  async post(
    path: string,
    fields: Record<string, string | undefined>,
    login: Login,
    signal?: AbortSignal
  ): Promise<Json> {
    const { basic, form } = await login()
    const body = new URLSearchParams()
    for (const [name, value] of Object.entries({ ...fields, ...form }))
      if (value) body.set(name, value)
    const headers: Record<string, string> = {
      "content-type": "application/x-www-form-urlencoded",
    }
    if (basic) {
      // RFC 6749, section 2.3.1: both are form-encoded first.
      const [id, secret] = basic.map((v) =>
        new URLSearchParams([["", v]]).toString().slice(1)
      )
      headers.authorization = `Basic ${btoa(`${id}:${secret}`)}`
    }
    const res = await this.send(
      path,
      { method: "POST", headers, body: body.toString() },
      signal
    )
    if (res.ok) return res.body
    const code = text(res.body.error) || `http_${res.status}`
    throw new MandraError(
      `Mandra refused: ${code}: ${text(res.body.error_description)}`,
      code === "temporarily_unavailable" ? 503 : res.status,
      code
    )
  }
}

/** The tokens in an answer of the token endpoint. */
export function readTokens(body: Json, asked: number) {
  const { access_token, expires_in, token_type } = body
  if (
    !text(access_token) ||
    typeof expires_in !== "number" ||
    !(expires_in > 0) ||
    text(token_type).toLowerCase() !== "bearer"
  )
    throw new MandraError(
      "the answer has no access token",
      502,
      "invalid_answer"
    )
  return {
    accessToken: text(access_token),
    scopes: text(body.scope).split(" ").filter(Boolean),
    expires: new Date(asked + expires_in * 1000),
  }
}

/** Seconds between questions; 5 when Mandra does not say. */
export const intervalOf = (v: unknown) =>
  typeof v === "number" && v > 0 ? v : 5

const sleep = (ms: number, signal?: AbortSignal) =>
  new Promise<void>((done, fail) => {
    signal?.throwIfAborted()
    const stop = () => {
      clearTimeout(timer)
      fail(signal!.reason)
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", stop)
      done()
    }, ms)
    signal?.addEventListener("abort", stop, { once: true })
  })

/** Asks again and again until there is an answer. Without one from Mandra it
 * goes on, more slowly. */
export async function wait<T>(
  until: Date,
  interval: number,
  ask: () => Promise<T>,
  signal?: AbortSignal
): Promise<T> {
  for (;;) {
    if (Date.now() > until.getTime())
      throw new MandraError("nobody answered in time", 400, "expired_token")
    await sleep(interval * 1000, signal)
    try {
      return await ask()
    } catch (e) {
      if (!(e instanceof MandraError)) throw e
      if (e.code === "authorization_pending") continue
      if (e.code === "slow_down") interval += 5
      else if (passes(e)) interval = Math.min(interval * 2, 60)
      else throw e
    }
  }
}
