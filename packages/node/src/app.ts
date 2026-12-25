import { createHash, randomBytes, timingSafeEqual } from "node:crypto"
import {
  intervalOf,
  type Login,
  MandraError,
  readTokens,
  Remote,
  text,
  wait,
} from "./http.ts"
import { ACCESS, type Claims, claimsOf, Verifier } from "./verifier.ts"

const LEEWAY = 30 // seconds

export type AppOptions = {
  /** Mandra's public address. */
  issuer: string
  /** The app's id, app_.... */
  id: string
  /** A web app's secret. A native app or a command line tool has none. */
  secret?: string
  /** Your own fetch, for a proxy or a private certificate authority. */
  fetch?: typeof fetch
}

/** What to ask for. */
export type SignIn = {
  /** One of the app's redirect addresses, letter by letter. */
  redirectUri: string
  /** openid, profile and email when left out. Add offline_access for a refresh
   * token. */
  scopes?: string[]
  /** none for a silent check, login for a fresh sign-in. */
  prompt?: "none" | "login" | "consent" | "select_account"
  /** Refuse a sign-in that is older, in seconds. */
  maxAge?: number
  /** The email address to fill in. */
  loginHint?: string
  /** A tool's address, for a token that works only there. No ID token comes
   * with it. */
  resource?: string
}

/** A sign-in that has begun. Send the browser to url, and keep flow where only
 * that browser's next request finds it: in its session on your server, or in an
 * encrypted cookie that is HttpOnly, Secure and SameSite=Lax. It is good once:
 * remove it before finish. */
export type Flow = {
  state: string
  nonce: string
  verifier: string
  redirectUri: string
  resource?: string
  maxAge?: number
}

/** Who signed in. Their name and address are in userInfo. */
export type Person = {
  /** usr_..., which never changes. Use it, not the address, as your key. */
  id: string
  /** What a sign-out will name: keep it with your own session. */
  session: string
  signedIn: Date
  /** How they proved who they are: mfa, sso and others (amr). */
  methods: string[]
}

/** What a sign-in gives. */
export type Tokens = {
  /** For your own API, for ten minutes. */
  accessToken: string
  /** Gets the next one. Store it as a secret, and replace it each time. Empty
   * without offline_access. */
  refreshToken: string
  /** For signOutUrl. Who signed in is in person. */
  idToken: string
  /** What the person allowed, which may be less than you asked. */
  scopes: string[]
  expires: Date
  /** Missing when no ID token came: with a resource, or without openid. */
  person?: Person
}

/** What a person let the app know. */
export type UserInfo = {
  id: string
  name?: string
  email?: string
  emailVerified?: boolean
  groups?: string[]
}

/** A sign-in on a device without a browser. Show the person verificationUri and
 * userCode; verificationUriComplete is for a QR code. */
export type DeviceSignIn = {
  userCode: string
  verificationUri: string
  verificationUriComplete: string
  /** This device's secret. */
  code: string
  expires: Date
  /** Seconds between questions. */
  interval: number
  resource?: string
}

const random = () => randomBytes(32).toString("base64url")

/** @internal */
export const challengeOf = (verifier: string) =>
  createHash("sha256").update(verifier).digest("base64url")

function same(a: string, b: string) {
  const [x, y] = [Buffer.from(a), Buffer.from(b)]
  return x.length === y.length && timingSafeEqual(x, y)
}

const refuse = (why: string) => new MandraError(why, 400, "invalid_answer")

const scopeOf = ({ scopes, resource }: Partial<SignIn>) =>
  (scopes ?? (resource ? [] : ["openid", "profile", "email"])).join(" ")

/** Signs people in to one app. Make one and share it. */
export class App {
  readonly #remote: Remote
  readonly #id: string
  readonly #secret: string
  readonly #verifier: Verifier

  constructor(options: AppOptions) {
    if (!options.id) throw new TypeError("mandra: the app's id is missing")
    this.#remote = new Remote(options.issuer, options.fetch)
    this.#id = options.id
    this.#secret = options.secret ?? ""
    this.#verifier = new Verifier({
      issuer: options.issuer,
      audiences: [options.id],
      fetch: options.fetch,
    })
  }

  #login: Login = async () =>
    this.#secret
      ? { basic: [this.#id, this.#secret] }
      : { form: { client_id: this.#id } }

  /** Begins a sign-in. */
  signIn(ask: SignIn): { url: string; flow: Flow } {
    if (!ask.redirectUri)
      throw new TypeError("mandra: the redirect address is missing")
    const flow: Flow = {
      state: random(),
      nonce: random(),
      verifier: random(),
      redirectUri: ask.redirectUri,
      ...(ask.resource && { resource: ask.resource }),
      ...(ask.maxAge !== undefined && { maxAge: ask.maxAge }),
    }
    const query = new URLSearchParams({
      response_type: "code",
      client_id: this.#id,
      redirect_uri: ask.redirectUri,
      state: flow.state,
      nonce: flow.nonce,
      code_challenge: challengeOf(flow.verifier),
      code_challenge_method: "S256",
    })
    for (const [name, value] of Object.entries({
      scope: scopeOf(ask),
      prompt: ask.prompt,
      login_hint: ask.loginHint,
      resource: ask.resource,
      max_age: ask.maxAge?.toString(),
    }))
      if (value) query.set(name, value)
    return { url: `${this.#remote.issuer}/oauth2/authorize?${query}`, flow }
  }

  /** Ends a sign-in, when the browser is back at the redirect address. callback
   * is that request's address or query. Throws a MandraError: its code is
   * access_denied and the like when Mandra or the person said no, and
   * invalid_answer when the answer is not for this flow. */
  async finish(
    flow: Flow | null | undefined,
    callback: string | URL | URLSearchParams
  ): Promise<Tokens> {
    if (!flow?.state || !flow.verifier || !flow.nonce)
      throw refuse("no sign-in has begun in this browser")
    const query =
      callback instanceof URLSearchParams
        ? callback
        : new URL(callback, "http://localhost").searchParams
    for (const name of ["state", "iss", "code", "error"])
      if (query.getAll(name).length > 1) throw refuse(`${name} came twice`)
    if (!same(query.get("state") ?? "", flow.state))
      throw refuse("the state is of another sign-in")
    const error = query.get("error")
    const iss = query.get("iss")
    // RFC 9207: an answer of another server is not mixed up with ours.
    if (iss !== this.#remote.issuer && (iss || !error))
      throw refuse("the answer is of another issuer")
    if (error)
      throw new MandraError(
        `Mandra refused: ${error}: ${query.get("error_description") ?? ""}`,
        400,
        error
      )
    const code = query.get("code")
    if (!code) throw refuse("no code")
    const tokens = await this.#tokens(
      {
        grant_type: "authorization_code",
        code,
        redirect_uri: flow.redirectUri,
        code_verifier: flow.verifier,
        resource: flow.resource,
      },
      flow.nonce
    )
    if (!tokens.person && !flow.resource) throw refuse("no ID token came")
    if (
      flow.maxAge !== undefined &&
      tokens.person &&
      Date.now() - tokens.person.signedIn.getTime() >
        (flow.maxAge + LEEWAY) * 1000
    )
      throw refuse("the sign-in is too old")
    return tokens
  }

  /** Gets the next tokens. Keep the new refreshToken: the old one ends. The code
   * invalid_grant means that the person has to sign in again. Give the resource
   * again if the sign-in had one. */
  async refresh(refreshToken: string, resource?: string): Promise<Tokens> {
    const tokens = await this.#tokens({
      grant_type: "refresh_token",
      refresh_token: refreshToken,
      resource,
    })
    return {
      ...tokens,
      refreshToken: tokens.refreshToken || refreshToken,
    }
  }

  async #tokens(
    form: Record<string, string | undefined>,
    nonce?: string,
    signal?: AbortSignal
  ): Promise<Tokens> {
    const asked = Date.now()
    const body = await this.#remote.post(
      "/oauth2/token",
      form,
      this.#login,
      signal
    )
    const idToken = text(body.id_token)
    return {
      ...readTokens(body, asked),
      refreshToken: text(body.refresh_token),
      idToken,
      ...(idToken && { person: await this.person(idToken, nonce) }),
    }
  }

  /** Checks an ID token. nonce is left out when the request could not have one.
   * @internal */
  async person(idToken: string, nonce?: string): Promise<Person> {
    const { typ, claims: c } = await this.#verifier.open(idToken).catch((e) => {
      throw e instanceof MandraError && e.status === 401 ? refuse(e.message) : e
    })
    if (
      !c.sub ||
      typ === ACCESS ||
      c.token_use !== undefined ||
      c.events !== undefined
    )
      throw refuse("not an ID token")
    if (c.azp !== undefined && c.azp !== this.#id)
      throw refuse("an ID token of another app")
    if (nonce !== undefined && !same(text(c.nonce), nonce))
      throw refuse("the nonce is of another sign-in")
    return {
      id: c.sub,
      session: text(c.sid),
      signedIn: new Date(Number(c.auth_time ?? 0) * 1000),
      methods: Array.isArray(c.amr) ? c.amr : [],
    }
  }

  /** Asks who an access token is for. It refuses at once after a sign-out.
   * person is tokens.person.id, so that nobody else's answer is taken for
   * theirs. */
  async userInfo(accessToken: string, person: string): Promise<UserInfo> {
    const { ok, status, body } = await this.#remote.send("/userinfo", {
      headers: { authorization: `Bearer ${accessToken}` },
    })
    if (!ok) {
      const code = text(body.error) || "invalid_token"
      throw new MandraError(`Mandra refused: ${code}`, status, code)
    }
    if (!person || body.sub !== person)
      throw refuse("the answer is about somebody else")
    return {
      id: person,
      ...(typeof body.name === "string" && { name: body.name }),
      ...(typeof body.email === "string" && {
        email: body.email,
        emailVerified: body.email_verified === true,
      }),
      ...(Array.isArray(body.groups) && { groups: body.groups }),
    }
  }

  /** Ends this sign-in to the app. Either of its tokens will do. */
  async revoke(token: string): Promise<void> {
    await this.#remote.post("/oauth2/revoke", { token }, this.#login)
  }

  /** Where to send the browser to sign out of Mandra too. next is one of the
   * app's sign-out redirect addresses. */
  signOutUrl(idToken?: string, next?: string): string {
    const query = new URLSearchParams({ client_id: this.#id })
    if (idToken) query.set("id_token_hint", idToken)
    if (next) query.set("post_logout_redirect_uri", next)
    return `${this.#remote.issuer}/oauth2/logout?${query}`
  }

  /** Asks Mandra whether an access token still counts, where a sign-out must be
   * noticed at once. It is a call for each question. null is a token that does
   * not count. The app needs a secret. */
  async introspect(token: string): Promise<Claims | null> {
    if (!this.#secret)
      throw new TypeError("mandra: only an app with a secret can introspect")
    return introspect(this.#remote, token, this.#login)
  }

  /** Begins a sign-in on a device, for a command line tool or a television
   * (RFC 8628). Then call waitDevice. */
  async startDevice(
    ask: Pick<SignIn, "scopes" | "resource"> = {}
  ): Promise<DeviceSignIn> {
    const asked = Date.now()
    const body = await this.#remote.post(
      "/oauth2/device_authorization",
      { scope: scopeOf(ask), resource: ask.resource },
      this.#login
    )
    const [code, userCode, verificationUri] = [
      text(body.device_code),
      text(body.user_code),
      text(body.verification_uri),
    ]
    const life = Number(body.expires_in)
    if (!code || !userCode || !verificationUri || !(life > 0))
      throw refuse("the answer has no device code")
    return {
      userCode,
      verificationUri,
      verificationUriComplete: text(body.verification_uri_complete),
      code,
      expires: new Date(asked + life * 1000),
      interval: intervalOf(body.interval),
      ...(ask.resource && { resource: ask.resource }),
    }
  }

  /** Waits for the person's answer. The code access_denied means no, and
   * expired_token that they took too long. */
  waitDevice(
    device: DeviceSignIn,
    options: { signal?: AbortSignal } = {}
  ): Promise<Tokens> {
    return wait(
      device.expires,
      device.interval,
      () =>
        this.#tokens(
          {
            grant_type: "urn:ietf:params:oauth:grant-type:device_code",
            device_code: device.code,
            resource: device.resource,
          },
          undefined,
          options.signal
        ),
      options.signal
    )
  }
}

export async function introspect(
  remote: Remote,
  token: string,
  login: Login
): Promise<Claims | null> {
  const body = await remote.post("/oauth2/introspect", { token }, login)
  if (body.active !== true || body.iss !== remote.issuer || !text(body.sub))
    return null
  return claimsOf(body)
}
