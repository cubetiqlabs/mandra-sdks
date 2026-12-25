/* Makes vectors.json: what every SDK here has to accept and refuse. The keys
   are thrown away, so nobody can sign another one, but for own_key.
     cd packages/node && npm ci && node ../../spec/generate.mjs */
import { createHmac, createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto"
import { writeFileSync } from "node:fs"

const issuer = "https://id.example.com"
const b64 = (v) =>
  Buffer.from(typeof v === "string" || Buffer.isBuffer(v) ? v : JSON.stringify(v)).toString("base64url")

const pair = (curve = "P-256") => generateKeyPairSync("ec", { namedCurve: curve })
const one = pair()
const two = pair()
const encryption = pair()
const stranger = pair()
const large = pair("P-384")
const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 })
const jwk = (key, kid, alg = "ES256", use = "sig") => ({ ...key.publicKey.export({ format: "jwk" }), kid, use, alg })

const token = (claims, { key = one, header = {}, hash = "sha256" } = {}) => {
  const input = `${b64({ alg: "ES256", kid: "one", ...header })}.${b64(claims)}`
  const by = key.privateKey.asymmetricKeyType === "rsa" ? key.privateKey : { key: key.privateKey, dsaEncoding: "ieee-p1363" }
  return `${input}.${sign(hash, Buffer.from(input), by).toString("base64url")}`
}
const without = (claims, ...names) => Object.fromEntries(Object.entries(claims).filter(([k]) => !names.includes(k)))

const far = 4102444800 // 2100
const past = 1767225600 // 2026-01-01
const access = {
  iss: issuer, aud: ["app_1"], sub: "usr_1", client_id: "app_1", org: "org_1", project: "prj_1",
  scope: "openid orders.read", token_use: "access", exp: far, iat: past, jti: "g.1",
}
const acting = { ...access, aud: ["prj_1"], act: { sub: "sa_1", iss: issuer, sub_profile: "ai_agent" } }
const seen = (more = {}) => ({
  subject: "usr_1", client: "app_1", org: "org_1", project: "prj_1", scopes: ["openid", "orders.read"],
  agent: false, actor: "", approval: "", details: [], ...more,
})
const good = token(access)
const [head, body, signature] = good.split(".")

// A signature in DER, as OpenSSL writes it, is not what a JWT has.
const der = `${head}.${body}.${sign("sha256", Buffer.from(`${head}.${body}`), one.privateKey).toString("base64url")}`
const hmacInput = `${b64({ alg: "HS256", kid: "one" })}.${body}`
const confused = `${hmacInput}.${createHmac("sha256", one.publicKey.export({ type: "spki", format: "pem" })).update(hmacInput).digest("base64url")}`

const tokens = [
  { name: "a person", token: good, want: seen() },
  { name: "the second key", token: token(access, { key: two, header: { kid: "two" } }), want: seen() },
  { name: "one audience as text", token: token({ ...access, aud: "prj_1" }), want: seen() },
  { name: "one of several audiences", token: token({ ...access, aud: ["app_9", "prj_1"] }), want: seen() },
  { name: "a claim that is new", token: token({ ...access, later: { a: 1 } }), want: seen() },
  { name: "no scope", token: token(without(access, "scope")), want: seen({ scopes: [] }) },
  {
    name: "an agent", token: token({ ...access, sub: "sa_1", client_id: "sa_1", sub_profile: "ai_agent" }),
    want: seen({ subject: "sa_1", client: "sa_1", agent: true }),
  },
  { name: "an agent for a person", token: token(acting), want: seen({ agent: true, actor: "sa_1" }) },
  {
    name: "an approved action",
    token: token({ ...acting, approval: "apr_1", authorization_details: [{ type: "refund", order: "17", amount: 25.5 }] }),
    want: seen({ agent: true, actor: "sa_1", approval: "apr_1", details: [{ type: "refund", order: "17", amount: 25.5 }] }),
  },

  // Mandra ID, "Checking one": typ says what it is, and before that token_use did.
  { name: "typ at+jwt", token: token(access, { header: { typ: "at+jwt" } }), want: seen() },
  { name: "typ at+jwt without token_use", token: token(without(access, "token_use"), { header: { typ: "at+jwt" } }), want: seen() },
  { name: "typ application/at+jwt", token: token(access, { header: { typ: "application/at+jwt" } }), want: seen() },
  { name: "typ in capitals", token: token(access, { header: { typ: "AT+JWT" } }), want: seen() },
  { name: "typ JWT", token: token(access, { header: { typ: "JWT" } }), want: seen() },

  { name: "typ JWT without token_use", token: token(without(access, "token_use"), { header: { typ: "JWT" } }) },
  { name: "typ of a sign-out", token: token(access, { header: { typ: "logout+jwt" } }) },
  { name: "typ of a client's statement", token: token(access, { header: { typ: "client-authentication+jwt" } }) },
  { name: "typ that only starts the same", token: token(access, { header: { typ: "at+jwt2" } }) },
  { name: "another issuer", token: token({ ...access, iss: "https://evil.example" }) },
  { name: "an issuer that only starts the same", token: token({ ...access, iss: issuer + ".evil.example" }) },
  { name: "no issuer", token: token(without(access, "iss")) },
  { name: "another audience", token: token({ ...access, aud: ["app_2"] }) },
  { name: "an audience that only starts the same", token: token({ ...access, aud: "app_11" }) },
  { name: "no audience", token: token(without(access, "aud")) },
  { name: "an empty audience", token: token({ ...access, aud: [] }) },
  { name: "expired", token: token({ ...access, exp: past }) },
  { name: "no expiry", token: token(without(access, "exp")) },
  { name: "an expiry in text", token: token({ ...access, exp: String(far) }) },
  { name: "not valid yet", token: token({ ...access, nbf: far - 1 }) },
  { name: "an ID token", token: token({ ...without(access, "token_use", "scope"), nonce: "n", sid: "ses_1" }) },
  { name: "another use", token: token({ ...access, token_use: "refresh" }) },
  { name: "no subject", token: token(without(access, "sub")) },
  { name: "an empty subject", token: token({ ...access, sub: "" }) },

  { name: "a stranger's signature", token: token(access, { key: stranger }) },
  { name: "the other key's signature", token: token(access, { key: two }) },
  { name: "a key nobody published", token: token(access, { key: stranger, header: { kid: "three" } }) },
  { name: "a key for encryption", token: token(access, { key: encryption, header: { kid: "encryption" } }) },
  { name: "no key id", token: token(access, { header: { kid: undefined } }) },
  { name: "a key in its own header", token: token(access, { key: stranger, header: { kid: undefined, jwk: stranger.publicKey.export({ format: "jwk" }) } }) },
  { name: "a published key of another kind", token: token(access, { key: rsa, header: { alg: "RS256", kid: "rsa" } }) },
  { name: "a published key of another curve", token: token(access, { key: large, header: { alg: "ES384", kid: "large" }, hash: "sha384" }) },
  { name: "a critical extension", token: token(access, { header: { crit: ["later"], later: 1 } }) },
  { name: "no signature", token: `${b64({ alg: "none", kid: "one" })}.${body}.` },
  { name: "the signature left out", token: `${head}.${body}.` },
  { name: "the public key as a password", token: confused },
  { name: "a DER signature", token: der },
  { name: "a zero signature", token: `${head}.${body}.${b64(Buffer.alloc(64))}` },
  { name: "changed claims", token: `${head}.${b64({ ...access, sub: "usr_2" })}.${signature}` },
  { name: "claims that are not an object", token: token(["usr_1"]) },
  { name: "nothing", token: "" },
  { name: "not a token", token: "x.y.z" },
  { name: "a part too many", token: `${good}.${signature}` },
  { name: "a space at the end", token: `${good} ` },
]

const event = "http://schemas.openid.net/event/backchannel-logout"
const logout = { iss: issuer, aud: ["app_1"], sub: "usr_1", sid: "ses_1", iat: past, exp: far, jti: "l.1", events: { [event]: {} } }
const signouts = [
  { name: "a sign-out", token: token(logout, { header: { typ: "logout+jwt" } }), want: { person: "usr_1", session: "ses_1" } },
  { name: "an access token", token: good },
  { name: "typ at+jwt", token: token(logout, { header: { typ: "at+jwt" } }) },
  { name: "another audience", token: token({ ...logout, aud: ["app_2"] }) },
  { name: "expired", token: token({ ...logout, exp: past }) },
  { name: "no event", token: token(without(logout, "events")) },
  { name: "another event", token: token({ ...logout, events: { "https://example.com/other": {} } }) },
  { name: "a nonce", token: token({ ...logout, nonce: "n" }) },
  { name: "no session", token: token(without(logout, "sid")) },
  { name: "no person", token: token(without(logout, "sub")) },
  { name: "a stranger's signature", token: token(logout, { key: stranger }) },
]
// A sign-out must not open an API.
tokens.push({ name: "a sign-out", token: signouts[0].token })

const id = { iss: issuer, aud: ["app_1"], azp: "app_1", sub: "usr_1", sid: "ses_1", nonce: "n-1", amr: ["pwd", "otp"], auth_time: past, iat: past, exp: far }
const identities = [
  { name: "a sign-in", token: token(id), want: { subject: "usr_1", session: "ses_1", methods: ["pwd", "otp"], signed_in: past } },
  { name: "typ at+jwt", token: token(id, { header: { typ: "at+jwt" } }) },
  { name: "another nonce", token: token({ ...id, nonce: "n-2" }) },
  { name: "no nonce", token: token(without(id, "nonce")) },
  { name: "another app", token: token({ ...id, aud: ["app_2"], azp: "app_2" }) },
  { name: "made for another app", token: token({ ...id, aud: ["app_1", "app_2"], azp: "app_2" }) },
  { name: "another issuer", token: token({ ...id, iss: "https://evil.example" }) },
  { name: "expired", token: token({ ...id, exp: past }) },
  { name: "an access token", token: token({ ...access, nonce: "n-1" }) },
  { name: "a sign-out", token: token({ ...logout, nonce: "n-1" }) },
  { name: "no person", token: token(without(id, "sub")) },
  { name: "a stranger's signature", token: token(id, { key: stranger }) },
]

// A program's own key pair. Its name is the thumbprint of RFC 7638. This private
// key is only for tests: everybody can read it.
const own = pair()
const { kty, crv, x, y, d } = own.privateKey.export({ format: "jwk" })
const thumbprint = createHash("sha256").update(JSON.stringify({ crv, kty, x, y })).digest("base64url")

const secret = randomBytes(32)
const text = '{"type":"member.joined","timestamp":"2026-01-01T00:00:00Z","data":{"id":"evt_1","name":"សុខា"}}'
const now = 1767225600
const signed = (at = now, by = secret, name = "evt_1", sent = text) =>
  "v1," + createHmac("sha256", by).update(`${name}.${at}.${sent}`).digest("base64")
const message = (more = {}) => ({ id: "evt_1", timestamp: String(now), signature: signed(), body: text, ...more })
const webhooks = [
  { name: "a message", ...message(), ok: true },
  { name: "while a secret is replaced", ...message({ signature: `v1,AAAA ${signed(now, randomBytes(32))} ${signed()}` }), ok: true },
  { name: "four minutes old", ...message({ timestamp: String(now - 240), signature: signed(now - 240) }), ok: true },
  { name: "ten minutes old", ...message({ timestamp: String(now - 600), signature: signed(now - 600) }), ok: false },
  { name: "ten minutes early", ...message({ timestamp: String(now + 600), signature: signed(now + 600) }), ok: false },
  { name: "another secret", ...message({ signature: signed(now, randomBytes(32)) }), ok: false },
  { name: "a changed body", ...message({ body: text + " " }), ok: false },
  { name: "a changed id", ...message({ id: "evt_2" }), ok: false },
  { name: "a changed time", ...message({ timestamp: String(now + 1) }), ok: false },
  { name: "another version", ...message({ signature: signed().replace("v1,", "v2,") }), ok: false },
  { name: "half a signature", ...message({ signature: signed().slice(0, 20) }), ok: false },
  { name: "no signature", ...message({ signature: "" }), ok: false },
  { name: "no id", ...message({ id: "", signature: signed(now, secret, "") }), ok: false },
  { name: "a time that is not a number", ...message({ timestamp: "now", signature: signed("now") }), ok: false },
  { name: "a time with more behind it", ...message({ timestamp: now + "x", signature: signed(now + "x") }), ok: false },
]

const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk" // RFC 7636, appendix B
writeFileSync(
  new URL("vectors.json", import.meta.url),
  JSON.stringify(
    {
      issuer,
      audiences: ["app_1", "prj_1"],
      client: "app_1",
      nonce: "n-1",
      jwks: {
        keys: [
          { kty: "NEW", kid: "from-later", use: "sig", x: "?" }, // must not spoil the others
          jwk(rsa, "rsa", "RS256"),
          jwk(large, "large", "ES384"),
          jwk(encryption, "encryption", "ECDH-ES", "enc"),
          jwk(one, "one"),
          jwk(two, "two"),
        ],
      },
      tokens,
      signouts,
      identities,
      own_key: { private: { kty, crv, x, y, d }, public: { kty, crv, x, y, kid: thumbprint, use: "sig", alg: "ES256" } },
      webhooks: { secret: "whsec_" + secret.toString("base64"), now, messages: webhooks },
      pkce: { verifier, challenge: createHash("sha256").update(verifier).digest("base64url") },
      issuers: {
        good: [issuer, issuer + "/", "https://example.com/mandra", "http://localhost:3000", "http://127.0.0.1:3000", "http://[::1]:3000"],
        bad: ["", "id.example.com", "http://id.example.com", "http://localhost.evil.example", "http://127.0.0.1.evil.example", "https://", issuer + "?a=1", issuer + "#a", "https://user:pass@id.example.com", "ftp://id.example.com"],
      },
      paths: {
        good: ["", "/members", "/members?page=2&q=a%20b", "/keys/key_1/rotate", "/members?q=../x"],
        bad: ["members", "/../org_2/members", "/members/..", "/./members", "/members/%2e%2e/apps", "/members/.%2E", "/members\\..\\apps", "/members#a", "//evil.example", "/members\n"],
      },
    },
    null,
    1
  ) + "\n"
)
