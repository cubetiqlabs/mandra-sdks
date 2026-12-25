import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign,
  verify,
  type JsonWebKey,
  type KeyObject,
} from "node:crypto"

const STATEMENT_LIFE = 60 // seconds; it is used at once

/** A key pair of a program's own. privateKey stays with the program, where you
 * keep secrets; give publicKey to Mandra, under Keys of the service account or
 * agent. Both are a JWK as text. */
export type OwnKey = { privateKey: string; publicKey: string }

type Read = { key: KeyObject; id: string; open: JsonWebKey }

const wrong = (why: string) => new TypeError(`mandra: ${why}`)

function read(privateKey: string): Read {
  let jwk: JsonWebKey & { kid?: unknown }
  try {
    jwk = JSON.parse(privateKey)
  } catch {
    throw wrong("the private key is not a JWK") // and never says what it was
  }
  if (jwk?.kty !== "EC" || jwk.crv !== "P-256" || !jwk.d)
    throw wrong("the private key is not a P-256 private key")
  const { kty, crv, x, y } = jwk
  let key: KeyObject
  try {
    key = createPrivateKey({ key: jwk, format: "jwk" })
    const test = randomBytes(32)
    const half = createPublicKey({ key: { kty, crv, x, y }, format: "jwk" })
    if (!verify("sha256", test, half, sign("sha256", test, key)))
      throw new Error()
  } catch {
    throw wrong("the halves of the key do not belong together")
  }
  // The name of RFC 7638: these fields in this order.
  const id =
    typeof jwk.kid === "string" && jwk.kid
      ? jwk.kid
      : createHash("sha256")
          .update(JSON.stringify({ crv, kty, x, y }))
          .digest("base64url")
  return {
    key,
    id,
    open: { kty, crv, x, y, kid: id, use: "sig", alg: "ES256" },
  }
}

/** Makes a key pair for a service account or an agent. */
export function newOwnKey(): OwnKey {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" })
  const jwk = privateKey.export({ format: "jwk" })
  const { open } = read(JSON.stringify(jwk))
  return {
    privateKey: JSON.stringify({ ...open, d: jwk.d }),
    publicKey: JSON.stringify(open),
  }
}

/** The public half of a private key, for Mandra. It is no secret. */
export const publicKeyOf = (privateKey: string): string =>
  JSON.stringify(read(privateKey).open)

/** Signs who the program is, new each time (RFC 7523 and RFC 10070).
 * @internal */
export function signerOf(privateKey: string, id: string, issuer: string) {
  const { key, id: kid } = read(privateKey)
  const b64 = (v: object) =>
    Buffer.from(JSON.stringify(v)).toString("base64url")
  const head = b64({ alg: "ES256", typ: "client-authentication+jwt", kid })
  return () => {
    const iat = Math.floor(Date.now() / 1000)
    const body = b64({
      iss: id,
      sub: id,
      aud: issuer,
      jti: randomBytes(32).toString("base64url"),
      iat,
      exp: iat + STATEMENT_LIFE,
    })
    const by = { key, dsaEncoding: "ieee-p1363" } as const
    const mac = sign("sha256", Buffer.from(`${head}.${body}`), by)
    return `${head}.${body}.${mac.toString("base64url")}`
  }
}
