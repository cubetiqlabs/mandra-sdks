import { createHmac, timingSafeEqual } from "node:crypto"
import { MandraError } from "./http.ts"

const WEBHOOK_AGE = 300 // seconds

export type WebhookEvent = {
  /** The same each time an event is sent again: handle each id once. */
  id: string
  /** The action, as the audit log names it: member.joined. */
  type: string
  timestamp: string
  data: Record<string, unknown>
}

type HeaderBag =
  Pick<Headers, "get"> | Record<string, string | string[] | undefined>

/** Reads a webhook message. secret is the whsec_... shown when the webhook was
 * made. body is the raw one, before any JSON parser: the signature is over its
 * bytes. Throws a MandraError with status 400. */
export function readWebhook(
  secret: string,
  headers: HeaderBag,
  body: string | Uint8Array
): WebhookEvent {
  const no = (why: string) => new MandraError(why, 400, "invalid_webhook")
  const header = (name: string) => {
    const value =
      typeof headers.get === "function"
        ? (headers as Headers).get(name)
        : (headers as Record<string, unknown>)[name]
    return typeof value === "string" ? value : ""
  }
  const encoded = secret.replace(/^whsec_/, "")
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(encoded))
    throw no("the webhook secret is not one of Mandra's")
  const id = header("webhook-id")
  const at = header("webhook-timestamp")
  if (!id || !/^\d{1,12}$/.test(at)) throw no("not a webhook message")
  if (Math.abs(Date.now() / 1000 - Number(at)) > WEBHOOK_AGE)
    throw no("the webhook message is too old")
  const want = createHmac("sha256", Buffer.from(encoded, "base64"))
    .update(`${id}.${at}.`)
    .update(body)
    .digest()
  // Two signatures come while a secret is being replaced.
  for (const signature of header("webhook-signature").split(" ")) {
    if (!/^v1,[A-Za-z0-9+/]{43}=$/.test(signature)) continue
    if (!timingSafeEqual(Buffer.from(signature.slice(3), "base64"), want))
      continue
    const raw = typeof body === "string" ? body : new TextDecoder().decode(body)
    return { ...JSON.parse(raw), id }
  }
  throw no("the webhook message is not signed with this secret")
}
