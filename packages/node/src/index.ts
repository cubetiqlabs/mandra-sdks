/* Signs people in with Mandra, checks its tokens, and calls it from a
   JavaScript server. */

export { MandraError } from "./http.ts"
export {
  Verifier,
  type Claims,
  type SignOut,
  type ToolMetadata,
  type VerifierOptions,
} from "./verifier.ts"
export {
  App,
  type AppOptions,
  type DeviceSignIn,
  type Flow,
  type Person,
  type SignIn,
  type Tokens,
  type UserInfo,
} from "./app.ts"
export {
  Machine,
  type Acting,
  type Approval,
  type Asked,
  type MachineOptions,
} from "./machine.ts"
export { newOwnKey, publicKeyOf, type OwnKey } from "./key.ts"
export { API, type APIOptions, type KeyInfo, type Where } from "./api.ts"
export { readWebhook, type WebhookEvent } from "./webhook.ts"
