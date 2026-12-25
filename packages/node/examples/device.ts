/* A command line tool that people sign in to with their browser.
     MANDRA_ISSUER=https://... MANDRA_APP=app_... node examples/device.ts
   In Mandra, turn on device sign-in for the app. A native app has no secret. */
import { App, MandraError } from "../src/index.ts"

const app = new App({
  issuer: process.env.MANDRA_ISSUER!,
  id: process.env.MANDRA_APP!,
})
const device = await app.startDevice()
console.log(`Open ${device.verificationUri} and enter ${device.userCode}`)
try {
  const { person } = await app.waitDevice(device)
  console.log(`Signed in as ${person!.id}`)
} catch (error) {
  if (!(error instanceof MandraError && error.code === "access_denied"))
    throw error
  console.error("You said no.")
  process.exitCode = 1
}
