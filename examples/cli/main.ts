// A command line tool that people sign in to with a browser, on this computer
// or on their phone.
import { App, MandraError } from "@cubis/mandra"

const app = new App({
  issuer: process.env.MANDRA_ISSUER ?? "https://mandra-staging.cubis.tech",
  id: process.env.MANDRA_CLI!, // a native app has no secret
})

const device = await app.startDevice()
console.log(`Open ${device.verificationUri} and enter ${device.userCode}`)
try {
  const { person, accessToken } = await app.waitDevice(device)
  const { name, email } = await app.userInfo(accessToken, person!.id)
  console.log(`Signed in as ${name || email} (${person!.id})`)
} catch (error) {
  const code = error instanceof MandraError ? error.code : ""
  if (code === "access_denied") console.error("You said no.")
  else if (code === "expired_token") console.error("The code has expired.")
  else throw error
  process.exitCode = 1
}
