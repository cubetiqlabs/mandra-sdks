/* What the setup scripts share: signing in to the console as you, and making
   things there once. A program of yours uses the SDK's API class and a key. */
import { writeFileSync } from "node:fs"
import { createInterface } from "node:readline/promises"
import { Writable } from "node:stream"

export const issuer =
  process.env.MANDRA_ISSUER ?? "https://mandra-staging.cubis.tech"

process.on("uncaughtException", (error) => {
  console.error(error.message)
  process.exit(1)
})

const cookies = new Map()
async function call(method, path, body) {
  const res = await fetch(issuer + path, {
    method,
    redirect: "error",
    headers: {
      origin: issuer,
      "content-type": "application/json",
      "x-csrf-token":
        cookies.get("__Host-mandra_csrf") ?? cookies.get("mandra_csrf") ?? "",
      cookie: [...cookies].map((c) => c.join("=")).join("; "),
    },
    body: body && JSON.stringify(body),
  })
  for (const line of res.headers.getSetCookie()) {
    const [, name, value] = /^([^=]+)=([^;]*)/.exec(line)
    cookies.set(name, value)
  }
  const answer = res.status === 204 ? {} : await res.json()
  if (!res.ok)
    throw new Error(`${method} ${path}: ${answer.detail ?? res.status}`)
  return answer
}

/** Asks for the account, and signs in. */
async function signIn() {
  let quiet = false
  const output = new Writable({
    write(chunk, _, done) {
      if (!quiet) process.stdout.write(chunk)
      done()
    },
  })
  const terminal = createInterface({
    input: process.stdin,
    output,
    terminal: process.stdin.isTTY,
  })
  const ask = async (name, question, secret) => {
    if (process.env[name]) return process.env[name]
    process.stdout.write(question)
    quiet = secret
    const answer = await terminal.question("")
    quiet = false
    if (secret) process.stdout.write("\n")
    return answer.trim()
  }
  console.log(`Sign in to ${issuer}`)
  const email = await ask("MANDRA_EMAIL", "Email: ", false)
  const password = await ask("MANDRA_PASSWORD", "Password: ", true)
  const signed = await call("POST", "/v1/auth/login", { email, password })
  if (signed.mfa_required)
    await call("POST", "/v1/auth/login/mfa", {
      mfa_token: signed.mfa_token,
      code: await ask("MANDRA_CODE", "Code from your app: ", false),
    })
  terminal.close()
}

/** Signs in, and gives what makes things in one organization. */
export async function openConsole() {
  await signIn()
  const { orgs } = await call("GET", "/v1/auth/me")
  const wanted = process.env.MANDRA_ORG
  const org = wanted ? orgs.find((o) => o.id === wanted) : orgs[0]
  if (!org) throw new Error("You are not in that organization.")
  const at = `/v1/orgs/${org.id}`
  const make = (path, body) => call("POST", at + path, body)

  /** The id of what has this name; made when it is not there. */
  const find = async (path, body) => {
    const query = new URLSearchParams({ q: body.name })
    if (body.project_id) query.set("project_id", body.project_id)
    const { data } = await call("GET", `${at}${path}?${query}`)
    const old = data.find((r) => r.name === body.name)
    return (old ?? (await make(path, body))).id
  }

  /** Gives a service account or an agent a role in a project, once. */
  const give = async (id, role, project_id) => {
    const { data } = await call("GET", `${at}/bindings?principal_id=${id}`)
    if (!data.length)
      await make("/bindings", { service_account_id: id, role, project_id })
  }
  return { org, make, find, give }
}

/** Writes settings that only you can read. Git leaves these files alone. */
export function writeEnv(file, values) {
  const lines = Object.entries({ MANDRA_ISSUER: issuer, ...values })
  writeFileSync(file, lines.map(([k, v]) => `export ${k}='${v}'\n`).join(""), {
    mode: 0o600,
  })
}
