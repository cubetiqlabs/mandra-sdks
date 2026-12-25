/* Puts the shop into a Mandra on this computer: a project, two roles, the
   website, the API and the agent. Writes what each of them needs to its own
   .env file, which git leaves alone.
     node setup.mjs            asks for the owner's email, password and code
     MANDRA_ISSUER=http://localhost:3000 is where it looks first */
import { writeFileSync } from "node:fs";
import { createInterface } from "node:readline/promises";
import { newOwnKey } from "@cubis/mandra";

process.on("uncaughtException", (e) => {
  console.error(e.message);
  process.exit(1);
});

const issuer = process.env.MANDRA_ISSUER ?? "http://localhost:3000";
const web = process.env.WEB_URL ?? "http://localhost:4000";
const api = process.env.API_URL ?? "http://localhost:4001";
const agent = process.env.AGENT_URL ?? "http://localhost:4002";

const ask = createInterface({ input: process.stdin, output: process.stdout });
const email =
  process.env.MANDRA_EMAIL ?? (await ask.question("Your email in Mandra: "));
const password =
  process.env.MANDRA_PASSWORD ??
  (await ask.question("Your password (it is shown): "));

const cookies = new Map();
async function call(method, path, body) {
  const res = await fetch(issuer + path, {
    method,
    headers: {
      origin: issuer,
      "content-type": "application/json",
      "x-csrf-token": cookies.get("mandra_csrf") ?? "",
      cookie: [...cookies].map((c) => c.join("=")).join("; "),
    },
    body: body && JSON.stringify(body),
  });
  for (const line of res.headers.getSetCookie()) {
    const [, name, value] = /^([^=]+)=([^;]*)/.exec(line);
    cookies.set(name, value);
  }
  const answer = res.status === 204 ? {} : await res.json();
  if (!res.ok)
    throw new Error(`${method} ${path}: ${answer.detail ?? res.status}`);
  return answer;
}

const signed = await call("POST", "/v1/auth/login", { email, password });
if (signed.mfa_required)
  await call("POST", "/v1/auth/login/mfa", {
    mfa_token: signed.mfa_token,
    code:
      process.env.MANDRA_CODE ??
      (await ask.question("The code from your authenticator app: ")),
  });
ask.close();

const { orgs } = await call("GET", "/v1/auth/me");
const org = orgs.find((o) => o.id === process.env.MANDRA_ORG) ?? orgs[0];
const at = `/v1/orgs/${org.id}`;
const make = (path, body) => call("POST", at + path, body);

// A second run finds what the first one made, and only gives out new secrets.
const find = async (path, body, where = "") => {
  const { data } = await call(
    "GET",
    `${at}${path}?q=${encodeURIComponent(body.name)}${where}`,
  );
  return (data.find((r) => r.name === body.name) ?? (await make(path, body)))
    .id;
};
const orders = await find("/roles", {
  name: "shop-orders",
  permissions: ["orders.read", "orders.refund"],
});
const asks = await find("/roles", {
  name: "shop-api",
  permissions: ["permissions.read"],
});

const project = await find("/projects", { name: "Angkor Coffee" });
const inProject = (path, body) =>
  find(path, { project_id: project, ...body }, `&project_id=${project}`);
const app = await inProject("/apps", {
  type: "web",
  name: "Angkor Coffee",
  redirect_uris: [`${web}/callback`],
  post_logout_redirect_uris: [web],
  backchannel_logout_uri: `${web}/signed-out`,
  scopes: ["openid", "profile", "email", "offline_access"],
});
const secret = (await make(`/apps/${app}/secrets`, { name: "shop" })).secret;

const give = async (id, role) => {
  const { data } = await call("GET", `${at}/bindings?principal_id=${id}`);
  if (!data.length)
    await make("/bindings", {
      service_account_id: id,
      role,
      project_id: project,
    });
};

// The API asks Mandra what a person may do, and may do nothing else there.
const server = await inProject("/service-accounts", { name: "Shop API" });
await give(server, asks);
const key = (
  await make(`/service-accounts/${server}/keys`, {
    name: "shop",
    scopes: ["*"],
  })
).secret;

// The agent has a key pair of its own. Mandra sees only the public half.
const helper = await inProject("/service-accounts", {
  name: "Refund helper",
  kind: "agent",
  purpose: "Finds an order and refunds it, once you say yes",
});
await give(helper, orders);
const { privateKey, publicKey } = newOwnKey();
await make(`/service-accounts/${helper}/keys`, {
  name: "shop",
  scopes: ["*"],
  public_key: publicKey,
});

const write = (file, values) =>
  writeFileSync(
    new URL(file, import.meta.url),
    Object.entries({ MANDRA_ISSUER: issuer, ...values })
      .map(([name, value]) => `${name}='${value}'\n`)
      .join(""),
    { mode: 0o600 },
  );
write("web/.env.local", {
  MANDRA_APP: app,
  MANDRA_SECRET: secret,
  WEB_URL: web,
  API_URL: api,
  AGENT_URL: agent,
});
write("api/.env", {
  MANDRA_ORG: org.id,
  MANDRA_PROJECT: project,
  MANDRA_APP: app,
  MANDRA_KEY: key,
  PORT: new URL(api).port,
});
write("agent/.env", {
  MANDRA_APP: app,
  MANDRA_AGENT: helper,
  MANDRA_PRIVATE_KEY: privateKey,
  API_URL: api,
  PORT: new URL(agent).port,
});

console.log(
  `Made the project Angkor Coffee in ${org.name}. Now run ./start.sh`,
);
console.log(`The agent's public address: ${issuer}/agents/${helper}`);
