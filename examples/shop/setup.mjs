/* Makes what the shop needs in Mandra: a project, two roles, the website, the
   API and the agent. Writes the settings of each to its own .env file. Run it
   again at any time: it finds what is there, and only gives out new secrets.
     node setup.mjs */
import { newOwnKey } from "@cubis/mandra";
import { issuer, openConsole, writeEnv } from "../console.mjs";

const web = process.env.WEB_URL ?? "http://localhost:4000";
const api = process.env.API_URL ?? "http://localhost:4001";
const agent = process.env.AGENT_URL ?? "http://localhost:4002";

const { org, make, find, give } = await openConsole();
const orders = await find("/roles", {
  name: "shop-orders",
  permissions: ["orders.read", "orders.refund"],
});
const asks = await find("/roles", {
  name: "shop-api",
  permissions: ["permissions.read"],
});

const project = await find("/projects", { name: "Angkor Coffee" });
const inProject = (path, body) => find(path, { project_id: project, ...body });
// Mandra can post sign-outs to an address on the internet only.
const reachable =
  !web.startsWith("http://localhost") || issuer.startsWith("http://localhost");
const app = await inProject("/apps", {
  type: "web",
  name: "Angkor Coffee",
  redirect_uris: [`${web}/callback`],
  post_logout_redirect_uris: [web],
  ...(reachable && { backchannel_logout_uri: `${web}/signed-out` }),
  scopes: ["openid", "profile", "email", "offline_access"],
});
const secret = (await make(`/apps/${app}/secrets`, { name: "shop" })).secret;

// The API asks Mandra what a person may do, and may do nothing else there.
const server = await inProject("/service-accounts", { name: "Shop API" });
await give(server, asks, project);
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
await give(helper, orders, project);
const { privateKey, publicKey } = newOwnKey();
await make(`/service-accounts/${helper}/keys`, {
  name: "shop",
  scopes: ["*"],
  public_key: publicKey,
});

const write = (file, values) => writeEnv(new URL(file, import.meta.url), values);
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
