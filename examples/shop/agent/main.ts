/* The refund helper: an agent with a key pair and a name of its own. The
   website hands it what a person wrote, with that person's token. It finds the
   order as them, asks them in Mandra, and refunds only after their yes. */
import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import { json } from "node:stream/consumers";
import { Machine, MandraError, Verifier } from "@cubis/mandra";
import { choose, type Order } from "./choose.ts";

const env = (name: string) => {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is missing: run setup.mjs first`);
  return value;
};
const issuer = env("MANDRA_ISSUER");
const shop = env("API_URL");
const me = new Machine({
  issuer,
  id: env("MANDRA_AGENT"),
  privateKey: env("MANDRA_PRIVATE_KEY"),
});
const auth = new Verifier({ issuer, audiences: [env("MANDRA_APP")] });

type Task = {
  person: string;
  state: "waiting" | "done" | "refused" | "failed";
  says: string;
};
const tasks = new Map<string, Task>(); // in memory; a real one keeps them

async function call(token: string, path: string, method = "GET") {
  const res = await fetch(shop + path, {
    method,
    headers: { authorization: `Bearer ${token}` },
    signal: AbortSignal.timeout(10_000),
  });
  const body = await res.json();
  if (!res.ok) throw new Error(body.error ?? `the shop answered ${res.status}`);
  return body;
}

const price = (o: Order) => `$${o.amount.toFixed(2)}`;

/** Asks the person, waits for as long as they have, and does that one thing. */
async function refund(task: Task, order: Order) {
  try {
    const asked = await me.ask({
      person: task.person,
      scopes: ["orders.refund"],
      message: `Refund order ${order.id}, ${price(order)}`,
      details: [{ type: "refund", order: order.id, amount: order.amount }],
    });
    const yes = await me.answer(asked);
    await call(yes.accessToken, `/orders/${order.id}/refund`, "POST");
    task.state = "done";
    task.says = `Order ${order.id} is refunded: ${price(order)} for ${order.item}.`;
  } catch (e) {
    const said = e instanceof MandraError ? e.code : "";
    task.state = said === "access_denied" ? "refused" : "failed";
    task.says =
      said === "access_denied"
        ? "You said no, so I did nothing."
        : said === "expired_token"
          ? "You did not answer in time, so I did nothing."
          : "That did not work. Nothing was refunded.";
    if (task.state === "failed") console.error(e);
  }
}

async function start(person: string, token: string, text: string) {
  let orders: Order[];
  try {
    // As the person, and no more than they and this agent may both do.
    const acting = await me.actFor(token, "orders.read");
    orders = await call(acting.accessToken, "/orders");
  } catch (e) {
    if (!(e instanceof MandraError) || e.code !== "consent_required") throw e;
    return {
      state: "allow",
      says: "I need your permission to read your orders first.",
      url: me.allowUrl("orders.read"),
    };
  }
  const order = choose(text, orders);
  if (!order)
    return {
      state: "unsure",
      says: "I cannot tell which order you mean. Give me its number.",
    };
  const id = randomUUID();
  const task: Task = {
    person,
    state: "waiting",
    says: `I found order ${order.id}: ${order.item}, ${price(order)}. Say yes in Mandra and I refund it.`,
  };
  tasks.set(id, task);
  void refund(task, order);
  return { id, state: task.state, says: task.says, url: `${issuer}/account` };
}

createServer(async (req, res) => {
  const reply = (status: number, body: object) => {
    res.writeHead(status, { "content-type": "application/json" });
    res.end(JSON.stringify(body));
  };
  try {
    const sent = req.headers.authorization ?? "";
    const headers = new Headers({ authorization: sent });
    const { subject } = await auth.guard({ headers });
    const [, id] = /^\/tasks\/([\w-]+)$/.exec(req.url ?? "") ?? [];
    if (req.method === "GET" && id) {
      const task = tasks.get(id);
      // Somebody else's task is as unknown as one that never was.
      if (task?.person !== subject) return reply(404, { error: "not found" });
      return reply(200, { id, state: task.state, says: task.says });
    }
    if (req.method === "POST" && req.url === "/tasks") {
      if (Number(req.headers["content-length"] ?? Infinity) > 4096)
        return reply(413, { error: "too long" });
      const { text } = (await json(req)) as { text?: unknown };
      if (typeof text !== "string") return reply(400, { error: "no text" });
      const token = sent.replace(/^bearer +/i, "");
      return reply(200, await start(subject, token, text));
    }
    reply(404, { error: "not found" });
  } catch (e) {
    if (e instanceof MandraError && e.status < 500)
      return reply(e.status, { error: e.code });
    console.error(e);
    reply(503, { error: "try again in a moment" });
  }
}).listen(Number(env("PORT")), "localhost", () =>
  console.log(`The agent is at http://localhost:${env("PORT")}`),
);
