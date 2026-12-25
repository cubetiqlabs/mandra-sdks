"use server";

import { refresh } from "next/cache";
import { redirect } from "next/navigation";
import { agent, api, app, base } from "../lib/mandra";
import { current, end, token } from "../lib/session";

/** What the agent answered. url is where the person has something to do. */
export type Answer = { id?: string; state: string; says: string; url?: string };

async function call(url: string, body?: object, method = "POST") {
  const session = await current();
  if (!session?.person) redirect("/");
  return fetch(url, {
    method,
    headers: {
      authorization: `Bearer ${await token(session)}`,
      "content-type": "application/json",
    },
    body: body && JSON.stringify(body),
    signal: AbortSignal.timeout(20_000),
  });
}

export async function refundOrder(form: FormData) {
  const id = encodeURIComponent(String(form.get("id")));
  const res = await call(`${api()}/orders/${id}/refund`);
  if (!res.ok) redirect("/?problem=refund");
  refresh();
}

const failed: Answer = {
  state: "failed",
  says: "The helper does not answer. Try again in a moment.",
};

export async function askHelper(text: string): Promise<Answer> {
  const res = await call(`${agent()}/tasks`, { text: text.slice(0, 500) });
  return res.ok ? res.json() : failed;
}

export async function lookAgain(id: string): Promise<Answer> {
  const at = `${agent()}/tasks/${encodeURIComponent(id)}`;
  const res = await call(at, undefined, "GET");
  const answer: Answer = res.ok ? await res.json() : failed;
  if (answer.state === "done") refresh();
  return answer;
}

export async function signOut() {
  const session = await end();
  redirect(app().signOutUrl(session?.tokens?.idToken, base()));
}
