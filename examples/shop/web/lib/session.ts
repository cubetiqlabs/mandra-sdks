import "server-only";
import { randomBytes } from "node:crypto";
import { cookies } from "next/headers";
import type { Flow, Tokens } from "@cubis/mandra";
import { app, base } from "./mandra";

/* Who is signed in. Tokens stay on the server; the browser has a random id.
   In memory here, so it is empty after a restart: use your own store. */
export type Session = {
  flow?: Flow; // while signing in
  tokens?: Tokens;
  person?: { id: string; session: string; name: string };
  refreshing?: Promise<void>;
  ends: number;
};

const HOUR = 3_600_000;
const store = globalThis as typeof globalThis & {
  sessions?: Map<string, Session>;
};
const sessions = (store.sessions ??= new Map());

const name = "shop_session";

/** Begins a session under a new id, so that one from before the sign-in is
 * worth nothing after it. */
export async function begin(session: Omit<Session, "ends">, hours: number) {
  const now = Date.now();
  for (const [id, s] of sessions) if (s.ends < now) sessions.delete(id);
  const jar = await cookies();
  sessions.delete(jar.get(name)?.value ?? "");
  const id = randomBytes(32).toString("base64url");
  sessions.set(id, { ...session, ends: now + hours * HOUR });
  jar.set(name, id, {
    httpOnly: true,
    sameSite: "lax",
    secure: base().startsWith("https:"),
    maxAge: hours * 3600,
    path: "/",
  });
}

export async function current(): Promise<Session | undefined> {
  const s = sessions.get((await cookies()).get(name)?.value ?? "");
  return s && s.ends > Date.now() ? s : undefined;
}

export async function end() {
  const jar = await cookies();
  const id = jar.get(name)?.value ?? "";
  const session = sessions.get(id);
  sessions.delete(id);
  jar.delete(name);
  return session;
}

/** Ends whatever began with this sign-in: Mandra says that it is over. */
export function signedOut(session: string) {
  for (const [id, s] of sessions)
    if (s.person?.session === session) sessions.delete(id);
}

/** The person's access token, with a minute left at least. Requests that come
 * together share one refresh, because each refresh token is good once. */
export async function token(session: Session): Promise<string> {
  const old = session.tokens!;
  if (old.expires.getTime() - Date.now() < 60_000) {
    session.refreshing ??= app()
      .refresh(old.refreshToken)
      .then((next) => void (session.tokens = next))
      .finally(() => (session.refreshing = undefined));
    await session.refreshing;
  }
  return session.tokens!.accessToken;
}
