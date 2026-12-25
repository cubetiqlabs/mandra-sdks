import { MandraError } from "@cubis/mandra";
import { api } from "../lib/mandra";
import { current, token, type Session } from "../lib/session";
import { refundOrder, signOut } from "./actions";
import { Helper } from "./helper";

type Order = {
  id: string;
  item: string;
  customer: string;
  amount: number;
  refund?: { person: string; agent?: string; at: string };
};

const problems: Record<string, string> = {
  "sign-in": "The sign-in did not work. Please try again.",
  refund: "That order could not be refunded.",
};

async function read(session: Session): Promise<Order[] | string> {
  try {
    const res = await fetch(`${api()}/orders`, {
      headers: { authorization: `Bearer ${await token(session)}` },
      cache: "no-store",
      signal: AbortSignal.timeout(10_000),
    });
    if (res.ok) return res.json();
    if (res.status === 403)
      return "You are signed in, but nobody has given you a role that can see the orders. Ask an administrator for shop-orders.";
  } catch (e) {
    if (e instanceof MandraError && e.code === "invalid_grant") return "over";
    console.error(e);
  }
  return "The shop does not answer. Try again in a moment.";
}

const Mark = () => (
  <p className="mark">
    <svg viewBox="0 0 24 24" width="22" height="22" aria-hidden="true">
      <path d="M4 9h12v5a6 6 0 0 1-12 0zM16 10.5h2a2.5 2.5 0 0 1 0 5h-2" />
      <path d="M8 6c0-1.5 1.5-1.5 1.5-3M12 6c0-1.5 1.5-1.5 1.5-3" />
    </svg>
    Angkor Coffee
  </p>
);

export default async function Page({
  searchParams,
}: {
  searchParams: Promise<{ problem?: string }>;
}) {
  const problem = problems[(await searchParams).problem ?? ""];
  const session = await current();
  const orders = session?.person ? await read(session) : "over";
  if (!session?.person || orders === "over")
    return (
      <main className="welcome">
        <Mark />
        <h1>Orders, and a helper that asks before it pays anybody back.</h1>
        {problem && <p role="alert">{problem}</p>}
        {/* Not a Link: Next would begin a sign-in just to be ready for one. */}
        <a className="button" href="/login">
          Sign in with Mandra
        </a>
      </main>
    );
  return (
    <>
      <header>
        <Mark />
        <form action={signOut}>
          <span>{session.person.name}</span>
          <button className="quiet">Sign out</button>
        </form>
      </header>
      <main>
        <section aria-labelledby="orders">
          <h1 id="orders">Orders</h1>
          {problem && <p role="alert">{problem}</p>}
          {typeof orders === "string" ? (
            <p role="alert">{orders}</p>
          ) : (
            <ul>
              {orders.map((o) => (
                <li key={o.id}>
                  <span className="number">{o.id}</span>
                  <span>
                    <strong>{o.item}</strong>
                    <small>{o.customer}</small>
                  </span>
                  <span className="amount">${o.amount.toFixed(2)}</span>
                  {o.refund ? (
                    <span className="refunded">
                      {o.refund.agent
                        ? "Refunded by the helper"
                        : "Refunded by hand"}
                    </span>
                  ) : (
                    <form action={refundOrder}>
                      <input type="hidden" name="id" value={o.id} />
                      <button
                        className="quiet"
                        aria-label={`Refund order ${o.id}`}
                      >
                        Refund
                      </button>
                    </form>
                  )}
                </li>
              ))}
            </ul>
          )}
        </section>
        <Helper />
      </main>
    </>
  );
}
