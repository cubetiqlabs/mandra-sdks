export type Order = {
  id: string;
  item: string;
  customer: string;
  amount: number;
  refund?: unknown;
};

/** Which order somebody means. This is where your model goes: give it the
 * orders and the text, and let it answer with an id. However it is fooled, it
 * cannot refund what the person did not say yes to: Mandra and the API see to
 * that, not the model. */
export function choose(text: string, orders: Order[]): Order | undefined {
  const words = text.toLowerCase().match(/[\p{L}\p{M}\p{N}]+/gu) ?? [];
  const score = (o: Order) => {
    const about = `${o.id} ${o.item} ${o.customer}`.toLowerCase();
    const known = new Set(about.match(/[\p{L}\p{M}\p{N}]+/gu));
    return words.filter((w) => known.has(w)).length;
  };
  const open = orders.filter((o) => !o.refund);
  const [first, second] = open.sort((a, b) => score(b) - score(a));
  // Two that fit as well as each other: better to ask than to guess.
  if (!first || !score(first)) return;
  return second && score(second) === score(first) ? undefined : first;
}
