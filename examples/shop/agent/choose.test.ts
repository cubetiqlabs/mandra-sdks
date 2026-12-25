import assert from "node:assert/strict";
import { test } from "node:test";
import { choose } from "./choose.ts";

const orders = [
  { id: "17", item: "Mondulkiri beans, 1 kg", customer: "Sokha", amount: 25.5 },
  { id: "18", item: "Iced latte, six cans", customer: "Dara", amount: 9 },
  { id: "19", item: "Ceramic dripper", customer: "Sokha", amount: 14.25 },
];

test("the order somebody means", () => {
  const id = (text: string) => choose(text, [...orders])?.id;
  assert.equal(id("Please refund order 18"), "18");
  assert.equal(id("Sokha wants the money back for the beans"), "17");
  assert.equal(id("Dara's coffee"), "18");
  assert.equal(id("Refund Sokha"), undefined);
  assert.equal(id("Hello"), undefined);
  const done = orders.map((o) => ({
    ...o,
    refund: o.id === "18" || undefined,
  }));
  assert.equal(choose("order 18", done), undefined);
});
