"use client";

import { useEffect, useState, useTransition } from "react";
import { askHelper, lookAgain, type Answer } from "./actions";

const steps = {
  allow: "Open Mandra to allow it",
  waiting: "Open Mandra to answer",
};

/** Somebody's words go to the agent. What it may do with them is decided in
 * Mandra, by the person. */
export function Helper() {
  const [text, setText] = useState("");
  const [answer, setAnswer] = useState<Answer>();
  const [busy, start] = useTransition();
  const [url, setUrl] = useState("");
  const { id, state } = answer ?? {};

  useEffect(() => {
    if (!id || state !== "waiting") return;
    let stopped = false;
    const look = async () => {
      const next = await lookAgain(id).catch(() => undefined);
      if (stopped) return;
      if (next && next.state !== "waiting") setAnswer(next);
      else timer = setTimeout(look, 2000);
    };
    let timer = setTimeout(look, 2000);
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }, [id, state]);

  const ask = () =>
    start(async () => {
      const got = await askHelper(text);
      setAnswer(got);
      setUrl(got.url ?? "");
    });

  return (
    <aside aria-labelledby="helper">
      <h2 id="helper">Refund helper</h2>
      <p>
        An agent with an identity of its own. It reads orders in your name once
        you allow it, and asks you before each refund.
      </p>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          ask();
        }}
      >
        <label htmlFor="text">What should it do?</label>
        <textarea
          id="text"
          rows={2}
          required
          maxLength={500}
          value={text}
          placeholder="Sokha wants the money back for the beans"
          onChange={(e) => setText(e.target.value)}
        />
        <button disabled={busy || state === "waiting"}>
          {busy ? "Asking" : state === "allow" ? "Ask again" : "Ask"}
        </button>
      </form>
      <div role="status">
        {answer && (
          <div className={`answer ${state}`}>
            <p>{answer.says}</p>
            {url && (state === "allow" || state === "waiting") && (
              <a href={url} target="_blank" rel="noreferrer">
                {steps[state]}
              </a>
            )}
          </div>
        )}
      </div>
    </aside>
  );
}
