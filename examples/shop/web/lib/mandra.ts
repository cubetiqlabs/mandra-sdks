import "server-only";
import { App, Verifier } from "@cubis/mandra";

const env = (name: string) => {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is missing: run setup.mjs first`);
  return value;
};

/** Read when they are first needed: a build has no secrets. */
const once = <T>(make: () => T) => {
  let made: T | undefined;
  return () => (made ??= make());
};

export const base = () => env("WEB_URL");
export const api = () => env("API_URL");
export const agent = () => env("AGENT_URL");
export const app = once(
  () =>
    new App({
      issuer: env("MANDRA_ISSUER"),
      id: env("MANDRA_APP"),
      secret: env("MANDRA_SECRET"),
    }),
);
export const verifier = once(
  () =>
    new Verifier({
      issuer: env("MANDRA_ISSUER"),
      audiences: [env("MANDRA_APP")],
    }),
);
