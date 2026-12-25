import type { NextConfig } from "next";
import { join } from "node:path";

const root = join(import.meta.dirname, "../../.."); // the SDK is up there

export default {
  poweredByHeader: false,
  outputFileTracingRoot: root,
  turbopack: { root },
} satisfies NextConfig;
