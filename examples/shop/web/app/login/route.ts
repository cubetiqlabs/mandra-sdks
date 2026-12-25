import { redirect } from "next/navigation";
import { app, base } from "../../lib/mandra";
import { begin } from "../../lib/session";

export async function GET() {
  const { url, flow } = app().signIn({
    redirectUri: `${base()}/callback`,
    scopes: ["openid", "profile", "offline_access"],
  });
  await begin({ flow }, 1);
  redirect(url);
}
