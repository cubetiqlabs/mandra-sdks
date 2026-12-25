import { redirect } from "next/navigation";
import type { NextRequest } from "next/server";
import { app } from "../../lib/mandra";
import { begin, end } from "../../lib/session";

export async function GET(request: NextRequest) {
  const flow = (await end())?.flow; // good once
  try {
    const tokens = await app().finish(flow, request.nextUrl.searchParams);
    const { id, session } = tokens.person!;
    const { name } = await app().userInfo(tokens.accessToken, id);
    await begin({ tokens, person: { id, session, name: name ?? "" } }, 12);
  } catch (e) {
    console.error(e);
    redirect("/?problem=sign-in");
  }
  redirect("/");
}
