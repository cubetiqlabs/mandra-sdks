import { MandraError } from "@cubis/mandra";
import { verifier } from "../../lib/mandra";
import { signedOut } from "../../lib/session";

/** Mandra posts here when somebody signs out, anywhere. */
export async function POST(request: Request) {
  try {
    const sent = (await request.formData()).get("logout_token");
    const { session } = await verifier().signedOut(String(sent ?? ""));
    signedOut(session);
    return new Response(null, { status: 204 });
  } catch (e) {
    if (e instanceof MandraError) return e.response();
    throw e;
  }
}
