# Services and agents

Programs sign in too. A **service** does what it was written to do; an **agent** decides for itself, and a person answers for it. Both are service accounts, `sa_...`, and use `Machine`.

## Credentials

From best to simplest:

| | How it works | Create with |
| --- | --- | --- |
| **Platform token** | GitHub Actions, Kubernetes or a cloud vouches for the program. Nothing to store | `NewMachineWithoutKey`, `platformToken`, `Machine::without_key` |
| **Own key pair** | The program signs in with a private key that never leaves it. Mandra has the public half | `NewMachineWithOwnKey`, `privateKey`, `Machine::with_own_key` |
| **API key** | A shared secret, `mnd_...` | `NewMachine`, `key`, `Machine::new` |

`token` caches the access token and renews it two minutes before it expires. Call it for every request instead of storing the result. One `Machine` is safe to share. Example: [service](../examples/service).

## Acting for a person

An agent that works on somebody's behalf should not use its own rights. `actFor` exchanges the person's access token for one that names both of them, limited to the scopes you ask for.

1. Call `actFor` with the person's token and the scopes.
2. On `consent_required`, send the person to `allowUrl` with the same scopes, and try again afterwards.
3. Call the API with the new token.

The API sees the person as the subject and the agent as the actor. Log both.

## Asking before an action

For anything that costs money or cannot be undone, ask the person first:

1. `ask` with a message they will read, and `details` that your API can compare.
2. `answer` waits until they decide. `access_denied` is a no, `expired_token` means they ran out of time.
3. Call the API with the token it returns.

**The API must enforce this, not the agent.** For a protected action:

- require an `approval` id in the claims
- compare every field of `details` with the action
- accept each approval id once, recorded in the same transaction as the action

The [api](../examples/api) example does all three, and the [agent](../examples/agent) example asks.

## MCP servers

An MCP server is an API whose clients find out by themselves where to sign in.

1. In the console, prove your domain and add the server under Tools, with its exact address, its permissions and the apps that may use it.
2. Create the verifier for a tool: `NewTool`, `tool: { uri, scopes }` or `Verifier::tool`.
3. Serve its metadata at the path the verifier gives you, without authentication.
4. Protect the MCP endpoint as you would any route.

Tokens for a tool work only at that tool. Never pass one on to another API: get a token of your own with `Machine`. Example: [mcp](../examples/mcp).
