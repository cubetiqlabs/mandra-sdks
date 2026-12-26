# Examples

Small, complete programs for the things people build with Mandra. Each one is a single file, in Go, Node and Rust, and uses the published SDK. They all work with Mandra's staging server, `https://mandra-staging.cubis.tech`.

| Example | Shows how to |
| --- | --- |
| [website](website) | Sign people in on the web, keep them signed in, and sign them out everywhere |
| [cli](cli) | Sign people in to a command line tool or a device without a browser |
| [api](api) | Protect an API, and check what the caller may do right now |
| [service](service) | Let one service call another, without a shared secret |
| [agent](agent) | Let an AI agent act for a person, and ask before it does something |
| [mcp](mcp) | Put sign-in in front of an MCP server for Claude, ChatGPT and others |
| [keys](keys) | Accept API keys from your customers |
| [webhooks](webhooks) | Hear when somebody joins, leaves or gets a role |
| [shop](shop) | See it all together: a Next.js site, a Go API and an AI agent |

New to Mandra? Do **api** and **website** first. Most of the others call the same API.

## Set up once

You need an account on the staging server that owns an organization, with two-step verification on. You also need Node 22.18, and Go 1.25 or Rust 1.88 if you want to run those.

```bash
git clone https://github.com/cubetiqlabs/mandra-sdks
cd mandra-sdks/examples
npm ci
node setup.mjs      # asks for your email, password and code
source .env
```

`setup.mjs` creates a project named **SDK examples** with two apps, two roles, three service accounts and an agent. It writes their ids and secrets to `.env`, which only you can read and git ignores. Your password is sent to Mandra and kept nowhere.

Run `source .env` again in each new terminal. To start over, delete the project in the console and run the setup again.

## Run one

From this folder:

| | |
| --- | --- |
| Go | `go run ./api` |
| Node | `node api/main.ts` |
| Rust | `cargo run --bin api` |

You can mix languages, such as the API in Go with the website in Node. The guide in each folder says what to try.

| Address | Example |
| --- | --- |
| `localhost:3000` | website |
| `localhost:3001` | api |
| `localhost:3002` | keys |
| `localhost:3003` | webhooks |
| `localhost:3004` | mcp |

## Good to know

- **Staging is for trying things out.** Do not put real customers or production secrets there.
- **Another Mandra?** Set `MANDRA_ISSUER` before you run `setup.mjs`. Nothing else changes.
- **Mandra cannot reach your localhost.** The website and the command line work without that. [Webhooks](webhooks), [MCP](mcp) and sign-out messages need a public address, and their guides show how to get one.
- **Storage is in memory**, to keep the examples short. The guides say what to keep in a database.

## When something goes wrong

| You see | Do this |
| --- | --- |
| `Administrative changes need two-step verification` | Turn it on in your Mandra account, and run the setup again |
| An error about an empty or missing id | Run `source .env` in this terminal |
| `401` from the API | The token is for another project, or older than ten minutes. Sign in again |
| `403`, "that takes orders.read" | The person or program has no role with that permission in **SDK examples** |
| `503` | Mandra did not answer. Try again |
