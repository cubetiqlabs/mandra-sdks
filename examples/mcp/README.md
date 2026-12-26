# Protect an MCP server

An MCP server with one tool, `find_order`. AI assistants such as Claude sign their person in with Mandra before they can use it. The MCP part is the official MCP SDK; Mandra's SDK is what stands in front.

Code: [Go](main.go) · [Node](main.ts) · [Rust](main.rs)

## Get a public address

Assistants and Mandra need to know the server by one https address on a domain that you own. A named tunnel is enough for a try, such as [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/) from `mcp.example.com` to `localhost:3004`.

## Set it up

After the [setup](../README.md#set-up-once), in the console:

1. In **Settings**, prove your domain with the TXT record it shows.
2. Under **Tools**, add the server in the project **SDK examples**: the exact address `https://mcp.example.com/mcp`, and the permission `orders.read`.
3. Say which apps may use it. For assistants that introduce themselves, enter their domain, such as `claude.ai`.

## Run it

```bash
export MCP_URL=https://mcp.example.com/mcp
go run ./mcp          # or: node mcp/main.ts          or: cargo run --bin mcp
```

```bash
curl -i -X POST $MCP_URL      # 401, and where to sign in
```

Now add `https://mcp.example.com/mcp` as a connector in your assistant, sign in, and ask: "What is in order 17?" You need a role with `orders.read` in the project.

## How it works

1. The assistant calls without a token. The 401 names the metadata address.
2. The metadata names Mandra. The assistant sends its person there to sign in and allow it.
3. It calls again with a token whose audience is this server's address. The verifier refuses any other token, and this one is useless anywhere else.
4. The tool knows the caller: the subject is the person, the client is the assistant.

## For production

- Never pass the caller's token on to another API. Get one of your own, as in [service](../service).
- Name a permission for each thing that a tool can do, and check it in the tool.
- Mark tools that change something, so that assistants ask first.
