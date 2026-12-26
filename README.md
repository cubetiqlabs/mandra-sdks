# Mandra SDKs

[![CI](https://github.com/cubetiqlabs/mandra-sdks/actions/workflows/ci.yml/badge.svg)](https://github.com/cubetiqlabs/mandra-sdks/actions/workflows/ci.yml)

Server SDKs for Mandra, one identity for people, services and AI agents.

| | Install | Requires |
| --- | --- | --- |
| [Go](packages/go) | `go get github.com/cubetiqlabs/mandra-sdks/packages/go` | Go 1.25 |
| [Node](packages/node) | `npm install @cubis/mandra` | Node 22.18 |
| [Rust](packages/rust) | `cargo add mandra --features tower` | Rust 1.88, Tokio |

Protecting an API takes a few lines. In Node:

```ts
import { Verifier } from "@cubis/mandra"

const auth = new Verifier({ issuer: "https://id.example.com", audiences: ["app_..."] })
app.get("/orders", auth.middleware("orders.read"), listOrders)
```

## What is in it

Each SDK has the same five parts, named the way its language does it.

| Part | Use it to |
| --- | --- |
| **Verifier** | Validate access tokens in an API or MCP server; receive back-channel logouts |
| **App** | Sign people in, in a browser or on a device without one; refresh, revoke, introspect |
| **Machine** | Get tokens as a service or an agent; act for a person; ask for approval |
| **API** | Check permissions and API keys; call the management API |
| **Webhooks** | Verify and parse webhook messages |

Tokens are validated locally against Mandra's published keys, so a request to your API makes no call to Mandra.

## Documentation

- [Getting started](docs/getting-started.md): from an empty project to a signed-in person and a protected API
- [Services and agents](docs/agents.md): machine tokens, delegation, approvals and MCP servers
- [Going to production](docs/production.md): sessions, sign-out, errors, and what the SDKs check for you
- [Examples](examples): a website, a command line tool, an API, a service, an AI agent, an MCP server, API keys and webhooks, each in Go, Node and Rust with a guide
- [Angkor Coffee](examples/shop): a Next.js site, a Go API and an AI agent working together
- [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

[MIT](LICENSE)
