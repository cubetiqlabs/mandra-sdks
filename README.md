# Mandra SDKs

Sign people in with Mandra, check its tokens, and call it from your server.

| Language | Package | Needs |
| --- | --- | --- |
| [Go](packages/go) | `github.com/cubetiqlabs/mandra-sdks/packages/go` | Go 1.25 |
| [Node](packages/node) | `@cubis/mandra` | Node 22.18 |
| [Rust](packages/rust) | `mandra` | Rust 1.88, Tokio |

All three do the same things, under the names each language would use:

| | What for |
| --- | --- |
| **Verifier** | Protect an API or an MCP tool, and hear about sign-outs |
| **App** | Sign people in on a website, an app, a command line or a television |
| **Machine** | Tokens for a service or an AI agent, acting for a person, asking for approval |
| **API** | Ask what somebody may do, check API keys, manage an organization |
| **Webhooks** | Read and check a message |

Each package has a website and a command line tool in `examples/`. [examples/shop](examples/shop) puts them together: a Next.js website, a Go API and an AI agent that asks before it acts.

## Safe by default

- Tokens are checked on your server, against Mandra's published keys, so a request costs no call. Only ES256 is accepted, whatever a token says about itself.
- A sign-in always uses PKCE, a state and a nonce, and the issuer of the answer is checked.
- Mandra's address must be `https` (or `localhost`). Redirects are not followed, answers are limited in size, and calls end after ten seconds.
- Keys follow rotation, many requests share one fetch, and strange key ids cannot make your server flood Mandra.
- "Refused" and "could not ask" are different errors, so an outage is a 503 and never lets anybody in.
- Secrets stay out of logs.

A sign-out is noticed when the access token ends, at most ten minutes later. Where that is too long, use `introspect` or the sign-out message.

## Develop

The SDKs share one version, one [changelog](CHANGELOG.md) and one set of [security cases](spec/README.md).

```bash
cd packages/go   && go vet ./... && go test -race ./...
cd packages/node && npm ci && npm run typecheck && npm test
cd packages/rust && cargo clippy --all-targets --all-features && cargo test --all-features
```

Found a security problem? See [SECURITY.md](SECURITY.md).

[MIT](LICENSE)
