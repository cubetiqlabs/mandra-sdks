# Contributing

## Layout

```
packages/go, node, rust   one SDK each, with its tests
spec/                     test vectors that all three must pass
examples/                 one folder for each use case: a guide, and a program in each language
examples/shop             a whole application with the Go and Node SDKs
docs/                     guides for all languages
scripts/release.mjs       makes a release
```

The source files have the same names in every SDK, so a change is easy to carry over:

| File | Has |
| --- | --- |
| `verifier` | Key cache, token validation, middleware, tool metadata, logout tokens |
| `app` | Sign-in, refresh, device flow, introspection |
| `machine`, `key` | Client credentials, delegation, approvals, own key pairs |
| `api`, `webhook` | Management API, webhook verification |
| `http` (`remote` in Rust) | The one place that sends requests: timeout, size limit, errors |

## Set up

Install Go, Node and Rust at the versions in the [README](README.md), or later. The tests need no Mandra server.

| | Check | Format |
| --- | --- | --- |
| `packages/go` | `go vet ./... && go test -race ./...` | `gofmt -w .` |
| `packages/node` | `npm ci && npm run typecheck && npm test` | `npm run format` |
| `packages/rust` | `cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-features` | `cargo fmt` |
| root | `node --test scripts/*.test.mjs` | |

CI also builds the examples, the oldest supported versions and vulnerability checks.

## Changing something

1. **Change all three SDKs in one pull request.** The same feature, defaults and limits, in each language's own style.
2. **Start with a failing test.** If the change decides whether a token, address or message is accepted, add it to the vectors.
3. **Add a line under `## Unreleased`** in [CHANGELOG.md](CHANGELOG.md), written for someone who uses the SDK. Create the heading if it is missing.
4. **Update the docs** in the same pull request: the package's README for a call, `docs/` for a concept. Rust's README examples are compiled by its tests.

A few rules hold everywhere:

- Fail closed. "Refused" and "could not ask" are different errors, and neither lets a caller in.
- Use the JOSE library for signatures. Do not parse or verify a token by hand.
- Requests go through the `http` file, so that every call has the same limits.
- No secret in an error, a log line or debug output.
- A new dependency needs a good reason: everyone who installs the SDK gets it too.

### Examples

They use the published SDKs, as a reader would, not the code next to them. So an example of a new feature comes after its release. Each folder has `main.go`, `main.ts` and `main.rs` that do the same, on the same port, and a `README.md`. In `examples`:

```bash
npm ci && npm run typecheck && npm run format
gofmt -w . && go vet ./...
cargo fmt && cargo clippy -- -D warnings
```

To try them, follow [their README](examples/README.md).

### Test vectors

`spec/vectors.json` holds tokens, logout tokens, ID tokens, webhooks, issuers and paths, each with the expected result. To add a case, edit `spec/generate.mjs` and run:

```bash
cd packages/node && npm ci && node ../../spec/generate.mjs
```

This creates new keys, so the whole file changes. The keys are for tests only; never use them elsewhere.

## Releasing

The SDKs share one version and follow [semantic versioning](https://semver.org). Before 1.0, a minor version may break.

From an up-to-date `main`:

```bash
node scripts/release.mjs minor --dry    # patch, minor, major, or a version such as 1.0.0-rc.1
node scripts/release.mjs minor --push
```

The script sets the version in every SDK, dates the changelog, commits, and creates two tags: `v1.2.0`, and `packages/go/v1.2.0` for the Go module. Without `--push` it stops there, so you can look first.

The tag starts the [release workflow](.github/workflows/release.yml). It runs CI, publishes to npm and crates.io, and creates the GitHub release. If a job fails, fix the cause and re-run the failed jobs: what is already published is skipped. A published version cannot be replaced; release the next patch instead. Pre-releases go to npm as `next`; `release.mjs 1.0.0` after `1.0.0-rc.1` keeps its notes.

Nobody needs a token to publish: npm and crates.io trust `release.yml` in this repository.
