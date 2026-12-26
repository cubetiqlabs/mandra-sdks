# Contributing

## Layout

```
packages/go, node, rust   one SDK each, with its tests and examples
spec/                     test vectors that all three must pass
examples/shop             an application that uses the Go and Node SDKs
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

CI also runs the example, the oldest supported versions and vulnerability checks.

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

The tag starts the [release workflow](.github/workflows/release.yml). It runs CI, publishes to npm and crates.io, and creates the GitHub release. If a job fails, fix the cause and re-run the failed jobs: what is already published is skipped. A published version cannot be replaced; release the next patch instead. Pre-releases go to npm as `next`.

### First release

npm and crates.io accept a workflow only for a package that exists. So an owner of the `@cubis` npm organization publishes one pre-release by hand:

```bash
node scripts/release.mjs set 0.1.0-rc.0
(cd packages/node && npm ci && npm login && npm publish --tag next)
(cd packages/rust && cargo login && cargo publish --all-features --allow-dirty)
git checkout packages
```

Then add a trusted publisher in the package's settings on [npm](https://www.npmjs.com/package/@cubis/mandra/access) and [crates.io](https://crates.io/crates/mandra/settings): owner `cubetiqlabs`, repository `mandra-sdks`, workflow `release.yml`, no environment. On npm, also allow `npm publish`. npm drops a trusted publisher that is not used within two days, so release straight away:

```bash
node scripts/release.mjs 0.1.0 --push
```

From then on nobody needs a token to publish. Delete this section when it is done.
