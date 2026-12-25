# Changelog

The Go, Node and Rust SDKs share one version.

## 0.1.0 (not released yet)

- Verify access tokens, for APIs and MCP tools, and read sign-out messages.
- Sign people in on the web and on devices without a browser. Refresh, revoke, introspect.
- Tokens for service accounts and agents, with a key pair of their own, a key or without one. Act for a person, and ask for their approval.
- Ask what somebody may do, check API keys, and call the rest of the API.
- Read webhooks.
- Follow [Mandra ID](https://github.com/cubetiqlabs/mandra/blob/main/docs/MANDRA-ID.md) 0.1: an access token says so in its `typ`, and no other kind passes for one.
