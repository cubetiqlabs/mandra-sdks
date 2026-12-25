# Security cases

`vectors.json` says what every SDK has to accept and refuse: access tokens, ID
tokens, sign-out messages, webhooks, issuers and paths. Each SDK's tests go
through all of it, so a hole closed in one language is closed in all three.

To add a case, change `generate.mjs` and run it:

```bash
cd packages/node && npm ci && node ../../spec/generate.mjs
```

The keys in it are made for this and thrown away, but for `own_key`: a key pair
that an SDK reads, names and signs with. Never use it.

The rules behind the cases for tokens are in
[Mandra ID](https://github.com/cubetiqlabs/mandra/blob/main/docs/MANDRA-ID.md).
