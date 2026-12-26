# Mandra for Go

Sign people in with [Mandra](https://github.com/cubetiqlabs/mandra-sdks), check its tokens, and call it from a Go server.

```bash
go get github.com/cubetiqlabs/mandra-sdks/packages/go
```

## Protect an API

```go
auth, err := mandra.NewVerifier("https://id.example.com", "app_...", "prj_...")

mux.Handle("GET /orders", auth.Require("orders.read")(orders))

caller := mandra.From(r.Context()) // caller.Subject, caller.Agent(), caller.Has("orders.write")
```

Give the app's id to accept people, and the project's id to accept service accounts.
For an MCP tool use `NewTool`, and serve `auth.Metadata()` as well.

## Sign people in

```go
app, err := mandra.NewApp("https://id.example.com", "app_...", secret)

flow, err := app.SignIn(mandra.SignIn{RedirectURI: "https://shop.example.com/callback"})
// Keep flow in the session, and send the browser to flow.URL. Back at the callback:
tokens, err := app.Finish(ctx, flow, r.URL.Query())
// tokens.Person.ID never changes: use it as your key.
```

On a device without a browser:

```go
device, err := app.StartDevice(ctx, mandra.SignIn{})
fmt.Println("Open", device.VerificationURI, "and enter", device.UserCode)
tokens, err := app.WaitDevice(ctx, device)
```

## Services and agents

```go
agent, err := mandra.NewMachine("https://id.example.com", "sa_...", key)

token, err := agent.Token(ctx, mandra.For{}) // kept, and renewed when needed

acting, err := agent.ActFor(ctx, personToken, "orders.read")
if mandra.IsCode(err, "consent_required") {
	// Send the person to agent.AllowURL("orders.read").
}

asked, err := agent.Ask(ctx, mandra.Approval{
	Person: "usr_...", Scopes: []string{"orders.refund"}, Message: "Refund order 17, 25.50 USD",
	Details: []map[string]any{{"type": "refund", "order": "17"}},
})
yes, err := agent.Answer(ctx, asked)
```

An agent does best with a key pair of its own. The private key is never sent, and Mandra has only the public half:

```go
key, err := mandra.NewOwnKey() // once: keep key.Private() as a secret, and add key.Public() in Mandra
key, err := mandra.ReadOwnKey(os.Getenv("MANDRA_PRIVATE_KEY"))
agent, err := mandra.NewMachineWithOwnKey("https://id.example.com", "sa_...", key)
```

`NewMachineWithoutKey` uses the token that GitHub Actions, Kubernetes or a cloud gives, so there is no key to store.

## Permissions, keys and webhooks

```go
api, err := mandra.NewAPI("https://id.example.com", "org_...", key)

ok, err := api.Allows(ctx, caller, mandra.In{Project: "prj_..."}, "orders.cancel")
key, err := api.VerifyKey(ctx, sent) // check key.Valid
for member, err := range mandra.List[Member](ctx, api, "/members", nil) { }

event, err := mandra.ReadWebhook(secret, r) // handle each event.ID once
```

## Errors

| | Answer |
| --- | --- |
| `errors.Is(err, mandra.ErrInvalid)` | 401: refused |
| `errors.Is(err, mandra.ErrUnavailable)` | 503: Mandra did not answer |
| `mandra.IsCode(err, "invalid_grant")` | The person has to sign in again |

More: [guides](https://github.com/cubetiqlabs/mandra-sdks#documentation) and [examples](https://github.com/cubetiqlabs/mandra-sdks/tree/main/examples#readme) for websites, APIs, agents, MCP servers and more. [MIT](LICENSE)
