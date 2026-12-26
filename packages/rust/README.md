# Mandra for Rust

Sign people in with [Mandra](https://github.com/cubetiqlabs/mandra-sdks), check its tokens, and call it from a Rust server on Tokio.

```bash
cargo add mandra --features tower
```

## Protect an API

```rust
use axum::{Extension, Router, routing::get};
use mandra::{Claims, Verifier};

async fn orders(Extension(caller): Extension<Claims>) -> String {
    caller.subject // caller.agent, caller.has("orders.write")
}

# fn main() -> mandra::Result<()> {
let auth = Verifier::new("https://id.example.com", ["app_...", "prj_..."])?;
let api: Router = Router::new()
    .route("/orders", get(orders))
    .layer(auth.require(["orders.read"]));
# Ok(()) }
```

Give the app's id to accept people, and the project's id to accept service accounts.
For an MCP tool use `Verifier::tool`, and serve `metadata()` at `metadata_path()`.
Without the `tower` feature, call `guard` with the request's headers.

## Sign people in

```rust,no_run
use mandra::{App, SignIn};

# async fn f(secret: &str, query: &str) -> mandra::Result<()> {
let app = App::new("https://id.example.com", "app_...", Some(secret))?;

let (url, flow) = app.sign_in(SignIn {
    redirect_uri: "https://shop.example.com/callback".into(),
    ..Default::default()
})?;
// Keep flow in the session, and send the browser to url. Back at the callback:
let tokens = app.finish(&flow, query).await?;
// The id in tokens.person never changes: use it as your key.
# Ok(()) }
```

On a device without a browser:

```rust,no_run
# async fn f(app: mandra::App) -> mandra::Result<()> {
let device = app.start_device(&[], None).await?;
println!("Open {} and enter {}", device.verification_uri, device.user_code);
let tokens = app.wait_device(&device).await?;
# Ok(()) }
```

## Services and agents

```rust,no_run
use mandra::{Approval, Machine};

# async fn f(key: &str, person_token: &str) -> mandra::Result<()> {
let agent = Machine::new("https://id.example.com", "sa_...", key)?;

let token = agent.token(&[], None).await?; // kept, and renewed when needed

match agent.act_for(person_token, &["orders.read"]).await {
    Err(e) if e.code() == "consent_required" => {
        println!("Send the person to {}", agent.allow_url(&["orders.read"]));
    }
    acting => println!("{:?}", acting?.scopes),
}

let asked = agent.ask(&Approval {
    person: "usr_...".into(),
    scopes: vec!["orders.refund".into()],
    message: "Refund order 17, 25.50 USD".into(),
    details: vec![serde_json::json!({ "type": "refund", "order": "17" })],
    life: None,
}).await?;
let yes = agent.answer(&asked).await?;
# Ok(()) }
```

An agent does best with a key pair of its own. The private key is never sent, and Mandra has only the public half:

```rust,no_run
use mandra::{Machine, OwnKey};

# fn f(kept: &str) -> mandra::Result<()> {
let key = OwnKey::generate()?; // once: keep key.private_jwk() as a secret, and add key.public_jwk() in Mandra
let agent = Machine::with_own_key("https://id.example.com", "sa_...", OwnKey::from_jwk(kept)?)?;
# Ok(()) }
```

`Machine::without_key` uses the token that GitHub Actions, Kubernetes or a cloud gives, so there is no key to store.

## Permissions, keys and webhooks

```rust,no_run
use mandra::{Api, Place, read_webhook};

# async fn f(key: &str, sent: &str, caller: mandra::Claims, secret: &str, headers: http::HeaderMap, body: &[u8]) -> mandra::Result<()> {
let api = Api::new("https://id.example.com", "org_...", key)?;

let ok = api.allows(&caller, Place::Project("prj_..."), &["orders.cancel"]).await?;
let known = api.verify_key(sent).await?.valid;
let mut members = api.list::<serde_json::Value>("/members", &[]);
while let Some(member) = members.next().await? {
    println!("{member}");
}

let event = read_webhook(secret, &headers, body)?; // handle each event.id once
# Ok(()) }
```

## Errors

`is_unavailable()` means that Mandra did not answer: 503, not 401. `code()` is a word to act on, such as `invalid_grant`: the person has to sign in again.

More: [guides](https://github.com/cubetiqlabs/mandra-sdks#documentation), [a website](https://github.com/cubetiqlabs/mandra-sdks/blob/main/packages/rust/examples/server.rs) and [a command line tool](https://github.com/cubetiqlabs/mandra-sdks/blob/main/packages/rust/examples/device.rs). MIT
