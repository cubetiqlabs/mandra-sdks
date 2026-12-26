//! An MCP server for AI assistants. They sign their person in with Mandra, and
//! get a token that works here and nowhere else.

use std::{env, error::Error, sync::Arc};

use axum::{
    Json, Router,
    http::{Uri, request::Parts},
    routing::get,
};
use mandra::{Claims, Verifier};
use rmcp::{
    handler::server::{tool::Extension, wrapper::Parameters},
    schemars, tool, tool_router,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::never::NeverSessionManager,
    },
};
use serde::Deserialize;

#[derive(Deserialize, schemars::JsonSchema)]
struct FindOrder {
    /// The order's number.
    id: String,
}

struct Orders;

#[tool_router(server_handler)]
impl Orders {
    /// Finds an order by its number
    #[tool(annotations(read_only_hint = true))]
    fn find_order(
        &self,
        Parameters(FindOrder { id }): Parameters<FindOrder>,
        Extension(request): Extension<Parts>,
    ) -> String {
        let caller = request.extensions.get::<Claims>();
        let caller = caller.expect("the verifier is in front");
        println!(
            "find_order {id:?} for {} by {}",
            caller.subject, caller.client
        );
        match id.as_str() {
            "17" => "Mondulkiri beans, 25.50 USD".into(),
            _ => "Not found.".into(),
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let issuer =
        env::var("MANDRA_ISSUER").unwrap_or_else(|_| "https://mandra-staging.cubis.tech".into());
    let address = env::var("MCP_URL")?; // its public address, as the console has it
    let auth = Verifier::tool(&issuer, &address, ["orders.read"])?;
    let at: Uri = address.parse()?;

    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false) // no sessions: each request has its token
        .with_allowed_hosts([at.host().unwrap_or_default()]);
    let tools = StreamableHttpService::new(
        || Ok(Orders),
        Arc::new(NeverSessionManager::default()),
        config,
    );
    // Where an assistant learns who signs people in. Anybody may read it. The 401
    // names this address, so the assistant knows what to do.
    let path = auth.metadata_path().expect("it is a tool").to_owned();
    let metadata = Json(auth.metadata().expect("it is a tool").clone());
    let router = Router::new()
        .route_service(at.path(), tools)
        .layer(auth.require(["orders.read"]))
        .route(&path, get(|| async { metadata }));
    let listener = tokio::net::TcpListener::bind("localhost:3004").await?;
    println!("MCP server for {address}");
    Ok(axum::serve(listener, router).await?)
}
