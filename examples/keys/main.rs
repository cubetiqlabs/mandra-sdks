//! An API that customers call with an API key which they got from Mandra.

use std::{env, error::Error, sync::Arc};

use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::get,
};
use mandra::{Api, Place};

const PERMISSION: &str = "orders.read";

struct Server {
    api: Api,
    project: String,
}

/// Mandra did not answer, so nothing is known about the key.
fn unavailable(error: mandra::Error) -> (StatusCode, String) {
    eprintln!("{error}");
    let text = "Try again in a moment.\n".into();
    (StatusCode::SERVICE_UNAVAILABLE, text)
}

async fn hello(
    State(server): State<Arc<Server>>,
    headers: HeaderMap,
) -> Result<String, (StatusCode, String)> {
    let sent = headers.get("x-api-key").and_then(|v| v.to_str().ok());
    let key = server.api.verify_key(sent.unwrap_or_default()).await;
    let key = key.map_err(unavailable)?;
    let Some(owner) = key.service_account_id.filter(|_| key.valid) else {
        return Err((StatusCode::UNAUTHORIZED, "Unknown key.\n".into()));
    };
    if key.project_id.as_ref() != Some(&server.project) {
        let why = "This key is for another project.\n".into();
        return Err((StatusCode::FORBIDDEN, why));
    }
    // Both count: what the key is for, and what its owner may do right now.
    let holds = key.scopes.iter().any(|s| s == "*" || s == PERMISSION);
    let place = Place::Project(&server.project);
    let may = server.api.can(&owner, place, &[PERMISSION]).await;
    if !holds || !may.map_err(unavailable)? {
        return Err((StatusCode::FORBIDDEN, format!("That takes {PERMISSION}.\n")));
    }
    Ok(format!("Hello, {owner}.\n"))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let issuer =
        env::var("MANDRA_ISSUER").unwrap_or_else(|_| "https://mandra-staging.cubis.tech".into());
    let server = Server {
        api: Api::new(&issuer, &env::var("MANDRA_ORG")?, &env::var("MANDRA_KEY")?)?, // its own key
        project: env::var("MANDRA_PROJECT")?,
    };
    let router = Router::new()
        .route("/", get(hello))
        .with_state(Arc::new(server));
    let listener = tokio::net::TcpListener::bind("localhost:3002").await?;
    println!("http://localhost:3002");
    Ok(axum::serve(listener, router).await?)
}
