//! Hears what happens in your organization, such as somebody who joined.

use std::{
    collections::HashSet,
    env,
    error::Error,
    sync::{Arc, Mutex},
};

use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
};

struct Server {
    secret: String,
    seen: Mutex<HashSet<String>>, // in a database, for at least a day
}

// The signature is over the bytes as they came: no JSON parser before this.
async fn receive(State(server): State<Arc<Server>>, headers: HeaderMap, body: Bytes) -> StatusCode {
    let event = match mandra::read_webhook(&server.secret, &headers, &body) {
        Ok(event) => event,
        Err(error) => {
            eprintln!("{error}");
            return StatusCode::BAD_REQUEST;
        }
    };
    // It can come twice.
    if server.seen.lock().unwrap().insert(event.id) {
        println!("{} {:?}", event.kind, event.data);
    }
    StatusCode::NO_CONTENT // within 5 seconds: leave slow work for later
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let server = Server {
        secret: env::var("MANDRA_WEBHOOK_SECRET")?,
        seen: Mutex::default(),
    };
    let router = Router::new()
        .route("/", post(receive))
        .with_state(Arc::new(server));
    let listener = tokio::net::TcpListener::bind("localhost:3003").await?;
    println!("http://localhost:3003");
    Ok(axum::serve(listener, router).await?)
}
