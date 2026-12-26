//! A service that signs in as itself, with a key pair of its own, and calls the
//! orders API.

use std::{env, error::Error};

use mandra::{Machine, OwnKey};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let issuer =
        env::var("MANDRA_ISSUER").unwrap_or_else(|_| "https://mandra-staging.cubis.tech".into());
    // The private key is never sent; Mandra has the public half.
    let key = OwnKey::from_jwk(&env::var("MANDRA_SERVICE_KEY")?)?;
    let service = Machine::with_own_key(&issuer, &env::var("MANDRA_SERVICE")?, key)?;

    // Ask for the token each time: it is kept, and renewed when needed.
    let token = service.token(&["orders.read"], None).await?;
    let answer = reqwest::Client::new()
        .get("http://localhost:3001/orders")
        .bearer_auth(token)
        .send()
        .await?;
    println!("{} {}", answer.status().as_u16(), answer.text().await?);
    Ok(())
}
