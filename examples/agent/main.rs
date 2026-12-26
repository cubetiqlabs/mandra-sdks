//! An AI agent that reads a person's orders for them, and refunds one only after
//! they said yes to it.

use std::{env, error::Error, time::Duration};

use mandra::{Acting, App, Approval, Machine, OwnKey};
use reqwest::Client;
use serde::Deserialize;
use serde_json::json;

const SHOP: &str = "http://localhost:3001";

#[derive(Deserialize)]
struct Order {
    id: String,
    item: String,
    amount: f64,
}

/// Asks for the right to act for a person until they have allowed it.
async fn act_for(agent: &Machine, person_token: &str) -> mandra::Result<Acting> {
    let mut shown = false;
    loop {
        match agent.act_for(person_token, &["orders.read"]).await {
            Err(error) if error.code() == "consent_required" => {}
            acting => return acting,
        }
        if !shown {
            println!("Allow it at {}", agent.allow_url(&["orders.read"]));
            shown = true;
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let issuer =
        env::var("MANDRA_ISSUER").unwrap_or_else(|_| "https://mandra-staging.cubis.tech".into());
    let key = OwnKey::from_jwk(&env::var("MANDRA_AGENT_KEY")?)?;
    let agent = Machine::with_own_key(&issuer, &env::var("MANDRA_AGENT")?, key)?;
    let http = Client::new();

    // 1. The person signs in. In a product, your app does it and hands over the
    // token.
    let app = App::new(&issuer, &env::var("MANDRA_CLI")?, None)?;
    let device = app.start_device(&[], None).await?;
    println!(
        "Open {} and enter {}",
        device.verification_uri, device.user_code
    );
    let signed_in = app.wait_device(&device).await?;
    let person = signed_in.person.expect("openid was asked for");

    // 2. The agent reads as them, with no more than they allowed.
    let acting = act_for(&agent, &signed_in.access_token).await?;
    let orders: Vec<Order> = http
        .get(format!("{SHOP}/orders"))
        .bearer_auth(acting.access_token)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let order = orders.first().ok_or("there are no orders")?; // a real agent would let its model choose
    println!("Found order {}: {}", order.id, order.item);

    // 3. It asks before it does something. The token that comes back is for this
    // refund only, and the API checks that.
    let asked = agent
        .ask(&Approval {
            person: person.id,
            scopes: vec!["orders.refund".into()],
            message: format!("Refund order {}, {:.2} USD", order.id, order.amount),
            details: vec![json!({ "type": "refund", "order": order.id, "amount": order.amount })],
            life: None,
        })
        .await?;
    println!("Say yes or no at {issuer}/account");
    let yes = match agent.answer(&asked).await {
        Err(error) if error.code() == "access_denied" => {
            println!("You said no. Nothing was done.");
            return Ok(());
        }
        Err(error) if error.code() == "expired_token" => {
            println!("Nobody answered in time.");
            return Ok(());
        }
        yes => yes?,
    };
    http.post(format!("{SHOP}/orders/{}/refund", order.id))
        .bearer_auth(yes.access_token)
        .send()
        .await?
        .error_for_status()?;
    println!("Refunded.");
    Ok(())
}
