//! An orders API. It takes tokens of people, services and agents, asks Mandra
//! what the caller may do right now, and refunds for an agent only with a
//! person's yes to that very refund.

use std::{
    collections::HashSet,
    env,
    error::Error,
    sync::{Arc, Mutex},
};

use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
};
use mandra::{Api, Claims, Place, Verifier};
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Clone, Serialize)]
struct Order {
    id: &'static str,
    item: &'static str,
    amount: f64,
    refunded: bool,
}

struct Shop {
    orders: Vec<Order>,
    used: HashSet<String>, // approvals; in a database, next to the refund
}

#[derive(Clone)]
struct Server {
    api: Api,
    project: String,
    shop: Arc<Mutex<Shop>>,
}

type Refused = (StatusCode, Json<Value>);

fn refuse(status: StatusCode, why: &str) -> Refused {
    (status, Json(json!({ "error": why })))
}

impl Server {
    /// Whether Mandra says that the caller has the permission right now.
    async fn may(&self, caller: &Claims, permission: &str) -> Result<(), Refused> {
        let place = Place::Project(&self.project);
        match self.api.allows(caller, place, &[permission]).await {
            Ok(true) => Ok(()),
            Ok(false) => Err(refuse(
                StatusCode::FORBIDDEN,
                &format!("that takes {permission}"),
            )),
            // Nothing is known, so nobody gets in.
            Err(error) => {
                eprintln!("{error}");
                Err(refuse(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "try again in a moment",
                ))
            }
        }
    }
}

async fn list(
    State(server): State<Server>,
    Extension(caller): Extension<Claims>,
) -> Result<Json<Vec<Order>>, Refused> {
    server.may(&caller, "orders.read").await?;
    Ok(Json(server.shop.lock().unwrap().orders.clone()))
}

/// The approval in which a person said yes to this refund. Mandra signed what
/// they saw.
fn approval<'a>(caller: &'a Claims, order: &Order) -> Option<&'a String> {
    let [seen] = &caller.details[..] else {
        return None;
    };
    let same = seen.get("type")? == "refund"
        && seen.get("order")? == order.id
        && seen.get("amount")?.as_f64() == Some(order.amount);
    caller.approval.as_ref().filter(|_| same)
}

async fn refund(
    State(server): State<Server>,
    Extension(caller): Extension<Claims>,
    Path(id): Path<String>,
) -> Result<Json<Order>, Refused> {
    server.may(&caller, "orders.refund").await?;
    let mut shop = server.shop.lock().unwrap();
    let Shop { orders, used } = &mut *shop;
    let Some(order) = orders.iter_mut().find(|o| o.id == id) else {
        return Err(refuse(StatusCode::NOT_FOUND, "there is no such order"));
    };
    if order.refunded {
        return Err(refuse(StatusCode::CONFLICT, "it was refunded before"));
    }
    if caller.agent && !approval(&caller, order).is_some_and(|yes| used.insert(yes.clone())) {
        let why = "an agent needs a person's yes to this refund";
        return Err(refuse(StatusCode::FORBIDDEN, why));
    }
    order.refunded = true;
    // Log both: who it was for, and who did it.
    let by = caller.actor.as_deref().unwrap_or("them");
    println!("refund {} for {} by {by}", order.id, caller.subject);
    Ok(Json(order.clone()))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let issuer =
        env::var("MANDRA_ISSUER").unwrap_or_else(|_| "https://mandra-staging.cubis.tech".into());
    let project = env::var("MANDRA_PROJECT")?;
    // People's tokens are for the app they signed in to; those of services and
    // agents are for the project.
    let (app, cli) = (env::var("MANDRA_APP")?, env::var("MANDRA_CLI")?);
    let auth = Verifier::new(&issuer, [&app, &cli, &project])?;
    let server = Server {
        api: Api::new(&issuer, &env::var("MANDRA_ORG")?, &env::var("MANDRA_KEY")?)?,
        project,
        shop: Arc::new(Mutex::new(Shop {
            orders: vec![
                Order {
                    id: "17",
                    item: "Mondulkiri beans, 1 kg",
                    amount: 25.5,
                    refunded: false,
                },
                Order {
                    id: "18",
                    item: "Iced latte, six cans",
                    amount: 9.0,
                    refunded: false,
                },
            ],
            used: HashSet::new(),
        })),
    };
    let router = Router::new()
        .route("/orders", get(list))
        .route("/orders/{id}/refund", post(refund))
        .layer(auth.require::<&str>([]))
        .with_state(server);
    let listener = tokio::net::TcpListener::bind("localhost:3001").await?;
    println!("http://localhost:3001/orders");
    Ok(axum::serve(listener, router).await?)
}
