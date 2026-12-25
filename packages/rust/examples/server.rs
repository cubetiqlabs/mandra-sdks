//! A website that people sign in to with Mandra, and an API that takes its
//! tokens. Sessions are kept in memory here: use your own store.
//!
//! `MANDRA_ISSUER=https://... MANDRA_APP=app_... MANDRA_SECRET=... cargo run --features tower --example server`
//!
//! In Mandra, give the app the redirect address `http://localhost:3000/callback`.

use std::{
    collections::HashMap,
    env,
    sync::{Arc, Mutex},
};

use axum::{
    Extension, Form, Router,
    extract::{RawQuery, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use mandra::{App, Claims, Flow, Person, SignIn, Verifier};

const BASE: &str = "http://localhost:3000";

enum Session {
    SigningIn(Flow),
    SignedIn { person: Person, id_token: String },
}

#[derive(Clone)]
struct Site {
    app: App,
    auth: Verifier,
    sessions: Arc<Mutex<HashMap<String, Session>>>,
}

impl Site {
    fn start(&self, session: Session) -> [(header::HeaderName, String); 1] {
        let id = format!("{:032x}{:032x}", random(), random());
        let secure = if BASE.starts_with("https:") {
            "; Secure"
        } else {
            ""
        };
        let cookie = format!("session={id}; Path=/; HttpOnly; SameSite=Lax{secure}");
        self.sessions.lock().unwrap().insert(id, session);
        [(header::SET_COOKIE, cookie)]
    }

    /// Takes the browser's session out of the store.
    fn end(&self, headers: &HeaderMap) -> Option<Session> {
        self.sessions.lock().unwrap().remove(session_id(headers)?)
    }
}

fn random() -> u128 {
    let mut bytes = [0; 16];
    aws_lc_rs::rand::fill(&mut bytes).expect("the system's randomness");
    u128::from_be_bytes(bytes)
}

fn session_id(headers: &HeaderMap) -> Option<&str> {
    let cookies = headers.get(header::COOKIE)?.to_str().ok()?;
    cookies.split("; ").find_map(|c| c.strip_prefix("session="))
}

fn refused(error: mandra::Error) -> Response {
    eprintln!("{error}");
    let text = "That did not work. Please try again.";
    (StatusCode::BAD_REQUEST, text).into_response()
}

async fn home(State(site): State<Site>, headers: HeaderMap) -> Html<String> {
    let sessions = site.sessions.lock().unwrap();
    let session = session_id(&headers).and_then(|id| sessions.get(id));
    Html(match session {
        Some(Session::SignedIn { person, .. }) => format!(
            r#"Hello, {}. <form method="post" action="/logout"><button>Sign out</button></form>"#,
            person.id
        ),
        _ => r#"<a href="/login">Sign in</a>"#.into(),
    })
}

async fn login(State(site): State<Site>) -> Response {
    let ask = SignIn {
        redirect_uri: format!("{BASE}/callback"),
        ..Default::default()
    };
    match site.app.sign_in(ask) {
        Ok((url, flow)) => {
            (site.start(Session::SigningIn(flow)), Redirect::to(&url)).into_response()
        }
        Err(error) => refused(error),
    }
}

async fn callback(
    State(site): State<Site>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    // A flow is good once, and a signed-in session gets a new id.
    let Some(Session::SigningIn(flow)) = site.end(&headers) else {
        return Redirect::to("/login").into_response();
    };
    match site.app.finish(&flow, &query.unwrap_or_default()).await {
        Ok(tokens) => {
            let session = Session::SignedIn {
                person: tokens.person.expect("openid was asked for"),
                id_token: tokens.id_token.unwrap_or_default(),
            };
            (site.start(session), Redirect::to("/")).into_response()
        }
        Err(error) => refused(error),
    }
}

async fn logout(State(site): State<Site>, headers: HeaderMap) -> Redirect {
    let id_token = match site.end(&headers) {
        Some(Session::SignedIn { id_token, .. }) => Some(id_token),
        _ => None,
    };
    Redirect::to(&site.app.sign_out_url(id_token.as_deref(), None))
}

/// Mandra posts here when somebody signs out: the app's sign-out address.
async fn signed_out(
    State(site): State<Site>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let token = form.get("logout_token").map_or("", String::as_str);
    match site.auth.signed_out(token).await {
        Ok(out) => {
            site.sessions.lock().unwrap().retain(|_, session| {
                !matches!(session, Session::SignedIn { person, .. } if person.session == out.session)
            });
            StatusCode::NO_CONTENT.into_response()
        }
        Err(error) => refused(error),
    }
}

async fn me(Extension(caller): Extension<Claims>) -> String {
    caller.subject
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (issuer, id) = (env::var("MANDRA_ISSUER")?, env::var("MANDRA_APP")?);
    let auth = Verifier::new(&issuer, [&id])?;
    // An API: Authorization: Bearer <access token>.
    let api = Router::new()
        .route("/api/me", get(me))
        .layer(auth.require(["openid"]));
    let site = Router::new()
        .route("/", get(home))
        .route("/login", get(login))
        .route("/callback", get(callback))
        .route("/logout", post(logout))
        .route("/signed-out", post(signed_out))
        .with_state(Site {
            app: App::new(&issuer, &id, Some(&env::var("MANDRA_SECRET")?))?,
            auth,
            sessions: Arc::default(),
        })
        .merge(api);
    let listener = tokio::net::TcpListener::bind("localhost:3000").await?;
    println!("Open {BASE}");
    Ok(axum::serve(listener, site).await?)
}
