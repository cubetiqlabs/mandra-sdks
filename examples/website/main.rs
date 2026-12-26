//! A website that people sign in to. It stays signed in, calls the orders API
//! for the person, and signs them out everywhere. Sessions are in memory: use
//! your own store.

use std::{
    collections::HashMap,
    env,
    error::Error,
    sync::Arc,
    time::{Duration, SystemTime},
};

use axum::{
    Form, Router,
    extract::{RawQuery, State},
    http::{HeaderMap, StatusCode, header},
    response::{AppendHeaders, Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use mandra::{App, Flow, SignIn, Tokens, Verifier};
use tokio::sync::Mutex;

const SITE: &str = "http://localhost:3000";

struct Session {
    /// Mandra's id for the sign-in, which a sign-out names.
    sid: String,
    name: String,
    tokens: Mutex<Tokens>,
}

#[derive(Clone)]
struct Site {
    app: App,
    auth: Verifier,
    flows: Arc<Mutex<HashMap<String, Flow>>>, // sign-ins that have begun
    sessions: Arc<Mutex<HashMap<String, Arc<Session>>>>,
}

impl Session {
    /// An access token for this person, renewed a minute before it ends. A
    /// refresh token works once, so the lock lets one request refresh at a time.
    async fn access_token(&self, app: &App) -> mandra::Result<String> {
        let mut tokens = self.tokens.lock().await;
        let soon = SystemTime::now() + Duration::from_secs(60);
        if let Some(refresh) = tokens
            .refresh_token
            .clone()
            .filter(|_| tokens.expires < soon)
        {
            let mut next = app.refresh(&refresh, None).await?;
            next.id_token = next.id_token.or(tokens.id_token.take()); // it may bring none
            *tokens = next;
        }
        Ok(tokens.access_token.clone())
    }
}

/// Keeps the text of an error in the log; the browser gets a short answer.
struct Failed(mandra::Error);

impl From<mandra::Error> for Failed {
    fn from(error: mandra::Error) -> Self {
        Self(error)
    }
}

impl IntoResponse for Failed {
    fn into_response(self) -> Response {
        eprintln!("{}", self.0);
        let status = if self.0.is_unavailable() {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::BAD_REQUEST
        };
        (status, "That did not work. Please try again.").into_response()
    }
}

fn new_key() -> String {
    format!(
        "{:032x}{:032x}",
        rand::random::<u128>(),
        rand::random::<u128>()
    )
}

fn set_cookie(name: &str, value: &str) -> (header::HeaderName, String) {
    let cookie = format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax"); // and Secure, on https
    (header::SET_COOKIE, cookie)
}

fn read_cookie<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    let cookies = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
    cookies
        .unwrap_or_default()
        .split("; ")
        .find_map(|c| c.strip_prefix(name)?.strip_prefix('='))
        .unwrap_or_default()
}

fn safe(text: &str) -> String {
    let escape = |c| match c {
        '&' | '<' | '>' | '"' | '\'' => format!("&#{};", c as u32),
        _ => c.to_string(),
    };
    text.chars().map(escape).collect()
}

async fn home(State(site): State<Site>, headers: HeaderMap) -> Html<String> {
    let sessions = site.sessions.lock().await;
    Html(match sessions.get(read_cookie(&headers, "session")) {
        Some(session) => format!(
            r#"Hello, {}. <a href="/orders">Orders</a>
            <form method="post" action="/logout"><button>Sign out</button></form>"#,
            safe(&session.name)
        ),
        None => r#"<a href="/login">Sign in</a>"#.into(),
    })
}

async fn login(State(site): State<Site>) -> Result<Response, Failed> {
    let (url, flow) = site.app.sign_in(SignIn {
        redirect_uri: format!("{SITE}/callback"),
        scopes: ["openid", "profile", "email", "offline_access"]
            .map(String::from)
            .into(),
        ..Default::default()
    })?;
    let key = new_key();
    let cookie = AppendHeaders([set_cookie("flow", &key)]);
    site.flows.lock().await.insert(key, flow);
    Ok((cookie, Redirect::to(&url)).into_response())
}

async fn callback(
    State(site): State<Site>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, Failed> {
    let key = read_cookie(&headers, "flow");
    let Some(flow) = site.flows.lock().await.remove(key) else {
        return Ok(Redirect::to("/login").into_response()); // it is good once
    };
    let tokens = site.app.finish(&flow, &query.unwrap_or_default()).await?;
    let person = tokens.person.clone().expect("openid was asked for");
    let info = site.app.user_info(&tokens.access_token, &person.id).await?;
    let session = Session {
        sid: person.session,
        name: info.name.or(info.email).unwrap_or(person.id),
        tokens: Mutex::new(tokens),
    };
    let key = new_key(); // always a new one
    let cookies = AppendHeaders([set_cookie("session", &key), set_cookie("flow", "")]);
    site.sessions.lock().await.insert(key, Arc::new(session));
    Ok((cookies, Redirect::to("/")).into_response())
}

/// Needs the "api" example.
async fn orders(State(site): State<Site>, headers: HeaderMap) -> Result<Response, Failed> {
    let key = read_cookie(&headers, "session");
    let Some(session) = site.sessions.lock().await.get(key).cloned() else {
        return Ok(Redirect::to("/login").into_response());
    };
    let token = match session.access_token(&site.app).await {
        // The sign-in has ended.
        Err(error) if error.code() == "invalid_grant" => {
            return Ok(Redirect::to("/login").into_response());
        }
        token => token?,
    };
    let request = reqwest::Client::new()
        .get("http://localhost:3001/orders")
        .bearer_auth(token);
    Ok(match request.send().await {
        Ok(answer) => (answer.status(), answer.text().await.unwrap_or_default()).into_response(),
        Err(_) => (StatusCode::BAD_GATEWAY, "Is the api example running?").into_response(),
    })
}

async fn logout(State(site): State<Site>, headers: HeaderMap) -> Response {
    let key = read_cookie(&headers, "session");
    let session = site.sessions.lock().await.remove(key);
    let id_token = match session {
        Some(session) => session.tokens.lock().await.id_token.clone(),
        None => None,
    };
    let url = site.app.sign_out_url(id_token.as_deref(), Some(SITE));
    let cookie = AppendHeaders([set_cookie("session", "")]);
    (cookie, Redirect::to(&url)).into_response()
}

/// Mandra posts here when somebody signs out somewhere else.
async fn signed_out(
    State(site): State<Site>,
    Form(form): Form<HashMap<String, String>>,
) -> Result<StatusCode, Failed> {
    let token = form.get("logout_token").map_or("", String::as_str);
    let out = site.auth.signed_out(token).await?;
    let mut sessions = site.sessions.lock().await;
    sessions.retain(|_, session| session.sid != out.session);
    Ok(StatusCode::NO_CONTENT)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let issuer =
        env::var("MANDRA_ISSUER").unwrap_or_else(|_| "https://mandra-staging.cubis.tech".into());
    let id = env::var("MANDRA_APP")?;
    let site = Site {
        app: App::new(&issuer, &id, Some(&env::var("MANDRA_SECRET")?))?,
        auth: Verifier::new(&issuer, [&id])?,
        flows: Arc::default(),
        sessions: Arc::default(),
    };
    let router = Router::new()
        .route("/", get(home))
        .route("/login", get(login))
        .route("/callback", get(callback))
        .route("/orders", get(orders))
        .route("/logout", post(logout))
        .route("/signed-out", post(signed_out))
        .with_state(site);
    let listener = tokio::net::TcpListener::bind("localhost:3000").await?;
    println!("Open {SITE}");
    Ok(axum::serve(listener, router).await?)
}
