use std::{
    cell::Cell,
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use axum::{Router, body::Bytes, extract::State, response::IntoResponse};
use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use jsonwebtoken::{Algorithm, EncodingKey, Header, jwk::Jwk};
use serde_json::{Value, json};
use url::{Url, form_urlencoded};

use crate::{api::check_path, app::challenge_of, remote::check_issuer, *};

// --- the clock ---

thread_local!(static SHIFT: Cell<i64> = const { Cell::new(0) });

pub(crate) fn now() -> SystemTime {
    let shift = Duration::from_secs(SHIFT.get().unsigned_abs());
    match SHIFT.get() < 0 {
        true => SystemTime::now() - shift,
        false => SystemTime::now() + shift,
    }
}

fn pass(seconds: i64) {
    SHIFT.set(SHIFT.get() + seconds);
}

fn unix(at: SystemTime) -> u64 {
    at.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs()
}

// --- a Mandra whose answers a test decides ---

#[derive(Clone)]
struct Signer {
    id: &'static str,
    key: EncodingKey,
    jwk: Value,
}

fn signer(id: &'static str) -> Signer {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
    let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let key = EncodingKey::from_ec_der(pair.to_pkcs8v1().unwrap().as_ref());
    let mut jwk =
        serde_json::to_value(Jwk::from_encoding_key(&key, Algorithm::ES256).unwrap()).unwrap();
    jwk["kid"] = id.into();
    jwk["use"] = "sig".into();
    jwk["alg"] = "ES256".into();
    Signer { id, key, jwk }
}

impl Signer {
    fn sign(&self, claims: &Value) -> String {
        let mut head = Header::new(Algorithm::ES256);
        head.kid = Some(self.id.into());
        jsonwebtoken::encode(&head, claims, &self.key).unwrap()
    }
}

#[derive(Debug, Clone)]
struct Call {
    method: Method,
    uri: Uri,
    auth: String,
    body: String,
    form: HashMap<String, String>,
}

type Answer = Box<dyn FnMut(&Call) -> (u16, Value) + Send>;

struct Mandra {
    url: String,
    keys: Mutex<Vec<Signer>>,
    down: Mutex<bool>,
    fetches: Mutex<usize>,
    calls: Mutex<Vec<Call>>,
    answer: Mutex<Answer>,
}

async fn serve(
    State(m): State<Arc<Mandra>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let reply = |status: u16, body: Value| {
        let status = StatusCode::from_u16(status).unwrap();
        (status, [("location", "/elsewhere")], body.to_string())
    };
    if uri.path() == "/.well-known/jwks.json" {
        *m.fetches.lock().unwrap() += 1;
        if *m.down.lock().unwrap() {
            return reply(503, Value::Null);
        }
        let keys: Vec<_> = m
            .keys
            .lock()
            .unwrap()
            .iter()
            .map(|k| k.jwk.clone())
            .collect();
        return reply(200, json!({ "keys": keys }));
    }
    let auth = headers
        .get("authorization")
        .map(|v| v.to_str().unwrap().to_owned());
    let call = Call {
        method,
        uri,
        auth: auth.unwrap_or_default(),
        form: form_urlencoded::parse(&body).into_owned().collect(),
        body: String::from_utf8(body.to_vec()).unwrap(),
    };
    m.calls.lock().unwrap().push(call.clone());
    let (status, body) = m.answer.lock().unwrap()(&call);
    reply(status, body)
}

async fn mandra(keys: &[Signer]) -> Arc<Mandra> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let m = Arc::new(Mandra {
        url: format!("http://{}", listener.local_addr().unwrap()),
        keys: Mutex::new(keys.to_vec()),
        down: Mutex::new(false),
        fetches: Mutex::new(0),
        calls: Mutex::default(),
        answer: Mutex::new(Box::new(|_| (500, Value::Null))),
    });
    let app = Router::new().fallback(serve).with_state(m.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    m
}

impl Mandra {
    fn answers(&self, with: impl FnMut(&Call) -> (u16, Value) + Send + 'static) {
        *self.answer.lock().unwrap() = Box::new(with);
    }
    fn last(&self) -> Call {
        self.calls.lock().unwrap().last().unwrap().clone()
    }
    fn count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
    fn fetches(&self) -> usize {
        *self.fetches.lock().unwrap()
    }
    fn claims(&self, more: Value) -> Value {
        let mut c = json!({
            "iss": self.url, "aud": ["app_1"], "sub": "usr_1", "org": "org_1", "scope": "openid orders.read",
            "token_use": "access", "exp": unix(SystemTime::now()) + 600,
        });
        for (name, value) in more.as_object().unwrap() {
            match value.is_null() {
                true => drop(c.as_object_mut().unwrap().remove(name)),
                false => c[name] = value.clone(),
            }
        }
        c
    }
}

fn form(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

fn token(name: &str) -> Value {
    json!({ "access_token": name, "token_type": "Bearer", "expires_in": 600, "scope": "orders.refund" })
}

fn is_invalid<T>(r: &Result<T>) -> bool {
    matches!(r, Err(Error::Invalid(_)))
}

fn code<T>(r: Result<T>) -> String {
    r.err().map(|e| e.code().to_owned()).unwrap_or_default()
}

// --- the tests ---

#[tokio::test]
async fn the_vectors() {
    let all: Value = serde_json::from_str(include_str!("../../../spec/vectors.json")).unwrap();
    let list = |v: &Value| v.as_array().unwrap().clone();
    let issuer = all["issuer"].as_str().unwrap();
    let audiences = list(&all["audiences"]);
    let verifier = Verifier::new(issuer, audiences.iter().map(|a| a.as_str().unwrap())).unwrap();
    verifier.trust(&all["jwks"]);
    let empty = |v: Option<String>| v.unwrap_or_default();
    for x in list(&all["tokens"]) {
        let got = verifier.verify(x["token"].as_str().unwrap()).await;
        let Some(want) = x.get("want") else {
            assert!(is_invalid(&got), "{}: {got:?}", x["name"]);
            continue;
        };
        let c = got.unwrap_or_else(|e| panic!("{}: {e}", x["name"]));
        let seen = json!({
            "subject": c.subject, "client": c.client, "org": c.org, "project": c.project, "scopes": c.scopes,
            "agent": c.agent, "actor": empty(c.actor), "approval": empty(c.approval), "details": c.details,
        });
        assert_eq!(&seen, want, "{}", x["name"]);
        assert_eq!(unix(c.expires), 4102444800);
    }
    for x in list(&all["signouts"]) {
        let got = verifier.signed_out(x["token"].as_str().unwrap()).await;
        let Some(want) = x.get("want") else {
            assert!(is_invalid(&got), "sign-out, {}: {got:?}", x["name"]);
            continue;
        };
        let out = got.unwrap();
        assert_eq!(
            &json!({ "person": out.person, "session": out.session }),
            want
        );
    }
    let app = App::new(issuer, all["client"].as_str().unwrap(), None).unwrap();
    app.verifier().trust(&all["jwks"]);
    for x in list(&all["identities"]) {
        let got = app
            .person(x["token"].as_str().unwrap(), all["nonce"].as_str())
            .await;
        let Some(want) = x.get("want") else {
            assert!(is_invalid(&got), "ID token, {}: {got:?}", x["name"]);
            continue;
        };
        let p = got.unwrap();
        let seen = json!({ "subject": p.id, "session": p.session, "methods": p.methods, "signed_in": unix(p.signed_in) });
        assert_eq!(&seen, want);
    }
    let hooks = &all["webhooks"];
    pass(hooks["now"].as_i64().unwrap() - unix(SystemTime::now()) as i64);
    for x in list(&hooks["messages"]) {
        let mut headers = HeaderMap::new();
        for name in ["id", "timestamp", "signature"] {
            let value = HeaderValue::from_str(x[name].as_str().unwrap()).unwrap();
            headers.insert(
                format!("webhook-{name}")
                    .parse::<http::HeaderName>()
                    .unwrap(),
                value,
            );
        }
        let body = x["body"].as_str().unwrap().as_bytes();
        let got = read_webhook(hooks["secret"].as_str().unwrap(), &headers, body);
        if x["ok"] == false {
            assert!(is_invalid(&got), "webhook, {}: {got:?}", x["name"]);
            continue;
        }
        let e = got.unwrap_or_else(|e| panic!("webhook, {}: {e}", x["name"]));
        assert_eq!((e.id.as_str(), e.kind.as_str()), ("evt_1", "member.joined"));
        assert_eq!(e.data["name"], "សុខា");
    }
    let pkce = &all["pkce"];
    assert_eq!(
        challenge_of(pkce["verifier"].as_str().unwrap()),
        pkce["challenge"]
    );
    let each = |v: &Value, check: &dyn Fn(&str) -> bool| {
        for x in list(v) {
            assert!(check(x.as_str().unwrap()), "{x}");
        }
    };
    each(&all["issuers"]["good"], &|x| check_issuer(x).is_ok());
    each(&all["issuers"]["bad"], &|x| check_issuer(x).is_err());
    each(&all["paths"]["good"], &|x| check_path(x).is_ok());
    each(&all["paths"]["bad"], &|x| check_path(x).is_err());
}

#[tokio::test]
async fn keys_follow_rotation_without_being_flooded() {
    let (one, two) = (signer("one"), signer("two"));
    let m = mandra(std::slice::from_ref(&one)).await;
    let v = Verifier::new(&m.url, ["app_1"]).unwrap();
    // The dates in a token are checked by the library, with the real clock.
    let (first, second) = (
        one.sign(&m.claims(json!({}))),
        two.sign(&m.claims(json!({}))),
    );
    let strange = signer("made-up").sign(&m.claims(json!({})));
    v.verify(&first).await.unwrap();
    for _ in 0..50 {
        assert!(is_invalid(&v.verify(&strange).await));
    }
    assert_eq!(m.fetches(), 1);

    *m.keys.lock().unwrap() = vec![two.clone()];
    pass(11);
    v.verify(&second).await.unwrap();
    assert!(is_invalid(&v.verify(&first).await));

    // Mandra away: known keys go on for a day, and then nothing is trusted.
    *m.down.lock().unwrap() = true;
    pass(23 * 3600);
    let before = m.fetches();
    v.verify(&second).await.unwrap();
    while m.fetches() == before {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    pass(2 * 3600);
    assert!(v.verify(&second).await.unwrap_err().is_unavailable());
    *m.down.lock().unwrap() = false;
    pass(11);
    v.verify(&second).await.unwrap();
}

#[tokio::test]
async fn many_first_requests_make_one_fetch() {
    let one = signer("one");
    let m = mandra(std::slice::from_ref(&one)).await;
    let v = Verifier::new(&m.url, ["app_1"]).unwrap();
    let token = one.sign(&m.claims(json!({})));
    // The first caller gives up at once, and does not take the others along.
    let gone = v.clone();
    let first = token.clone();
    let first = tokio::spawn(async move { gone.verify(&first).await });
    tokio::task::yield_now().await;
    first.abort();
    let all: Vec<_> = (0..50)
        .map(|_| {
            let (v, token) = (v.clone(), token.clone());
            tokio::spawn(async move { v.verify(&token).await })
        })
        .collect();
    for one in all {
        one.await.unwrap().unwrap();
    }
    assert_eq!(m.fetches(), 1);
}

fn bearer(token: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if !token.is_empty() {
        headers.insert("authorization", HeaderValue::from_str(token).unwrap());
    }
    headers
}

#[tokio::test]
async fn guard_answers_as_rfc_6750_asks() {
    let one = signer("one");
    let m = mandra(std::slice::from_ref(&one)).await;
    let v = Verifier::new(&m.url, ["app_1"]).unwrap();
    let good = one.sign(&m.claims(json!({})));
    let less = one.sign(&m.claims(json!({ "scope": "openid orders.readonly" })));
    for (auth, status, challenge) in [
        (format!("Bearer {good}"), 200, ""),
        (format!("bearer {good}"), 200, ""),
        (String::new(), 401, "Bearer"),
        ("Basic x".into(), 401, "Bearer"),
        ("Bearer x".into(), 401, "Bearer error=\"invalid_token\""),
        (
            format!("Bearer {less}"),
            403,
            "Bearer error=\"insufficient_scope\"",
        ),
    ] {
        match v.guard(&bearer(&auth), &["orders.read"]).await {
            Ok(c) => assert_eq!((c.subject.as_str(), status), ("usr_1", 200)),
            Err(r) => {
                let res = r.response::<String>();
                assert_eq!(res.status(), status);
                assert_eq!(res.headers()["www-authenticate"], challenge);
                assert_eq!(res.headers()["cache-control"], "no-store");
            }
        }
    }
    *m.down.lock().unwrap() = true;
    let v = Verifier::new(&m.url, ["app_1"]).unwrap();
    let refusal = v
        .guard(&bearer(&format!("Bearer {good}")), &[])
        .await
        .unwrap_err();
    let res = refusal.response::<String>();
    assert_eq!(
        (
            res.status().as_u16(),
            res.headers().contains_key("retry-after")
        ),
        (503, true)
    );
    assert!(!res.headers().contains_key("www-authenticate"));
}

#[tokio::test]
async fn a_tool_says_where_to_sign_in_and_takes_only_its_own_tokens() {
    let one = signer("one");
    let m = mandra(std::slice::from_ref(&one)).await;
    let uri = "https://mcp.example.com/mcp";
    let v = Verifier::tool(&m.url, uri, ["tickets.read"]).unwrap();
    let at = "/.well-known/oauth-protected-resource";
    assert_eq!(v.metadata_path().unwrap(), format!("{at}/mcp"));
    assert_eq!(
        serde_json::to_value(v.metadata().unwrap()).unwrap(),
        json!({ "resource": uri, "authorization_servers": [m.url], "scopes_supported": ["tickets.read"], "bearer_methods_supported": ["header"] })
    );
    let place =
        format!("resource_metadata=\"https://mcp.example.com{at}/mcp\", scope=\"tickets.read\"");
    let ask = async |claims: Option<Value>| {
        let auth = claims.map(|c| format!("Bearer {}", one.sign(&m.claims(c))));
        let got = v
            .guard(&bearer(&auth.unwrap_or_default()), &["tickets.read"])
            .await;
        got.err()
            .map(|r| format!("{} {}", r.status.as_u16(), r.challenge))
            .unwrap_or_default()
    };
    assert_eq!(
        ask(Some(json!({ "aud": uri, "scope": "tickets.read" }))).await,
        ""
    );
    assert_eq!(ask(None).await, format!("401 Bearer {place}"));
    assert_eq!(
        ask(Some(json!({ "scope": "tickets.read" }))).await,
        format!("401 Bearer error=\"invalid_token\", {place}")
    );
    assert_eq!(
        ask(Some(json!({ "aud": uri }))).await,
        format!("403 Bearer error=\"insufficient_scope\", {place}")
    );
    let root = Verifier::tool(&m.url, "https://mcp.example.com/", [""; 0]).unwrap();
    assert_eq!(root.metadata_path(), Some(at));
    assert_eq!(root.metadata().unwrap().resource, "https://mcp.example.com");
    assert!(Verifier::tool(&m.url, "https://mcp.example.com/?a=1", [""; 0]).is_err());
    assert!(Verifier::new(&m.url, [""; 0]).is_err());
    assert!(Verifier::new(&m.url, [""]).is_err());
    assert!(
        Verifier::new(&m.url, ["app_1"])
            .unwrap()
            .metadata()
            .is_none()
    );
}

#[cfg(feature = "tower")]
#[tokio::test]
async fn the_layer_lets_a_request_through_or_ends_it() {
    use ::tower::ServiceExt;
    use axum::{Extension, body::Body, routing::get};
    let one = signer("one");
    let m = mandra(std::slice::from_ref(&one)).await;
    let v = Verifier::new(&m.url, ["app_1"]).unwrap();
    let whoami = async |Extension(c): Extension<Claims>| c.subject;
    let app = Router::new()
        .route("/", get(whoami))
        .layer(v.require(["orders.read"]));
    for (token, status, text) in [
        (one.sign(&m.claims(json!({}))), 200, "usr_1"),
        ("x".into(), 401, ""),
    ] {
        let mut request = http::Request::new(Body::empty());
        *request.headers_mut() = bearer(&format!("Bearer {token}"));
        let res = app.clone().oneshot(request).await.unwrap();
        assert_eq!(res.status(), status);
        let body = axum::body::to_bytes(res.into_body(), 100).await.unwrap();
        assert_eq!(body, text);
    }
}

#[tokio::test]
async fn a_sign_in() {
    let one = signer("one");
    let m = mandra(std::slice::from_ref(&one)).await;
    let app = App::new(&format!("{}/", m.url), "app_1", Some("s3cret/+")).unwrap();
    let back = "https://shop.example.com/callback";
    let (url, flow) = app
        .sign_in(SignIn {
            redirect_uri: back.into(),
            prompt: Some("login".into()),
            max_age: Some(Duration::from_secs(3600)),
            login_hint: Some("sokha@example.com".into()),
            ..Default::default()
        })
        .unwrap();
    let at = Url::parse(&url).unwrap();
    assert_eq!(at.path(), "/oauth2/authorize");
    assert_eq!(
        at.query_pairs().into_owned().collect::<HashMap<_, _>>(),
        form(&[
            ("response_type", "code"),
            ("client_id", "app_1"),
            ("redirect_uri", back),
            ("scope", "openid profile email"),
            ("state", &flow.state),
            ("nonce", &flow.nonce),
            ("code_challenge", &challenge_of(&flow.verifier)),
            ("code_challenge_method", "S256"),
            ("prompt", "login"),
            ("login_hint", "sokha@example.com"),
            ("max_age", "3600"),
        ])
    );
    assert_eq!(flow.state.len(), 43);
    // It survives being kept as JSON.
    let kept: Flow = serde_json::from_str(&serde_json::to_string(&flow).unwrap()).unwrap();

    let id = |more: Value| {
        let mut c = m.claims(json!({ "token_use": null, "scope": null, "sid": "ses_1", "nonce": flow.nonce, "auth_time": unix(now()), "amr": ["mfa"] }));
        c.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        one.sign(&c)
    };
    let answers = |id_token: String| {
        m.answers(move |_| {
            let mut t = token("at");
            t["refresh_token"] = "rt".into();
            t["id_token"] = id_token.clone().into();
            (200, t)
        })
    };
    answers(id(json!({})));
    let query = |change: &[(&str, Option<&str>)]| {
        let mut all = vec![
            ("code", Some("c0de")),
            ("state", Some(&*flow.state)),
            ("iss", Some(&*m.url)),
        ];
        for (name, value) in change {
            all.retain(|(n, _)| n != name);
            all.push((name, *value));
        }
        form_urlencoded::Serializer::new(String::new())
            .extend_pairs(all.iter().filter_map(|(n, v)| Some((n, (*v)?))))
            .finish()
    };
    let got = app.finish(&kept, &query(&[])).await.unwrap();
    let person = got.person.clone().unwrap();
    assert_eq!(
        (got.access_token.as_str(), got.refresh_token.as_deref()),
        ("at", Some("rt"))
    );
    assert_eq!(
        (person.id.as_str(), person.session.as_str()),
        ("usr_1", "ses_1")
    );
    assert!(got.expires > now() + Duration::from_secs(540));
    let sent = m.last();
    assert_eq!(
        sent.form,
        form(&[
            ("grant_type", "authorization_code"),
            ("code", "c0de"),
            ("redirect_uri", back),
            ("code_verifier", &flow.verifier),
        ])
    );
    assert_eq!(sent.auth, "Basic YXBwXzE6czNjcmV0JTJGJTJC"); // app_1:s3cret%2F%2B

    for (name, bad) in [
        ("another state", query(&[("state", Some("x"))])),
        ("no state", query(&[("state", None)])),
        ("two states", query(&[]) + "&state=x"),
        (
            "another issuer",
            query(&[("iss", Some("https://evil.example"))]),
        ),
        ("no issuer", query(&[("iss", None)])),
        ("no code", query(&[("code", None)])),
        (
            "an error, unasked",
            query(&[("error", Some("access_denied")), ("state", Some("x"))]),
        ),
    ] {
        assert!(is_invalid(&app.finish(&flow, &bad).await), "{name}");
    }
    let no = app
        .finish(&flow, &query(&[("error", Some("access_denied"))]))
        .await;
    assert_eq!(code(no), "access_denied");
    assert_eq!(m.count(), 1, "a bad answer was sent on to Mandra");
    for bad in [
        id(json!({ "nonce": "x" })),
        id(json!({ "auth_time": unix(now()) - 7200 })),
        String::new(),
    ] {
        answers(bad);
        assert!(is_invalid(&app.finish(&flow, &query(&[])).await));
    }
    let shown = format!("{app:?} {got:?} {flow:?}");
    for secret in ["s3cret", "\"at\"", "\"rt\"", &flow.verifier] {
        assert!(!shown.contains(secret), "{shown}");
    }
}

#[tokio::test]
async fn an_apps_other_calls() {
    let m = mandra(&[]).await;
    let app = App::new(&m.url, "app_1", None).unwrap();
    m.answers(|c| match c.uri.path() {
        "/oauth2/token" => {
            let mut t = token("at2");
            t["refresh_token"] = "rt2".into();
            (200, t)
        }
        "/userinfo" if c.auth == "Bearer at" => (
            200,
            json!({ "sub": "usr_1", "name": "Sokha", "groups": ["Sales"] }),
        ),
        "/userinfo" => (401, json!({ "error": "invalid_token" })),
        _ => (200, Value::Null),
    });
    let next = app.refresh("rt", None).await.unwrap();
    assert_eq!(
        (next.refresh_token.as_deref(), next.person),
        (Some("rt2"), None)
    );
    assert_eq!(
        m.last().form,
        form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", "rt"),
            ("client_id", "app_1")
        ])
    );
    app.revoke("rt").await.unwrap();
    assert_eq!(
        m.last().form,
        form(&[("token", "rt"), ("client_id", "app_1")])
    );
    let who = app.user_info("at", "usr_1").await.unwrap();
    assert_eq!(
        (who.name.as_deref(), who.groups.len(), who.email),
        (Some("Sokha"), 1, None)
    );
    assert!(is_invalid(&app.user_info("at", "usr_2").await));
    assert_eq!(code(app.user_info("old", "usr_1").await), "invalid_token");
    assert!(matches!(app.introspect("at").await, Err(Error::Config(_))));
    assert_eq!(
        app.sign_out_url(Some("idt"), Some("https://shop.example.com/")),
        format!(
            "{}/oauth2/logout?client_id=app_1&id_token_hint=idt&post_logout_redirect_uri=https%3A%2F%2Fshop.example.com%2F",
            m.url
        )
    );
}

#[tokio::test]
async fn a_sign_in_on_a_device() {
    let one = signer("one");
    let m = mandra(std::slice::from_ref(&one)).await;
    let app = App::new(&m.url, "app_1", None).unwrap();
    m.answers(|_| {
        (200, json!({
            "device_code": "dc", "user_code": "BCDF-GHJK", "verification_uri": "https://id.example.com/device",
            "verification_uri_complete": "https://id.example.com/device?user_code=BCDF-GHJK", "expires_in": 600, "interval": 5,
        }))
    });
    let device = app.start_device(&[], None).await.unwrap();
    assert_eq!(m.last().uri.path(), "/oauth2/device_authorization");
    assert_eq!(
        m.last().form,
        form(&[("scope", "openid profile email"), ("client_id", "app_1")])
    );
    assert_eq!(device.user_code, "BCDF-GHJK");
    assert!(!format!("{device:?}").contains("dc"));
    let id = one.sign(&m.claims(json!({ "token_use": null, "sid": "ses_1" })));
    let mut answers = vec![
        (400, json!({ "error": "authorization_pending" })),
        (400, json!({ "error": "slow_down" })),
        (502, Value::Null),
        (200, json!({ "access_token": "at", "token_type": "Bearer", "expires_in": 600, "id_token": id })),
    ]
    .into_iter();
    m.answers(move |_| answers.next().unwrap());
    let start = std::time::Instant::now();
    let got = app.wait_device(&device).await.unwrap();
    assert_eq!(got.person.unwrap().id, "usr_1");
    assert_eq!(m.last().form["device_code"], "dc");
    // 5, 5, then 10 after slow_down, then 20 after a failure.
    assert!(
        start.elapsed() >= Duration::from_millis(40),
        "{:?}",
        start.elapsed()
    );
    m.answers(|_| (400, json!({ "error": "access_denied" })));
    assert_eq!(code(app.wait_device(&device).await), "access_denied");
    pass(601);
    assert_eq!(code(app.wait_device(&device).await), "expired_token");
}

#[tokio::test]
async fn a_service_account_keeps_its_token() {
    let m = mandra(&[]).await;
    let machine = Machine::new(&m.url, "sa_1", "mnd_live_secret").unwrap();
    let mut n = 0;
    let good = move |c: &Call| {
        n += 1;
        let field = |name| c.form.get(name).cloned().unwrap_or_default();
        let name = format!("{}|{}|{n}", field("scope"), field("resource"));
        (
            200,
            json!({ "access_token": name, "token_type": "Bearer", "expires_in": 900 }),
        )
    };
    m.answers(good);
    let want = ["b", "a", "a"];
    let all: Vec<_> = (0..50)
        .map(|_| {
            let machine = machine.clone();
            tokio::spawn(async move { machine.token(&want, None).await })
        })
        .collect();
    for one in all {
        assert_eq!(one.await.unwrap().unwrap(), "a b||1");
    }
    assert_eq!(m.last().auth, "Basic c2FfMTptbmRfbGl2ZV9zZWNyZXQ="); // sa_1:mnd_live_secret
    let tool = "https://mcp.example.com/mcp";
    assert_eq!(
        machine.token(&[], Some(tool)).await.unwrap(),
        format!("|{tool}|2")
    );
    pass(12 * 60);
    assert_eq!(machine.token(&want, None).await.unwrap(), "a b||1");

    // Near its end it is renewed, and used on while Mandra is away.
    pass(90);
    m.answers(|_| (503, json!({ "error": "temporarily_unavailable" })));
    for _ in 0..20 {
        assert_eq!(machine.token(&want, None).await.unwrap(), "a b||1");
    }
    assert_eq!(m.count(), 3);
    pass(120);
    assert!(
        machine
            .token(&want, None)
            .await
            .unwrap_err()
            .is_unavailable()
    );
    m.answers(|_| (400, json!({ "error": "invalid_scope" })));
    pass(2);
    assert_eq!(code(machine.token(&want, None).await), "invalid_scope");
    m.answers(good);
    assert!(
        machine
            .token(&want, None)
            .await
            .unwrap()
            .starts_with("a b||")
    );
    assert!(!format!("{machine:?}").contains("secret"));
}

#[tokio::test]
async fn a_machine_with_its_own_key() {
    use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD as B64};
    let own = serde_json::from_str::<Value>(include_str!("../../../spec/vectors.json")).unwrap()["own_key"]
        .clone();
    let key = OwnKey::from_jwk(&own["private"].to_string()).unwrap();
    let public: Value = serde_json::from_str(&key.public_jwk()).unwrap();
    assert_eq!(public, own["public"]);
    let again = OwnKey::from_jwk(&key.private_jwk().unwrap()).unwrap();
    assert_eq!(again.public_jwk(), key.public_jwk());
    let secret = own["private"]["d"].as_str().unwrap();
    assert!(!format!("{key:?}").contains(secret));
    let made = OwnKey::generate().unwrap();
    assert_ne!(made.public_jwk(), OwnKey::generate().unwrap().public_jwk());
    assert!(!made.public_jwk().contains("\"d\""));
    let mut mixed = own["private"].clone();
    mixed["x"] = serde_json::from_str::<Value>(&made.public_jwk()).unwrap()["x"].clone();
    for bad in [
        "",
        "x",
        r#"{"kty":"oct","k":"eA"}"#,
        &own["public"].to_string(),
        &mixed.to_string(),
    ] {
        assert!(OwnKey::from_jwk(bad).is_err(), "{bad}");
    }

    let m = mandra(&[]).await;
    m.answers(|_| (200, token("at")));
    let agent = Machine::with_own_key(&m.url, "sa_1", key).unwrap();
    let mut seen = std::collections::HashSet::new();
    for _ in 0..2 {
        agent.act_for("person", &[]).await.unwrap();
        let call = m.last();
        assert_eq!(call.auth, "");
        assert_eq!(call.form["client_id"], "sa_1");
        let statement = &call.form["client_assertion"];
        let head = jsonwebtoken::decode_header(statement).unwrap();
        assert_eq!(head.typ.as_deref(), Some("client-authentication+jwt"));
        assert_eq!(head.kid.as_deref(), own["public"]["kid"].as_str());
        let jwk: Jwk = serde_json::from_value(own["public"].clone()).unwrap();
        let mut rules = jsonwebtoken::Validation::new(Algorithm::ES256);
        rules.set_audience(&[&m.url]);
        let by = jsonwebtoken::DecodingKey::from_jwk(&jwk).unwrap();
        let c = jsonwebtoken::decode::<Value>(statement, &by, &rules)
            .unwrap()
            .claims;
        assert_eq!(
            (&c["iss"], &c["sub"], &c["aud"]),
            (&json!("sa_1"), &json!("sa_1"), &json!(m.url))
        );
        let life = c["exp"].as_i64().unwrap() - c["iat"].as_i64().unwrap();
        assert!(life > 0 && life <= 300);
        let number = c["jti"].as_str().unwrap().to_owned();
        assert!(B64.decode(&number).unwrap().len() >= 16);
        assert!(seen.insert(number));
    }
}

#[tokio::test]
async fn an_agent_acts_for_a_person_and_asks_them_first() {
    let m = mandra(&[]).await;
    let agent =
        Machine::without_key(&m.url, "sa_1", || async { Ok("platform".to_owned()) }).unwrap();
    let kind = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    let with = |more: &[(&str, &str)]| {
        let mut all = form(more);
        all.extend(form(&[
            ("client_id", "sa_1"),
            ("client_assertion_type", kind),
            ("client_assertion", "platform"),
        ]));
        all
    };
    m.answers(|_| (200, token("at")));
    let got = agent.act_for("person", &["orders.refund"]).await.unwrap();
    assert_eq!(got.scopes, ["orders.refund"]);
    assert_eq!(m.last().auth, "");
    assert_eq!(
        m.last().form,
        with(&[
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange"
            ),
            (
                "subject_token_type",
                "urn:ietf:params:oauth:token-type:access_token"
            ),
            ("subject_token", "person"),
            ("scope", "orders.refund"),
        ])
    );
    assert_eq!(
        agent.allow_url(&["a.b", "c.d"]),
        format!("{}/allow?agent=sa_1&scope=a.b+c.d", m.url)
    );
    m.answers(|_| (400, json!({ "error": "consent_required" })));
    assert_eq!(code(agent.act_for("person", &[]).await), "consent_required");

    m.answers(|_| {
        (
            200,
            json!({ "auth_req_id": "req", "expires_in": 600, "interval": 5 }),
        )
    });
    let asked = agent
        .ask(&Approval {
            person: "usr_1".into(),
            scopes: vec!["orders.refund".into()],
            message: "Refund order 17".into(),
            details: vec![json!({ "type": "refund" })],
            life: Some(Duration::from_secs(3600)),
        })
        .await
        .unwrap();
    assert_eq!(
        m.last().form,
        with(&[
            ("scope", "openid orders.refund"),
            ("login_hint", "usr_1"),
            ("binding_message", "Refund order 17"),
            ("authorization_details", r#"[{"type":"refund"}]"#),
            ("requested_expiry", "3600"),
        ])
    );
    m.answers(|_| (200, token("at")));
    assert_eq!(agent.answer(&asked).await.unwrap().access_token, "at");
    assert_eq!(m.last().form["auth_req_id"], "req");
    assert!(matches!(
        agent.introspect("at").await,
        Err(Error::Config(_))
    ));
}

#[tokio::test]
async fn introspection_tells_who_or_nothing() {
    let m = mandra(&[]).await;
    let machine = Machine::new(&m.url, "sa_1", "k").unwrap();
    let good = json!({ "active": true, "iss": m.url, "sub": "usr_1", "scope": "a.b", "exp": 4102444800u64, "act": { "sub": "sa_2" } });
    let ask = async |body: Value| {
        m.answers(move |_| (200, body.clone()));
        machine.introspect("at").await.unwrap()
    };
    let c = ask(good.clone()).await.unwrap();
    assert_eq!(
        (c.subject.as_str(), c.actor.as_deref(), c.agent),
        ("usr_1", Some("sa_2"), true)
    );
    let with = |name: &str, value: Value| {
        let mut c = good.clone();
        c[name] = value;
        c
    };
    for bad in [
        json!({ "active": false }),
        json!({}),
        json!([]),
        with("iss", "https://evil.example".into()),
        with("active", "true".into()),
        with("sub", "".into()),
    ] {
        assert_eq!(ask(bad).await, None);
    }
}

#[tokio::test]
async fn no_redirect_is_followed() {
    let m = mandra(&[]).await;
    m.answers(|_| (307, Value::Null)); // to /elsewhere
    let machine = Machine::new(&m.url, "sa_1", "k").unwrap();
    assert!(machine.token(&[], None).await.is_err());
    let own = |b: reqwest::ClientBuilder| b.redirect(reqwest::redirect::Policy::limited(9));
    let api = Api::new(&m.url, "org_1", "k")
        .unwrap()
        .configure(own)
        .unwrap();
    assert!(
        api.call::<Value>(Method::POST, "/members", Some(&json!({})))
            .await
            .is_err()
    );
    assert_eq!(m.count(), 2);
}

#[tokio::test]
async fn the_api_client_asks_and_keeps_the_key_out_of_errors() {
    let m = mandra(&[]).await;
    m.answers(|_| (200, json!({ "allowed": true })));
    let api = Api::new(&m.url, "org_1", "mnd_live_secret").unwrap();
    let sent = || serde_json::from_str::<Value>(&m.last().body).unwrap();
    assert!(
        api.can("usr_1", Place::Project("prj_1"), &["orders.refund"])
            .await
            .unwrap()
    );
    assert_eq!(m.last().uri.path(), "/v1/orgs/org_1/permissions/check");
    assert_eq!(
        (m.last().method, m.last().auth.as_str()),
        (Method::POST, "Bearer mnd_live_secret")
    );
    assert_eq!(
        sent(),
        json!({ "user_id": "usr_1", "permissions": ["orders.refund"], "project_id": "prj_1" })
    );
    api.can("sa_1", Place::App("app_1"), &["a.b", "c.d"])
        .await
        .unwrap();
    assert_eq!(
        sent(),
        json!({ "service_account_id": "sa_1", "permissions": ["a.b", "c.d"], "app_id": "app_1" })
    );
    assert!(api.can("usr_1", Place::Org, &[]).await.is_err());
    assert!(api.can("", Place::Org, &["a.b"]).await.is_err());

    // An agent or a service account gets no further than its scopes, without a
    // question; a person's token says nothing about what they may do.
    let caller = |subject: &str, actor: Option<&str>, scope: &str| {
        Claims::of(
            &json!({ "sub": subject, "act": actor.map(|a| json!({ "sub": a })), "scope": scope }),
        )
    };
    let wanted = ["orders.read", "orders.refund"];
    let before = m.count();
    for bound in [
        caller("usr_1", Some("sa_1"), "orders.read"),
        caller("sa_1", None, "orders.read"),
    ] {
        assert!(!api.allows(&bound, Place::Org, &wanted).await.unwrap());
    }
    assert_eq!(m.count(), before);
    for free in [
        caller("usr_1", None, "openid"),
        caller("usr_1", Some("sa_1"), "orders.read orders.refund"),
    ] {
        assert!(api.allows(&free, Place::Org, &wanted).await.unwrap());
    }
    assert_eq!(m.count(), before + 2);

    m.answers(|_| {
        (
            200,
            json!({ "valid": true, "service_account_id": "sa_9", "scopes": ["a.b"] }),
        )
    });
    let key = api.verify_key("mnd_x").await.unwrap();
    assert_eq!(
        (key.valid, key.service_account_id.as_deref()),
        (true, Some("sa_9"))
    );
    assert_eq!(sent(), json!({ "key": "mnd_x" }));

    m.answers(|_| {
        (
            403,
            json!({ "detail": "Your role does not allow this.", "trace_id": "t1" }),
        )
    });
    let e = api.can("usr_1", Place::Org, &["a.b"]).await.unwrap_err();
    let want = Error::Api {
        status: 403,
        detail: "Your role does not allow this.".into(),
        trace: "t1".into(),
    };
    assert_eq!(e, want);
    assert!(!e.is_unavailable() && !format!("{e} {e:?} {api:?}").contains("secret"));
    m.answers(|_| (502, Value::Null));
    assert!(
        api.can("usr_1", Place::Org, &["a.b"])
            .await
            .unwrap_err()
            .is_unavailable()
    );
    let nobody = Api::new("http://127.0.0.1:1", "org_1", "k").unwrap();
    assert!(
        nobody
            .can("usr_1", Place::Org, &["a.b"])
            .await
            .unwrap_err()
            .is_unavailable()
    );
    assert!(Api::new(&m.url, "../org_2", "k").is_err());
}

#[tokio::test]
async fn a_list_goes_through_its_pages() {
    let m = mandra(&[]).await;
    m.answers(|c| {
        let q: HashMap<_, _> = form_urlencoded::parse(c.uri.query().unwrap().as_bytes())
            .into_owned()
            .collect();
        assert_eq!(
            (q["status"].as_str(), q["limit"].as_str()),
            ("active", "100")
        );
        let rows = match q["page"].as_str() {
            "1" => json!([{ "id": "a" }, { "id": "b" }]),
            _ => json!([{ "id": "c" }]),
        };
        (200, json!({ "data": rows, "total": 3 }))
    });
    let api = Api::new(&m.url, "org_1", "k").unwrap();
    let mut got = String::new();
    let mut members = api.list::<Value>("/members", &[("status", "active")]);
    while let Some(row) = members.next().await.unwrap() {
        got += row["id"].as_str().unwrap();
    }
    assert_eq!((got.as_str(), m.count()), ("abc", 2));
    m.answers(|_| (403, Value::Null));
    let mut none = api.list::<Value>("/members", &[]);
    assert!(none.next().await.is_err());
    assert_eq!(none.next().await, Ok(None));
}

/// A server runs its handlers on many threads.
#[test]
fn every_future_can_be_sent() {
    fn sent<T: Send>(_: T) {}
    fn shared<T: Send + Sync + Clone>(_: &T) {}
    let app = App::new("https://id.example.com", "app_1", None).unwrap();
    let machine = Machine::new("https://id.example.com", "sa_1", "k").unwrap();
    let api = Api::new("https://id.example.com", "org_1", "k").unwrap();
    let verifier = app.verifier();
    shared(&app);
    shared(&machine);
    shared(&api);
    shared(verifier);
    let (_, flow) = app
        .sign_in(SignIn {
            redirect_uri: "x".into(),
            ..Default::default()
        })
        .unwrap();
    let asked = Asked {
        id: String::new(),
        expires: now(),
        interval: 5,
    };
    let claims = Claims::of(&Value::Null);
    let headers = HeaderMap::new();
    sent(verifier.verify(""));
    sent(verifier.guard(&headers, &[]));
    sent(verifier.signed_out(""));
    sent(app.finish(&flow, ""));
    sent(app.refresh("", None));
    sent(app.user_info("", ""));
    sent(app.revoke(""));
    sent(app.introspect(""));
    sent(app.start_device(&[], None));
    sent(async { app.wait_device(&app.start_device(&[], None).await?).await });
    sent(machine.token(&[], None));
    sent(machine.act_for("", &[]));
    sent(machine.ask(&Approval::default()));
    sent(machine.answer(&asked));
    sent(machine.introspect(""));
    sent(api.allows(&claims, Place::Org, &[]));
    sent(api.verify_key(""));
    sent(api.call::<Value>(Method::GET, "", None::<&()>));
    sent(async { api.list::<Value>("", &[]).next().await });
}
