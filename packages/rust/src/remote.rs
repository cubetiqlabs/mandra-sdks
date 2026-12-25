use std::time::{Duration, SystemTime};

use reqwest::{Client, ClientBuilder, Method, RequestBuilder, redirect::Policy};
use serde::de::DeserializeOwned;
use serde_json::Value;
use url::{Host, Url, form_urlencoded};

use crate::error::{Error, Result, config, invalid};

const MAX_ANSWER: usize = 8 << 20;
const TIMEOUT: Duration = Duration::from_secs(10);
/// Shorter in tests.
const SECOND: Duration = if cfg!(test) {
    Duration::from_millis(1)
} else {
    Duration::from_secs(1)
};

#[cfg(not(test))]
pub(crate) fn now() -> SystemTime {
    SystemTime::now()
}
#[cfg(test)]
pub(crate) use crate::tests::now;

/// How long ago that was; nothing when it is still to come.
pub(crate) fn since(then: SystemTime) -> Duration {
    now().duration_since(then).unwrap_or_default()
}

/// How long until then; nothing when it is over.
pub(crate) fn until(then: SystemTime) -> Duration {
    then.duration_since(now()).unwrap_or_default()
}

/// Mandra's address without a slash at the end. Secrets and keys go there, so
/// it is https, or this computer.
pub(crate) fn check_issuer(issuer: &str) -> Result<String> {
    let incomplete = || config("the issuer is not a complete address");
    let url = Url::parse(issuer).map_err(|_| incomplete())?;
    if !url.username().is_empty() || url.password().is_some() || issuer.contains(['?', '#']) {
        return Err(incomplete());
    }
    let here = match url.host().ok_or_else(incomplete)? {
        Host::Domain(name) => name == "localhost",
        Host::Ipv4(ip) => ip.is_loopback(),
        Host::Ipv6(ip) => ip.is_loopback(),
    };
    match url.scheme() {
        "https" => {}
        "http" if here => {}
        _ => return Err(config("the issuer must use https")),
    }
    Ok(issuer.trim_end_matches('/').to_owned())
}

pub(crate) struct Answer {
    pub status: u16,
    pub body: Vec<u8>,
}

impl Answer {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_default()
    }
}

pub(crate) fn text(value: &Value, name: &str) -> String {
    value[name].as_str().unwrap_or_default().to_owned()
}

/// How an app or a service account proves itself in one call.
pub(crate) enum Login {
    Basic(String, String),
    Form(Vec<(&'static str, String)>),
}

/// A Mandra to call.
#[derive(Clone)]
pub(crate) struct Remote {
    pub issuer: String,
    client: Client,
}

impl Remote {
    pub fn new(issuer: &str) -> Result<Self> {
        let issuer = check_issuer(issuer)?;
        let client = build(|b| b)?;
        Ok(Self { issuer, client })
    }

    pub fn configure(&mut self, with: impl FnOnce(ClientBuilder) -> ClientBuilder) -> Result<()> {
        self.client = build(with)?;
        Ok(())
    }

    pub fn request(&self, method: Method, path: &str) -> RequestBuilder {
        self.client
            .request(method, format!("{}{path}", self.issuer))
            .header("accept", "application/json")
    }

    pub async fn send(&self, request: RequestBuilder) -> Result<Answer> {
        // without_url: an address can hold what somebody searched for.
        let away = |e: reqwest::Error| Error::Unavailable(e.without_url().to_string());
        let mut res = request.send().await.map_err(away)?;
        let status = res.status().as_u16();
        let mut body = Vec::new();
        while let Some(part) = res.chunk().await.map_err(away)? {
            if body.len() + part.len() > MAX_ANSWER {
                return Err(Error::Unavailable("the answer is too large".into()));
            }
            body.extend_from_slice(&part);
        }
        Ok(Answer { status, body })
    }

    /// Sends a form to one of the OAuth endpoints. Empty fields are left out.
    pub async fn post(&self, path: &str, fields: &[(&str, &str)], login: Login) -> Result<Value> {
        let (basic, more) = match login {
            Login::Basic(id, secret) => (Some((id, secret)), vec![]),
            Login::Form(more) => (None, more),
        };
        let form = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields.iter().filter(|(_, value)| !value.is_empty()))
            .extend_pairs(more)
            .finish();
        let mut request = self
            .request(Method::POST, path)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(form);
        if let Some((id, secret)) = basic {
            // RFC 6749, section 2.3.1: both are form-encoded first.
            let encode =
                |v: String| form_urlencoded::byte_serialize(v.as_bytes()).collect::<String>();
            request = request.basic_auth(encode(id), Some(encode(secret)));
        }
        let answer = self.send(request).await?;
        let body = answer.json();
        if answer.ok() {
            return Ok(body);
        }
        let code = match text(&body, "error") {
            code if code.is_empty() => format!("http_{}", answer.status),
            code => code,
        };
        Err(Error::OAuth {
            status: answer.status,
            code,
            description: text(&body, "error_description"),
        })
    }
}

fn build(with: impl FnOnce(ClientBuilder) -> ClientBuilder) -> Result<Client> {
    with(Client::builder().timeout(TIMEOUT))
        .user_agent(concat!("mandra-rust/", env!("CARGO_PKG_VERSION")))
        // Mandra sends none, and one would carry a secret to somewhere else.
        .redirect(Policy::none())
        .build()
        .map_err(|e| config(e.to_string()))
}

pub(crate) fn read<T: DeserializeOwned>(body: Value) -> Result<T> {
    serde_json::from_value(body).map_err(|e| invalid(format!("not what Mandra answers: {e}")))
}

/// The tokens in an answer of the token endpoint.
pub(crate) struct Granted {
    pub access_token: String,
    pub scopes: Vec<String>,
    pub expires: SystemTime,
}

pub(crate) fn granted(body: &Value, asked: SystemTime) -> Result<Granted> {
    let access_token = text(body, "access_token");
    let life = body["expires_in"].as_u64().unwrap_or_default();
    if access_token.is_empty()
        || life == 0
        || !text(body, "token_type").eq_ignore_ascii_case("bearer")
    {
        return Err(invalid("the answer has no access token"));
    }
    Ok(Granted {
        access_token,
        scopes: words(body["scope"].as_str()),
        expires: later(asked, life),
    })
}

/// A year at most, so that no answer can overflow the clock.
pub(crate) fn later(from: SystemTime, seconds: u64) -> SystemTime {
    from + Duration::from_secs(seconds.min(31_536_000))
}

pub(crate) fn words(scope: Option<&str>) -> Vec<String> {
    let words = scope.unwrap_or_default().split_ascii_whitespace();
    words.map(str::to_owned).collect()
}

/// Seconds between questions; 5 when Mandra does not say.
pub(crate) fn interval(body: &Value) -> u64 {
    match body["interval"].as_u64() {
        Some(n) if n > 0 => n.min(3600),
        _ => 5,
    }
}

/// Asking again and again until there is an answer. Not a function that takes
/// the question: such a future could not move between threads.
pub(crate) struct Waiting {
    pub end: SystemTime,
    pub every: u64,
}

impl Waiting {
    /// Waits until the next question is due.
    pub async fn pause(&self) -> Result<()> {
        if until(self.end).is_zero() {
            return Err(Error::OAuth {
                status: 400,
                code: "expired_token".into(),
                description: "Nobody answered in time.".into(),
            });
        }
        tokio::time::sleep(SECOND * self.every as u32).await;
        Ok(())
    }

    /// Whether this is no answer yet. Without one from Mandra it goes on, more
    /// slowly.
    pub fn goes_on<T>(&mut self, got: &Result<T>) -> bool {
        match got {
            Err(e) if e.code() == "authorization_pending" => {}
            Err(e) if e.code() == "slow_down" => self.every += 5,
            Err(e) if e.is_unavailable() => self.every = (self.every * 2).min(60),
            _ => return false,
        }
        true
    }
}
