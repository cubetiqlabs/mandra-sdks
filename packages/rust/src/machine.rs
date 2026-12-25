use std::{
    collections::HashMap,
    fmt,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use reqwest::ClientBuilder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::form_urlencoded;

use crate::{
    app::introspect,
    error::{Error, Result, config, invalid},
    key::OwnKey,
    remote::{Login, Remote, Waiting, granted, interval, later, now, since, text, until},
    verifier::Claims,
};

const RENEW_BEFORE: Duration = Duration::from_secs(120);
const LEEWAY: Duration = Duration::from_secs(30);
const RETRY_AFTER: Duration = Duration::from_secs(1);
const MAX_KEPT: usize = 1000; // tokens kept at once

/// Gives the token that a platform signs for what runs there.
pub type PlatformToken =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<String>> + Send>> + Send + Sync>;

#[derive(Clone)]
enum Proof {
    Key(String),
    Own(OwnKey),
    Platform(PlatformToken),
}

/// A token that is used until shortly before its end. Whoever gets the next one
/// holds the lock.
#[derive(Default)]
struct Kept {
    token: String,
    ends: Option<SystemTime>,
    /// While Mandra is away, those who queue get the last failure for a moment
    /// and do not each wait for one of their own.
    failed: Option<(SystemTime, Error)>,
}

type Slot = Arc<tokio::sync::Mutex<Kept>>;

/// Gets tokens as a service account or an agent. Make one and clone it: the
/// clones share their tokens.
#[derive(Clone)]
pub struct Machine {
    remote: Remote,
    id: String,
    proof: Proof,
    kept: Arc<Mutex<HashMap<String, Slot>>>,
}

/// The key stays out of logs.
impl fmt::Debug for Machine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Machine({})", self.id)
    }
}

/// A token to act for a person with. It is not renewed.
#[derive(Clone)]
#[non_exhaustive]
pub struct Acting {
    /// For your own API.
    pub access_token: String,
    /// What it may be used for.
    pub scopes: Vec<String>,
    /// When it ends.
    pub expires: SystemTime,
}

/// The token stays out of logs.
impl fmt::Debug for Acting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Acting")
            .field("scopes", &self.scopes)
            .field("expires", &self.expires)
            .finish_non_exhaustive()
    }
}

/// One action that a person is asked to approve.
#[derive(Debug, Clone, Default)]
pub struct Approval {
    /// Their id or email address.
    pub person: String,
    /// What the action needs.
    pub scopes: Vec<String>,
    /// What they read, such as "Refund order 17, 25.50 USD".
    pub message: String,
    /// The action for your API to check: 1 to 5 objects, each with a `type` and
    /// at most 10 texts, numbers or booleans.
    pub details: Vec<Value>,
    /// How long they have: 10 minutes when left out, at most a day.
    pub life: Option<Duration>,
}

/// An approval that somebody is thinking about.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Asked {
    pub id: String,
    pub expires: SystemTime,
    /// Seconds between questions.
    pub interval: u64,
}

impl Machine {
    /// Takes a service account's id, `sa_...`, and its key, `mnd_...`.
    pub fn new(issuer: &str, id: &str, key: &str) -> Result<Self> {
        if key.is_empty() {
            return Err(config("the key is missing"));
        }
        Self::with(issuer, id, Proof::Key(key.to_owned()))
    }

    /// Signs in with a key pair of the program's own, which is the best way for an
    /// agent: the private key is never sent, so there is nothing to steal on the
    /// way or at Mandra.
    pub fn with_own_key(issuer: &str, id: &str, key: OwnKey) -> Result<Self> {
        Self::with(issuer, id, Proof::Own(key))
    }

    /// Signs in with the token that GitHub Actions, Kubernetes or a cloud gives
    /// what runs there, so there is nothing to store. `token` is called each time
    /// one is needed; its only audience must be the issuer.
    pub fn without_key<F, Fut>(issuer: &str, id: &str, token: F) -> Result<Self>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<String>> + Send + 'static,
    {
        let token: PlatformToken = Arc::new(move || Box::pin(token()));
        Self::with(issuer, id, Proof::Platform(token))
    }

    fn with(issuer: &str, id: &str, proof: Proof) -> Result<Self> {
        if id.is_empty() {
            return Err(config("the service account's id is missing"));
        }
        Ok(Self {
            remote: Remote::new(issuer)?,
            id: id.to_owned(),
            proof,
            kept: Arc::default(),
        })
    }

    /// Changes how calls are made, for a proxy or a private certificate
    /// authority. Call it before anything else.
    pub fn configure(mut self, with: impl FnOnce(ClientBuilder) -> ClientBuilder) -> Result<Self> {
        self.remote.configure(with)?;
        Ok(self)
    }

    async fn login(&self) -> Result<Login> {
        let token = match &self.proof {
            Proof::Own(key) => key.statement(&self.id, &self.remote.issuer)?,
            Proof::Key(key) => return Ok(Login::Basic(self.id.clone(), key.clone())),
            Proof::Platform(token) => token().await?,
        };
        if token.is_empty() {
            return Err(config("the platform gave an empty token"));
        }
        let kind = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
        Ok(Login::Form(vec![
            ("client_id", self.id.clone()),
            ("client_assertion_type", kind.to_owned()),
            ("client_assertion", token),
        ]))
    }

    /// An access token to call a product's API with. It is kept and used again
    /// until shortly before it ends, so ask each time you need it. `scopes` are
    /// all that the roles and the key allow when empty; `resource` is a tool's
    /// address, for a token that works only there.
    pub async fn token(&self, scopes: &[&str], resource: Option<&str>) -> Result<String> {
        let mut scopes = scopes.to_vec();
        scopes.sort_unstable();
        scopes.dedup();
        let (scope, resource) = (scopes.join(" "), resource.unwrap_or_default());
        let slot = {
            let mut kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
            let name = format!("{resource}\n{scope}");
            if kept.len() >= MAX_KEPT && !kept.contains_key(&name) {
                kept.clear();
            }
            kept.entry(name).or_default().clone()
        };
        let mut kept = slot.lock().await;
        let left = kept.ends.map(until).unwrap_or_default();
        if left > RENEW_BEFORE {
            return Ok(kept.token.clone());
        }
        let error = match &kept.failed {
            Some((at, e)) if since(*at) <= RETRY_AFTER => e.clone(),
            _ => {
                let fields = [
                    ("grant_type", "client_credentials"),
                    ("scope", &scope),
                    ("resource", resource),
                ];
                match self.acting(&fields).await {
                    Ok(got) => {
                        *kept = Kept {
                            token: got.access_token.clone(),
                            ends: Some(got.expires),
                            failed: None,
                        };
                        return Ok(got.access_token);
                    }
                    Err(e) if e.is_unavailable() => {
                        kept.failed = Some((now(), e.clone()));
                        e
                    }
                    Err(e) => return Err(e),
                }
            }
        };
        if left > LEEWAY {
            return Ok(kept.token.clone()); // it still works
        }
        Err(error)
    }

    async fn acting(&self, fields: &[(&str, &str)]) -> Result<Acting> {
        let asked = now();
        let login = self.login().await?;
        let body = self.remote.post("/oauth2/token", fields, login).await?;
        let got = granted(&body, asked)?;
        Ok(Acting {
            access_token: got.access_token,
            scopes: got.scopes,
            expires: got.expires,
        })
    }

    /// Gets a token for this agent to act for a person (RFC 8693).
    /// `person_token` is the access token that your app got when they signed in.
    /// The code `consent_required` means that they have not allowed it: send them
    /// to [`allow_url`](Self::allow_url) with the same scopes, and try again
    /// after.
    pub async fn act_for(&self, person_token: &str, scopes: &[&str]) -> Result<Acting> {
        self.acting(&[
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            (
                "subject_token_type",
                "urn:ietf:params:oauth:token-type:access_token",
            ),
            ("subject_token", person_token),
            ("scope", &scopes.join(" ")),
        ])
        .await
    }

    /// The page where a person lets this agent act for them.
    pub fn allow_url(&self, scopes: &[&str]) -> String {
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("agent", &self.id)
            .append_pair("scope", &scopes.join(" "))
            .finish();
        format!("{}/allow?{query}", self.remote.issuer)
    }

    /// Asks a person before this agent does something (OpenID CIBA). Then call
    /// [`answer`](Self::answer).
    pub async fn ask(&self, approval: &Approval) -> Result<Asked> {
        let asked = now();
        let mut scope = String::from("openid");
        for s in &approval.scopes {
            scope.push(' ');
            scope.push_str(s);
        }
        let details = Value::from(approval.details.clone()).to_string();
        let life = approval.life.map(|l| l.as_secs().to_string());
        let fields = [
            ("scope", scope.as_str()),
            ("login_hint", &approval.person),
            ("binding_message", &approval.message),
            ("authorization_details", &details),
            ("requested_expiry", life.as_deref().unwrap_or_default()),
        ];
        let login = self.login().await?;
        let body = self
            .remote
            .post("/oauth2/bc-authorize", &fields, login)
            .await?;
        let (id, life) = (text(&body, "auth_req_id"), body["expires_in"].as_u64());
        match life {
            Some(life) if life > 0 && !id.is_empty() => Ok(Asked {
                id,
                expires: later(asked, life),
                interval: interval(&body),
            }),
            _ => Err(invalid("the answer has no request id")),
        }
    }

    /// Waits for what the person says. The code `access_denied` means no, and
    /// `expired_token` that they took too long. The token is for that one action.
    /// Drop the future to give up.
    pub async fn answer(&self, asked: &Asked) -> Result<Acting> {
        let fields = [
            ("grant_type", "urn:openid:params:grant-type:ciba"),
            ("auth_req_id", asked.id.as_str()),
        ];
        let mut waiting = Waiting {
            end: asked.expires,
            every: asked.interval,
        };
        loop {
            waiting.pause().await?;
            let got = self.acting(&fields).await;
            if !waiting.goes_on(&got) {
                return got;
            }
        }
    }

    /// Asks Mandra whether an access token still counts, where a sign-out must
    /// be noticed at once. It is a call for each question. `None` is a token that
    /// does not count. It needs a key.
    pub async fn introspect(&self, token: &str) -> Result<Option<Claims>> {
        if !matches!(self.proof, Proof::Key(_)) {
            return Err(config("only a service account with a key can introspect"));
        }
        introspect(&self.remote, token, self.login().await?).await
    }
}
