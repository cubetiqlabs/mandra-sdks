use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, RwLock},
    time::{Duration, SystemTime},
};

use http::{HeaderMap, StatusCode, header};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::Jwk};
use reqwest::{ClientBuilder, Method};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::sync::Mutex;
use url::Url;

use crate::{
    error::{Error, Refusal, Result, config, invalid},
    remote::{Remote, now, since, words},
};

const LEEWAY: u64 = 30; // seconds
const REFRESH_AFTER: Duration = Duration::from_secs(3600); // look for new and withdrawn keys this often
const KEYS_LAST: Duration = Duration::from_secs(24 * 3600); // and stop trusting keys not confirmed for this long
const FETCH_GAP: Duration = Duration::from_secs(10); // between fetches, whatever tokens turn up
const MAX_TOKEN: usize = 16 << 10;
pub(crate) const ACCESS: &str = "at+jwt"; // RFC 9068
const SIGN_OUT: &str = "http://schemas.openid.net/event/backchannel-logout";
const METADATA: &str = "/.well-known/oauth-protected-resource";

/// Who is calling, and what they may do.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Claims {
    /// A person (`usr_...`) or a service account (`sa_...`). With an actor, it
    /// is the person that an agent acts for.
    pub subject: String,
    /// The app that got the token.
    pub client: String,
    /// The organization.
    pub org: String,
    /// The project.
    pub project: String,
    /// What the token may be used for.
    pub scopes: Vec<String>,
    /// Whether the caller is an AI agent, for itself or for a person.
    pub agent: bool,
    /// The agent (`sa_...`) that acts for the subject, if one does.
    pub actor: Option<String>,
    /// The person's yes (`apr_...`) to one action, if they were asked.
    pub approval: Option<String>,
    /// That action, as the person saw it: do that and no more.
    pub details: Vec<Map<String, Value>>,
    /// When the token ends.
    pub expires: SystemTime,
}

impl Claims {
    /// Whether the token carries a scope.
    pub fn has(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }

    pub(crate) fn of(c: &Value) -> Self {
        let text = |v: &Value| v.as_str().unwrap_or_default().to_owned();
        let some = |v: &Value| v.as_str().filter(|s| !s.is_empty()).map(str::to_owned);
        let details = c["authorization_details"].as_array();
        Claims {
            subject: text(&c["sub"]),
            client: text(&c["client_id"]),
            org: text(&c["org"]),
            project: text(&c["project"]),
            scopes: words(c["scope"].as_str()),
            agent: c["sub_profile"] == "ai_agent" || !c["act"].is_null(),
            actor: some(&c["act"]["sub"]),
            approval: some(&c["approval"]),
            details: details
                .map(|all| all.iter().filter_map(|d| d.as_object().cloned()).collect())
                .unwrap_or_default(),
            expires: at(&c["exp"]),
        }
    }
}

/// A date in a token.
pub(crate) fn at(v: &Value) -> SystemTime {
    let seconds = v
        .as_u64()
        .unwrap_or_else(|| v.as_f64().unwrap_or_default() as u64);
    SystemTime::UNIX_EPOCH + Duration::from_secs(seconds.min(253_402_300_799)) // the year 9999
}

/// Who signed out, and of which sign-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignOut {
    /// `usr_...`
    pub person: String,
    /// The `sid` of the ID token that your own session began with.
    pub session: String,
}

/// What a client is told about a tool (RFC 9728). Answer with it as JSON at
/// [`Verifier::metadata_path`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct ToolMetadata {
    pub resource: String,
    pub authorization_servers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes_supported: Vec<String>,
    pub bearer_methods_supported: Vec<String>,
}

struct Keys {
    by_id: HashMap<String, DecodingKey>,
    at: SystemTime,
}

struct Store {
    remote: Remote,
    keys: RwLock<Option<Arc<Keys>>>,
    /// When keys were last asked for; held while asking.
    tried: Mutex<Option<SystemTime>>,
}

/// Checks tokens from one Mandra. Make one and clone it: the clones share their
/// keys. Tokens are verified here, against Mandra's published keys, so a request
/// costs no call to Mandra. The price is that a revoked sign-in ends when its
/// access token does, at most ten minutes later.
#[derive(Clone)]
pub struct Verifier {
    store: Arc<Store>,
    rules: Arc<Validation>,
    tool: Option<Arc<(ToolMetadata, Url)>>,
}

impl fmt::Debug for Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Verifier({})", self.store.remote.issuer)
    }
}

impl Verifier {
    /// Accepts tokens issued by `issuer` (Mandra's public address) for any of
    /// `audiences`: your app's id for people, your project's id for service
    /// accounts. At least one is needed, since every app's tokens would pass
    /// otherwise.
    pub fn new<S: AsRef<str>>(
        issuer: &str,
        audiences: impl IntoIterator<Item = S>,
    ) -> Result<Self> {
        let audiences: Vec<_> = audiences
            .into_iter()
            .map(|a| a.as_ref().to_owned())
            .collect();
        if audiences.is_empty() || audiences.iter().any(String::is_empty) {
            return Err(config("name the audiences to accept"));
        }
        let remote = Remote::new(issuer)?;
        let mut rules = Validation::new(Algorithm::ES256);
        rules.set_required_spec_claims(&["exp", "iss", "aud"]);
        rules.set_issuer(&[&remote.issuer]);
        rules.set_audience(&audiences);
        rules.leeway = LEEWAY;
        rules.validate_nbf = true;
        Ok(Self {
            store: Arc::new(Store {
                remote,
                keys: RwLock::default(),
                tried: Mutex::default(),
            }),
            rules: Arc::new(rules),
            tool: None,
        })
    }

    /// Accepts tokens for one tool, such as an MCP server. `uri` is its address
    /// as the console has it, and `scopes` are all of its permissions. What
    /// [`guard`](Self::guard) answers then tells the client where to sign in,
    /// once [`metadata`](Self::metadata) is served as well.
    pub fn tool<S: AsRef<str>>(
        issuer: &str,
        uri: &str,
        scopes: impl IntoIterator<Item = S>,
    ) -> Result<Self> {
        let url = Url::parse(uri).ok().filter(|u| {
            u.has_host()
                && u.username().is_empty()
                && u.password().is_none()
                && !uri.contains(['?', '#'])
        });
        let Some(mut url) = url else {
            return Err(config(
                "the tool needs its complete address, without a query",
            ));
        };
        let path = url
            .path()
            .trim_end_matches(|c| c == '/' && url.path() == "/")
            .to_owned();
        let resource = format!("{}{path}", url.origin().ascii_serialization());
        url.set_path(&format!("{METADATA}{path}"));
        let mut verifier = Self::new(issuer, [&resource])?;
        let about = ToolMetadata {
            resource,
            authorization_servers: vec![verifier.store.remote.issuer.clone()],
            scopes_supported: scopes.into_iter().map(|s| s.as_ref().to_owned()).collect(),
            bearer_methods_supported: vec!["header".into()],
        };
        verifier.tool = Some(Arc::new((about, url)));
        Ok(verifier)
    }

    /// Changes how calls are made, for a proxy or a private certificate
    /// authority. Call it before anything else, and before cloning.
    pub fn configure(self, with: impl FnOnce(ClientBuilder) -> ClientBuilder) -> Result<Self> {
        let mut remote = self.store.remote.clone();
        remote.configure(with)?;
        let store = Store {
            remote,
            keys: RwLock::default(),
            tried: Mutex::default(),
        };
        Ok(Self {
            store: Arc::new(store),
            ..self
        })
    }

    /// Where to serve [`metadata`](Self::metadata). `None` when this is no tool.
    pub fn metadata_path(&self) -> Option<&str> {
        self.tool.as_ref().map(|t| t.1.path())
    }

    /// Tells a client who signs people in to this tool. Some clients are web
    /// pages: answer with `Access-Control-Allow-Origin: *`. `None` when this is
    /// no tool.
    pub fn metadata(&self) -> Option<&ToolMetadata> {
        self.tool.as_ref().map(|t| &t.0)
    }

    /// What is missing, and for a tool where to get it.
    fn challenge(&self, code: &str, scopes: &[&str]) -> String {
        let mut parts = Vec::new();
        if !code.is_empty() {
            parts.push(format!("error=\"{code}\""));
        }
        if let Some(tool) = &self.tool {
            parts.push(format!("resource_metadata=\"{}\"", tool.1));
            if !scopes.is_empty() {
                parts.push(format!("scope=\"{}\"", scopes.join(" ")));
            }
        }
        format!("Bearer {}", parts.join(", ")).trim_end().to_owned()
    }

    /// Checks an access token's signature, issuer, audience, dates and purpose.
    pub async fn verify(&self, token: &str) -> Result<Claims> {
        let (typ, c) = self.open(token).await?;
        // An ID token has the same issuer, key and audience.
        let plain = typ.is_empty() || typ == "jwt";
        if typ != ACCESS && !(plain && c["token_use"] == "access") {
            return Err(invalid("not an access token"));
        }
        let claims = Claims::of(&c);
        if claims.subject.is_empty() {
            return Err(invalid("no subject"));
        }
        Ok(claims)
    }

    /// The caller of a request that carries a good token with every one of
    /// `scopes`. Otherwise answer with [`Refusal::response`].
    pub async fn guard(
        &self,
        headers: &HeaderMap,
        scopes: &[&str],
    ) -> std::result::Result<Claims, Refusal> {
        let refuse = |status, code: &str, error| Refusal {
            status,
            challenge: self.challenge(code, scopes),
            error,
        };
        let token = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok()?.split_once(' '))
            .filter(|(scheme, token)| scheme.eq_ignore_ascii_case("bearer") && !token.is_empty());
        let Some((_, token)) = token else {
            return Err(refuse(
                StatusCode::UNAUTHORIZED,
                "",
                invalid("no access token"),
            ));
        };
        let claims = self.verify(token).await.map_err(|error| {
            if error.is_unavailable() {
                return Refusal {
                    status: StatusCode::SERVICE_UNAVAILABLE,
                    challenge: String::new(),
                    error,
                };
            }
            refuse(StatusCode::UNAUTHORIZED, "invalid_token", error)
        })?;
        if let Some(missing) = scopes.iter().find(|s| !claims.has(s)) {
            let why = invalid(format!("the token lacks {missing}"));
            return Err(refuse(StatusCode::FORBIDDEN, "insufficient_scope", why));
        }
        Ok(claims)
    }

    /// Reads the `logout_token` that Mandra posts in a form to your app's
    /// sign-out address when somebody signs out (OpenID Connect Back-Channel
    /// Logout). End your own session that began with an ID token whose `sid` is
    /// `session`, then answer 204. Answer 400 when it is [`Error::Invalid`];
    /// anything but 2xx is tried again.
    pub async fn signed_out(&self, logout_token: &str) -> Result<SignOut> {
        let (typ, c) = self.open(logout_token).await?;
        let person = c["sub"].as_str().unwrap_or_default();
        let session = c["sid"].as_str().unwrap_or_default();
        let event = c["events"].get(SIGN_OUT).is_some();
        if !event
            || typ == ACCESS
            || c.get("nonce").is_some()
            || person.is_empty()
            || session.is_empty()
        {
            return Err(invalid("not a logout token"));
        }
        Ok(SignOut {
            person: person.to_owned(),
            session: session.to_owned(),
        })
    }

    /// The `typ` and the claims of any of Mandra's tokens, once its signature, issuer,
    /// audience and dates are right. What the token is for is left to the
    /// caller.
    pub(crate) async fn open(&self, token: &str) -> Result<(String, Value)> {
        if token.len() > MAX_TOKEN {
            return Err(invalid("the token is too long"));
        }
        let head = decode_header(token).map_err(|e| invalid(e.to_string()))?;
        if head.alg != Algorithm::ES256 || head.crit.is_some() {
            return Err(invalid("not an ES256 token"));
        }
        let typ = head.typ.unwrap_or_default().to_ascii_lowercase();
        let typ = typ.strip_prefix("application/").unwrap_or(&typ).to_owned();
        let id = head.kid.filter(|id| !id.is_empty());
        let id = id.ok_or_else(|| invalid("no key id"))?;
        let keys = self.store.keys_with(&id).await?;
        let key = keys.by_id.get(&id).ok_or_else(|| invalid("unknown key"))?;
        let data = decode::<Map<String, Value>>(token, key, &self.rules)
            .map_err(|e| invalid(e.to_string()))?;
        Ok((typ, Value::Object(data.claims)))
    }
}

impl Store {
    fn known(&self) -> Option<Arc<Keys>> {
        self.keys.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Keys that have `id`, if there is one. One that is not known yet may be
    /// new, so it is looked for once; made-up ids cannot cause more than a fetch
    /// per `FETCH_GAP`.
    async fn keys_with(self: &Arc<Self>, id: &str) -> Result<Arc<Keys>> {
        let known = self.known();
        if let Some(keys) = &known {
            let age = since(keys.at);
            if age < KEYS_LAST && keys.by_id.contains_key(id) {
                if age > REFRESH_AFTER && self.tried.try_lock().is_ok() {
                    tokio::spawn(self.clone().fetch(known.clone()));
                }
                return Ok(keys.clone());
            }
        }
        // On its own: a caller that gives up must not stop it for the others.
        let fetched = tokio::spawn(self.clone().fetch(known)).await;
        match self.known() {
            Some(keys) if since(keys.at) < KEYS_LAST => Ok(keys),
            _ => Err(match fetched {
                Ok(Err(e)) => e,
                _ => Error::Unavailable("the keys are too old".into()),
            }),
        }
    }

    /// Replaces the keys, unless somebody did since the caller read `old`.
    async fn fetch(self: Arc<Self>, old: Option<Arc<Keys>>) -> Result<()> {
        let mut tried = self.tried.lock().await;
        let same = match (&self.known(), &old) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        };
        if !same {
            return Ok(());
        }
        let away = |why: &str| Error::Unavailable(why.into());
        if tried.is_some_and(|at| since(at) < FETCH_GAP) {
            return Err(away("tried a moment ago"));
        }
        *tried = Some(now());
        let request = self.remote.request(Method::GET, "/.well-known/jwks.json");
        let answer = self.remote.send(request).await?;
        if !answer.ok() {
            return Err(away(&format!(
                "the key endpoint answered {}",
                answer.status
            )));
        }
        let by_id = usable(&answer.json());
        if by_id.is_empty() {
            return Err(away("the key endpoint returned no keys"));
        }
        let keys = Arc::new(Keys { by_id, at: now() });
        *self.keys.write().unwrap_or_else(|e| e.into_inner()) = Some(keys);
        Ok(())
    }
}

/// The keys that sign tokens here, out of all that Mandra publishes.
fn usable(published: &Value) -> HashMap<String, DecodingKey> {
    let mut by_id = HashMap::new();
    for raw in published["keys"].as_array().into_iter().flatten() {
        let for_us = raw["kty"] == "EC"
            && raw["crv"] == "P-256"
            && raw["use"] == "sig"
            && raw["alg"] == "ES256";
        // A kind of key that is not known here is for somebody else.
        if let (true, Some(id), Ok(jwk)) = (for_us, raw["kid"].as_str(), Jwk::deserialize(raw))
            && let Ok(key) = DecodingKey::from_jwk(&jwk)
            && !id.is_empty()
        {
            by_id.insert(id.to_owned(), key);
        }
    }
    by_id
}

#[cfg(test)]
impl Verifier {
    pub(crate) fn trust(&self, published: &Value) {
        let by_id = usable(published);
        *self.store.keys.write().unwrap() = Some(Arc::new(Keys { by_id, at: now() }));
        *self.store.tried.try_lock().unwrap() = Some(now()); // and do not ask for more
    }
}
